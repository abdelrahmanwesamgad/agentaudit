use agentaudit::{scan::scan, Finding, Sev};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::exit;

// std's print macros panic when the reader is gone (`| head`); losing the rest of the text is fine, crashing is not.
macro_rules! println { ($($t:tt)*) => {{ let _ = std::io::Write::write_fmt(&mut std::io::stdout(), format_args!("{}\n", format_args!($($t)*))); }} }
macro_rules! eprintln { ($($t:tt)*) => {{ let _ = std::io::Write::write_fmt(&mut std::io::stderr(), format_args!("{}\n", format_args!($($t)*))); }} }

fn esc(s: &str) -> String {
    let mut o = String::new();
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            c if c.is_control() => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o
}

fn print_json(fs: &[Finding]) {
    let items: Vec<String> = fs.iter().map(|f| format!(
        "  {{\"severity\":\"{}\",\"file\":\"{}\",\"line\":{},\"rule\":\"{}\",\"message\":\"{}\",\"fix\":\"{}\"}}",
        f.sev.name(), esc(&f.file), f.line, f.rule, esc(&f.msg), esc(&f.fix))).collect();
    println!("[\n{}\n]", items.join(",\n"));
}

/// Findings echo text from the audited files (paths, server names, rules): no raw control characters on a terminal.
fn clean(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { '?' } else { c }).collect()
}

fn print_table(fs: &[Finding]) {
    let fs: Vec<Finding> = fs.iter().map(|f| Finding { file: clean(&f.file), msg: clean(&f.msg), fix: clean(&f.fix), ..f.clone() }).collect();
    if fs.is_empty() {
        println!("no findings");
        return;
    }
    let w = fs.iter().map(|f| f.file.len() + 1 + f.line.to_string().len()).max().unwrap();
    println!("{:<6}  {:<w$}  {:<22}  FINDING", "SEV", "LOCATION", "RULE");
    for f in &fs {
        println!("{:<6}  {:<w$}  {:<22}  {}", f.sev.name(), format!("{}:{}", f.file, f.line), f.rule, f.msg);
        println!("{:<6}  {:<w$}  {:<22}  fix: {}", "", "", "", f.fix);
    }
    let c = |s| fs.iter().filter(|f| f.sev == s).count();
    println!("\n{} high, {} medium, {} low", c(Sev::High), c(Sev::Medium), c(Sev::Low));
}

const USAGE: &str = "usage: agentaudit scan [FOLDER] [--json]
       agentaudit --version

Checks a folder on your computer (default: the current one) for risky AI agent and editor config.
Read-only.

Exit code  Meaning
0          everything found was checked, no HIGH finding
0          a project (inside a git repository) with no agent configuration: 0 files checked
1          everything found was checked, at least one HIGH finding
2          incomplete: something could not be checked (not-checked), with or without HIGH findings
2          nothing to check: an empty folder, or no agent configuration and not a git repository
2          wrong usage, a URL, a path that cannot be opened, or a path inside .git";

/// Stop with exit 2.
fn fail(msg: &str) -> ! {
    eprintln!("agentaudit: {msg}");
    exit(2);
}

/// `https://github.com/o/r`, `git@host:o/r` or `github.com/o/r`: people paste these instead of cloning first.
fn looks_like_url(s: &str) -> bool {
    s.contains("://") || s.starts_with("git@") || ["github.com/", "gitlab.com/", "bitbucket.org/", "www."].iter().any(|h| s.starts_with(h))
}

fn url_help(url: &str) -> ! {
    let url = clean(url);
    let full = if url.contains("://") || url.starts_with("git@") { url } else { format!("https://{url}") };
    eprintln!("agentaudit reads a folder on your computer; clone the repo first: git clone {full}\nthen: agentaudit scan <the cloned folder>");
    exit(2);
}

/// Refuse a path that would otherwise end in a clean-looking result without anything being read.
fn check_path(path: &Path) {
    let shown = clean(&path.to_string_lossy());
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound && path.symlink_metadata().is_err() => {
            if looks_like_url(&shown) {
                url_help(&shown);
            }
            fail(&format!("no such path: {shown}"));
        }
        Err(e) => fail(&format!("cannot open {shown}: {e}")),
    };
    let opened = if meta.is_dir() { std::fs::read_dir(path).map(drop) } else if meta.is_file() { std::fs::File::open(path).map(drop) } else { fail(&format!("{shown} is not a file or a folder")) };
    if let Err(e) = opened {
        fail(&format!("cannot open {shown}: {e}; check its permissions"));
    }
    if let Some(project) = path.canonicalize().ok().as_deref().and_then(|p| p.ancestors().find(|a| a.ends_with(".git"))).and_then(Path::parent) {
        fail(&format!("{shown} is inside .git, which holds no project files; run: agentaudit scan \"{}\"", clean(&project.to_string_lossy())));
    }
}

/// A non-empty folder inside a git repository (`.git` is a file in worktrees and submodules).
fn is_project(path: &Path) -> bool {
    std::fs::read_dir(path).is_ok_and(|mut d| d.next().is_some()) && path.canonicalize().is_ok_and(|p| p.ancestors().any(|a| a.join(".git").exists()))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let json = args.iter().any(|a| a == "--json");
    let rest: Vec<&String> = args.iter().filter(|a| *a != "--json").collect();
    if rest.first().is_some_and(|a| *a == "help") || rest.iter().any(|a| *a == "--help" || *a == "-h") {
        println!("{USAGE}");
        return;
    }
    if rest.first().is_some_and(|a| ["--version", "-V", "version"].contains(&a.as_str())) {
        println!("agentaudit {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    // a second folder or a mistyped option must not be dropped: the result would look clean for something never scanned
    if let Some(x) = rest.iter().find(|a| a.starts_with('-')) {
        fail(&format!("unknown option {} (the options are --json, --help, --version)", clean(x)));
    }
    match rest.first().map(|s| s.as_str()) {
        Some("scan") => {
            if let Some(x) = rest.get(2) {
                fail(&format!("unexpected argument {}: one folder per run (put a name with spaces in quotes)", clean(x)));
            }
            let path = PathBuf::from(rest.get(1).map(|s| s.as_str()).unwrap_or("."));
            check_path(&path);
            let fs = scan(&path);
            let checked = agentaudit::scan::checked(&path);
            let shown = clean(&path.to_string_lossy());
            // a scan that skipped something must never pass, and 1 would hide that it was incomplete
            let skipped = fs.iter().filter(|f| f.rule == "not-checked").count();
            let nothing = checked == 0 && skipped == 0 && fs.is_empty();
            if nothing && !is_project(&path) {
                eprintln!("0 files checked: nothing was checked, is this the right folder? ({shown})");
                exit(2);
            }
            if json { print_json(&fs) } else { print_table(&fs) }
            if nothing {
                eprintln!("0 files checked: no agent configuration found in {shown}");
            } else {
                eprintln!("{checked} file(s) checked");
            }
            if skipped > 0 {
                eprintln!("agentaudit: INCOMPLETE scan, {skipped} item(s) were not checked (see not-checked); exit 2");
                exit(2);
            }
            exit(if fs.iter().any(|f| f.sev == Sev::High) { 1 } else { 0 });
        }
        Some(x) if looks_like_url(x) => url_help(x),
        Some(x) => {
            let x = clean(x);
            let hint = if Path::new(&x).exists() { format!("agentaudit scan \"{x}\"") } else { "agentaudit scan <folder>".into() };
            fail(&format!("unknown command {x}; to check a folder run: {hint}\n\n{USAGE}"));
        }
        None => {
            eprintln!("{USAGE}");
            exit(2);
        }
    }
}
