use agentaudit::{scan::scan, Finding, Sev};
use std::path::PathBuf;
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

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let json = args.iter().any(|a| a == "--json");
    let rest: Vec<&String> = args.iter().filter(|a| *a != "--json").collect();
    // a second folder or a mistyped option must not be dropped: the result would look clean for something never scanned
    if let Some(x) = rest.iter().skip(1).find(|a| a.starts_with('-')).or(rest.get(2)) {
        eprintln!("agentaudit: unexpected argument {} (one path per run)", clean(x));
        exit(2);
    }
    match rest.first().map(|s| s.as_str()) {
        Some("scan") => {
            let path = PathBuf::from(rest.get(1).map(|s| s.as_str()).unwrap_or("."));
            if !path.exists() {
                eprintln!("agentaudit: no such path: {}", path.display());
                exit(2);
            }
            let fs = scan(&path);
            if json { print_json(&fs) } else { print_table(&fs) }
            match agentaudit::scan::targets(&path).len() {
                0 => eprintln!("agentaudit: no agent config files found under {}, so nothing was checked", clean(&path.to_string_lossy())),
                n => eprintln!("{n} file(s) checked"),
            }
            exit(if fs.iter().any(|f| f.sev == Sev::High) { 1 } else { 0 });
        }
        Some("--version") => println!("agentaudit {}", env!("CARGO_PKG_VERSION")),
        _ => {
            eprintln!("usage: agentaudit scan [PATH] [--json]\nread-only; exit 1 if any HIGH finding, 2 on usage error");
            exit(2);
        }
    }
}
