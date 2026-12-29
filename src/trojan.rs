//! "Trojan Source": characters that change the order a reviewer sees source code in, while the compiler reads it as stored.
use crate::scan::{ignored, small_file};
use crate::{Finding, Sev};
use std::fs;
use std::path::{Path, PathBuf};

const SKIP: &[&str] = &[".git", "node_modules", "target", "Library", ".cache", ".cargo", ".rustup", ".npm", ".Trash", "venv", ".venv", "vendor", "vendored", "third_party", "third-party", "thirdparty", "bower_components", "Pods", "site-packages"];
// shortcut: enough for large projects; a repo over these gets a `source-not-checked` finding
const MAX_FILES: usize = 50_000;
const MAX_DEPTH: usize = 64;
const MAX_PATTERNS: usize = 1000;
const MAX_PER_FILE: usize = 20;

/// How a language writes comments and strings.
struct Syntax {
    line: &'static [&'static str],
    block: &'static [(&'static str, &'static str)],
    /// `'` starts a character or a lifetime, not a string of any length (Rust).
    chars: bool,
}

fn syntax(path: &Path) -> Option<Syntax> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    let s = |line, block| Some(Syntax { line, block, chars: false });
    match ext.as_str() {
        "rs" => Some(Syntax { line: &["//"], block: &[("/*", "*/")], chars: true }),
        "c" | "h" | "cc" | "cpp" | "cxx" | "hpp" | "hh" | "cs" | "java" | "kt" | "kts" | "scala" | "go" | "js" | "mjs" | "cjs" | "jsx" | "ts" | "mts" | "cts" | "tsx" | "swift" | "m" | "mm" | "dart" | "sol" | "zig" | "groovy" | "gradle" | "proto" => s(&["//"], &[("/*", "*/")]),
        "vue" | "svelte" => s(&["//"], &[("/*", "*/"), ("<!--", "-->")]),
        "php" => s(&["//", "#"], &[("/*", "*/")]),
        "py" | "pyw" | "pyi" => s(&["#"], &[("\"\"\"", "\"\"\""), ("'''", "'''")]),
        "rb" | "sh" | "bash" | "zsh" | "pl" | "pm" | "r" | "ex" | "exs" | "jl" | "nim" => s(&["#"], &[]),
        "ps1" | "psm1" => s(&["#"], &[("<#", "#>")]),
        "tf" => s(&["#", "//"], &[("/*", "*/")]),
        "lua" => s(&["--"], &[("--[[", "]]")]),
        "sql" => s(&["--"], &[("/*", "*/")]),
        "hs" | "elm" => s(&["--"], &[("{-", "-}")]),
        "ml" | "mli" | "fs" | "fsx" => s(&["//"], &[("(*", "*)")]),
        "clj" | "cljs" | "el" | "lisp" | "scm" => s(&[";"], &[]),
        "erl" | "hrl" => s(&["%"], &[]),
        _ => None,
    }
}

fn is_control(c: char) -> bool {
    matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// Every embedding, override and isolate is closed again, in order.
fn balanced(s: &str) -> bool {
    let mut open: Vec<bool> = vec![]; // true: an isolate
    for c in s.chars() {
        match c {
            '\u{202A}' | '\u{202B}' | '\u{202D}' | '\u{202E}' => open.push(false),
            '\u{2066}'..='\u{2068}' => open.push(true),
            '\u{202C}' => {
                if open.pop() != Some(false) {
                    return false;
                }
            }
            // PDI closes its isolate and whatever was left open inside it
            '\u{2069}' => loop {
                match open.pop() {
                    Some(true) => break,
                    Some(false) => {}
                    None => return false,
                }
            },
            _ => {}
        }
    }
    open.is_empty()
}

/// Byte ranges of the comments and strings, and whether each is a one-line string. One pass; a quote that is not closed ends with its line.
fn spans(text: &str, syn: &Syntax) -> Vec<(usize, usize, bool)> {
    let mut out = vec![];
    let mut i = 0;
    // for each quote, how far it is known to have no partner: without this, `\"\"\"...` takes quadratic time
    let mut unclosed = [0usize; 3];
    'next: while let Some(c) = text[i..].chars().next() {
        let rest = &text[i..];
        // block comments first: `--[[` also starts like a line comment
        for (open, close) in syn.block {
            if let Some(inside) = rest.strip_prefix(open) {
                let end = inside.find(close).map_or(text.len(), |e| i + open.len() + e + close.len());
                out.push((i, end, false));
                i = end;
                continue 'next;
            }
        }
        if syn.line.iter().any(|l| rest.starts_with(l)) {
            let end = rest.find('\n').map_or(text.len(), |e| i + e);
            out.push((i, end, false));
            i = end;
            continue;
        }
        let rust_char = syn.chars && c == '\'' && {
            let mut it = rest[1..].chars();
            !(it.next() == Some('\\') || it.next() == Some('\''))
        };
        if let Some(q) = ['"', '\'', '`'].iter().position(|&q| q == c).filter(|&q| !rust_char && i >= unclosed[q]) {
            let mut escaped = false;
            let mut end = None;
            let mut stop = text.len();
            for (k, d) in rest.char_indices().skip(1) {
                if escaped {
                    escaped = false;
                } else if d == '\\' {
                    escaped = true;
                } else if d == c {
                    end = Some(i + k + 1);
                    break;
                } else if d == '\n' && c != '`' {
                    stop = i + k;
                    break;
                }
            }
            // an unclosed quote is code: what follows it gets no excuse
            if let Some(end) = end {
                out.push((i, end, true));
                i = end;
                continue;
            }
            unclosed[q] = stop;
        }
        i += c.len_utf8();
    }
    out
}

/// The controls of one string can make its end look like code or a comment. One lone control, as in the test
/// value `"invoice<RLO>txt.exe"`, only garbles that value.
fn string_poses_as_code(s: &str) -> bool {
    !balanced(s) && s.chars().filter(|&c| is_control(c)).count() > 1 && ["//", "/*", "*/", "#", "--", "{", "}", ";", "&&", "||", "=="].iter().any(|m| s.contains(m))
}

/// `/[<LRE>-<RLO>]/`: a pattern that looks for these characters, with the range written out.
fn in_character_class(line: &str) -> bool {
    let c: Vec<char> = line.chars().collect();
    c.contains(&'[') && c.contains(&']') && c.windows(3).any(|w| is_control(w[0]) && w[1] == '-' && w[0] < w[2])
}

/// Lines (from 1) that read differently from what runs: a control character in code, an open one in a comment,
/// or a string that poses as code.
fn bad_lines(text: &str, syn: &Syntax) -> Vec<usize> {
    let spans = spans(text, syn);
    let mut out = vec![];
    let (mut start, mut next) = (0, 0);
    for (n, line) in text.split('\n').enumerate() {
        let end = start + line.len();
        while spans.get(next).is_some_and(|s| s.1 <= start) {
            next += 1;
        }
        if line.contains(is_control) && !in_character_class(line) {
            // controls act within one line, so each comment or string is judged by its part of this line
            let mut excused = 0;
            for &(a, b, string) in spans[next..].iter().take_while(|s| s.0 < end) {
                let part = &text[a.max(start)..b.min(end)];
                if if string { !string_poses_as_code(part) } else { balanced(part) } {
                    excused += part.chars().filter(|&c| is_control(c)).count();
                }
            }
            if line.chars().filter(|&c| is_control(c)).count() > excused {
                out.push(n + 1);
                if out.len() == MAX_PER_FILE {
                    break;
                }
            }
        }
        start = end + 1;
    }
    out
}

/// The patterns of one folder's `.gitignore`, with that folder's path from the root.
struct Ignore {
    prefix: String,
    pats: Vec<(bool, String)>,
}

fn read_ignore(dir: &Path, prefix: &str) -> Option<Ignore> {
    let p = dir.join(".gitignore");
    let text = small_file(&p).then(|| fs::read_to_string(&p).ok()).flatten()?;
    let pats = text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).take(MAX_PATTERNS)
        .map(|l| (l.starts_with('!'), l.trim_start_matches('!').to_string())).collect();
    Some(Ignore { prefix: prefix.into(), pats })
}

/// The last pattern that matches wins, so `!keep.js` brings a file back.
fn is_ignored(stack: &[Ignore], rel: &str) -> bool {
    let mut out = false;
    for ig in stack {
        let Some(local) = rel.strip_prefix(&ig.prefix) else { continue };
        for (not, pat) in &ig.pats {
            if out == *not && ignored(std::slice::from_ref(pat), local) {
                out = !*not;
            }
        }
    }
    out
}

struct Walk {
    files: Vec<PathBuf>,
    stack: Vec<Ignore>,
    seen: usize,
    cut: bool,
}

fn walk(dir: &Path, rel: &str, depth: usize, w: &mut Walk) {
    let Ok(rd) = fs::read_dir(dir) else { return }; // the config walk reports unreadable folders
    let mut entries: Vec<_> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    let pushed = read_ignore(dir, rel).map(|i| w.stack.push(i)).is_some();
    for p in entries {
        w.seen += 1;
        if w.seen > MAX_FILES * 4 || w.files.len() >= MAX_FILES {
            w.cut = true;
            break;
        }
        let Some(name) = p.file_name().map(|n| n.to_string_lossy().into_owned()) else { continue };
        let Ok(m) = fs::symlink_metadata(&p) else { continue };
        let r = format!("{rel}{name}");
        if m.is_dir() {
            if !SKIP.contains(&name.as_str()) && !is_ignored(&w.stack, &r) {
                if depth < MAX_DEPTH {
                    walk(&p, &format!("{r}/"), depth + 1, w);
                } else {
                    w.cut = true;
                }
            }
        } else if m.is_file() && syntax(&p).is_some() && !is_ignored(&w.stack, &r) {
            w.files.push(p);
        }
    }
    if pushed {
        w.stack.pop();
    }
}

fn finding(sev: Sev, file: String, line: usize, rule: &'static str, msg: &str, fix: &str) -> Finding {
    Finding { sev, file, line, rule, msg: msg.into(), fix: fix.into() }
}

/// Look through the source files of the project under `root`.
pub fn check_sources(root: &Path, out: &mut Vec<Finding>) {
    let mut w = Walk { files: vec![], stack: vec![], seen: 0, cut: false };
    let single = root.is_file();
    if single {
        if syntax(root).is_some() {
            w.files.push(root.to_path_buf());
        }
    } else {
        walk(root, "", 0, &mut w);
    }
    let base = if single { root.parent().unwrap_or(root) } else { root };
    let rel = |p: &Path| p.strip_prefix(base).unwrap_or(p).to_string_lossy().replace(std::path::MAIN_SEPARATOR, "/");
    if w.cut {
        out.push(finding(Sev::Low, ".".into(), 1, "source-not-checked", "too many source files or folders: some were not checked for reordering characters", "scan the subfolders one by one"));
    }
    for f in &w.files {
        let Some(syn) = syntax(f) else { continue };
        if !small_file(f) {
            // a skill script over the limit already has a `not-checked` finding
            if out.iter().any(|x| x.rule == "not-checked" && x.file == rel(f)) {
                continue;
            }
            out.push(finding(Sev::Low, rel(f), 1, "source-not-checked", "source file over 2 MB: not checked for reordering characters", "look at it by hand if it is not a build output"));
            continue;
        }
        let Ok(bytes) = fs::read(f) else { continue };
        let text = String::from_utf8_lossy(&bytes);
        // Qt translation files share the `.ts` extension
        if !text.contains(is_control) || f.extension().is_some_and(|e| e == "ts") && text.trim_start_matches('\u{FEFF}').starts_with('<') {
            continue;
        }
        for line in bad_lines(&text, &syn) {
            // test data for exactly this attack is normal in compilers and linters
            // and nobody reviews a line of a build output by eye
            let long = text.lines().nth(line - 1).is_some_and(|l| l.len() > 5000);
            let sev = if long || crate::scan::is_test_path(&rel(f)) { Sev::Medium } else { Sev::High };
            out.push(finding(sev, rel(f), line, "trojan-source", "direction-changing characters in source code: this line reads differently from what the computer runs", "delete the characters, then read the line again; do not trust a review made before that"));
        }
    }
}
