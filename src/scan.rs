//! File discovery (by name only) and orchestration. Reads files; never executes or connects.
use crate::checks::check_json;
use crate::json;
use crate::secrets::scan_line;
use crate::{Finding, Sev};
use std::fs;
use std::path::{Path, PathBuf};

const AGENT_DIRS: &[&str] = &[".claude", ".cursor", ".codex", ".gemini", ".windsurf", ".continue", ".roo", ".cline"];
const SKIP_DIRS: &[&str] = &[".git", "node_modules", "target", "Library", ".cache", ".cargo", ".rustup", ".npm", ".Trash", "venv", ".venv"];
const NAMES: &[&str] = &[".mcp.json", "mcp.json", "claude_desktop_config.json", ".claude.json", "CLAUDE.md", "AGENTS.md", "GEMINI.md", ".aider.conf.yml"];
const MAX_BYTES: u64 = 2 * 1024 * 1024;

fn is_env(n: &str) -> bool {
    n == ".env" || n.starts_with(".env.") || n.ends_with(".env")
}
fn is_env_template(n: &str) -> bool {
    n.ends_with(".example") || n.ends_with(".sample") || n.ends_with(".template")
}

fn small_file(p: &Path) -> bool {
    fs::metadata(p).map(|m| m.is_file() && m.len() <= MAX_BYTES).unwrap_or(false)
}

fn walk(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    let mut v: Vec<_> = rd.flatten().map(|e| e.path()).collect();
    v.sort();
    for p in v {
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        let Ok(ft) = fs::symlink_metadata(&p).map(|m| m.file_type()) else { continue };
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            if AGENT_DIRS.contains(&name.as_str()) {
                // top-level files only (+ cursor rules); skips transcripts, plugin caches, etc.
                let mut sub: Vec<_> = fs::read_dir(&p).map(|r| r.flatten().map(|e| e.path()).collect()).unwrap_or_default();
                sub.sort();
                for f in sub {
                    if small_file(&f) {
                        out.push(f);
                    } else if f.ends_with("rules") {
                        let mut rs: Vec<_> = fs::read_dir(&f).map(|r| r.flatten().map(|e| e.path()).collect()).unwrap_or_default();
                        rs.sort();
                        out.extend(rs.into_iter().filter(|r| small_file(r)));
                    }
                }
            } else if depth < 8 && !SKIP_DIRS.contains(&name.as_str()) {
                walk(&p, depth + 1, out);
            }
        } else if (NAMES.contains(&name.as_str()) || is_env(&name) || name.starts_with(".aider")) && small_file(&p) {
            out.push(p);
        }
    }
}

/// Tiny .gitignore matcher: `*` wildcard, leading `/`, trailing `/`; negation and `**` not supported.
fn glob(p: &[u8], s: &[u8]) -> bool {
    match (p.first(), s.first()) {
        (None, None) => true,
        (Some(b'*'), _) => glob(&p[1..], s) || (!s.is_empty() && glob(p, &s[1..])),
        (Some(a), Some(b)) if a == b => glob(&p[1..], &s[1..]),
        _ => false,
    }
}
fn ignored(pats: &[String], rel: &str) -> bool {
    let base = rel.rsplit('/').next().unwrap_or(rel);
    pats.iter().any(|p| {
        let p = p.trim_start_matches('/').trim_end_matches('/');
        if p.contains('/') {
            glob(p.as_bytes(), rel.as_bytes()) || rel.starts_with(&format!("{p}/"))
        } else {
            glob(p.as_bytes(), base.as_bytes()) || rel.split('/').any(|c| glob(p.as_bytes(), c.as_bytes()))
        }
    })
}

fn rel(root: &Path, p: &Path) -> String {
    p.strip_prefix(root).unwrap_or(p).to_string_lossy().to_string()
}

pub fn scan(root: &Path) -> Vec<Finding> {
    let mut files = vec![];
    if root.is_file() {
        files.push(root.to_path_buf());
    } else {
        walk(root, 0, &mut files);
    }
    let base = if root.is_file() { root.parent().unwrap_or(root) } else { root };
    let gi_path = base.join(".gitignore");
    let is_repo = base.join(".git").exists() || gi_path.exists();
    let pats: Vec<String> = fs::read_to_string(&gi_path)
        .map(|s| s.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('!')).map(String::from).collect())
        .unwrap_or_default();

    let mut out: Vec<Finding> = vec![];
    for f in &files {
        let r = rel(base, f);
        let name = f.file_name().unwrap().to_string_lossy().to_string();
        let Ok(text) = fs::read_to_string(f) else { continue };
        let env_ignored = is_env(&name) && !is_env_template(&name) && ignored(&pats, &r);
        for (i, l) in text.lines().enumerate() {
            for (kind, len, strong) in scan_line(l) {
                let (sev, rule, fix) = if env_ignored {
                    (Sev::Low, "secret-in-ignored-env", "ok if never committed; note any agent run here can read it")
                } else if strong {
                    (Sev::High, "secret", "rotate the key, move it to your OS keychain or env, reference it by name")
                } else {
                    (Sev::Medium, "secret-possible", "check whether this is a secret; if so rotate and move it out")
                };
                out.push(Finding { sev, file: r.clone(), line: i + 1, rule, msg: format!("{kind} ({len} chars)"), fix: fix.into() });
            }
        }
        if name.ends_with(".json") {
            match json::parse(&text) {
                Ok(n) => check_json(&r, &n, &mut out),
                Err((line, m)) => out.push(Finding { sev: Sev::Low, file: r.clone(), line, rule: "parse", msg: format!("not parsed as JSON ({m}); structural checks skipped"), fix: "fix the syntax (comments/trailing commas are unsupported by this tool)".into() }),
            }
        }
        if is_repo && is_env(&name) && !is_env_template(&name) && !ignored(&pats, &r) {
            out.push(Finding { sev: Sev::High, file: r.clone(), line: 1, rule: "gitignore-env", msg: format!("{name} exists but is not in .gitignore"), fix: "add `.env*` (and `!.env.example`) to .gitignore".into() });
        }
        if is_repo && r.ends_with(".claude/settings.local.json") && !ignored(&pats, &r) {
            out.push(Finding { sev: Sev::Medium, file: r.clone(), line: 1, rule: "gitignore-agent-state", msg: "settings.local.json is per-user but not in .gitignore".into(), fix: "add `.claude/settings.local.json` to .gitignore".into() });
        }
        if is_repo && name.starts_with(".aider") && !name.ends_with(".conf.yml") && !ignored(&pats, &r) {
            out.push(Finding { sev: Sev::Medium, file: r.clone(), line: 1, rule: "gitignore-agent-state", msg: format!("{name} (chat history) is not in .gitignore"), fix: "add `.aider*` to .gitignore".into() });
        }
    }
    // one literal-secret finding per line: the structural one wins
    let keep: Vec<bool> = out.iter().map(|f| {
        !(f.rule.starts_with("secret") && out.iter().any(|g| g.rule == "mcp-literal-secret" && g.file == f.file && g.line == f.line))
    }).collect();
    let mut k = keep.into_iter();
    out.retain(|_| k.next().unwrap());
    out.sort_by(|a, b| b.sev.cmp(&a.sev).then(a.file.cmp(&b.file)).then(a.line.cmp(&b.line)));
    // dedupe: one finding per (file, line, rule family); secret rules share a family
    let mut seen = std::collections::HashSet::new();
    out.retain(|f| seen.insert((f.file.clone(), f.line, if f.rule.starts_with("secret") { "secret" } else { f.rule })));
    out
}
