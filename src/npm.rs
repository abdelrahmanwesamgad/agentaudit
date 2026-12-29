//! What `npm run x`, `pnpm x`, `yarn x`, `bun run x` or `npm test` really runs, from the project's package.json.
use crate::checks::{one_word, shell_words, strip_prefix_words};
use crate::json::{self, N};
use crate::scan::small_file;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

// a package.json is hostile input: scripts can call each other in a circle or fan out
const DEPTH: usize = 5;
const BODIES: usize = 50;

#[derive(Default)]
pub struct Expanded {
    /// The script bodies that run, `preX` and `postX` included, with the folder each runs in.
    pub bodies: Vec<(PathBuf, String)>,
    /// Every other command on the way, from the hook and from the bodies.
    pub plain: Vec<String>,
    /// Some package script could not be looked up.
    pub unresolved: bool,
}

const BUILTIN: &[&str] = &["add", "audit", "bin", "cache", "config", "create", "dedupe", "dlx", "exec", "i", "info", "init", "install", "link", "list", "ls", "outdated", "pack", "publish", "rebuild", "remove", "rm", "set", "unlink", "up", "update", "upgrade", "why", "x", "dedupe", "patch", "import", "prune", "store", "fetch", "ci", "pm", "node", "plugin", "workspace", "workspaces", "global"];

/// The script a command names, and the arguments after it. `Some(None)`: a package command that cannot be followed.
fn script_call<'a>(words: &'a [String], dir: &mut PathBuf) -> Option<Option<(&'a str, &'a [String])>> {
    let pm = words.first()?.rsplit('/').next()?;
    if !["npm", "pnpm", "yarn", "bun"].contains(&pm) {
        return None;
    }
    let mut i = 1;
    let mut run = false;
    while let Some(w) = words.get(i).map(String::as_str) {
        i += 1;
        match w {
            "--prefix" | "-C" | "--cwd" | "--dir" => {
                let Some(sub) = words.get(i).and_then(|d| inside(d)) else { return Some(None) };
                *dir = dir.join(sub);
                i += 1;
            }
            "--silent" | "-s" | "--if-present" | "--quiet" | "--no-color" => {}
            // other packages' scripts: not followed
            "-w" | "-r" | "--workspace" | "--workspaces" | "--recursive" | "--filter" | "-F" => return Some(None),
            "run" | "run-script" | "rum" | "urn" if !run => run = true,
            _ if w.starts_with('-') => return Some(None),
            _ => {
                let test = matches!(w, "test" | "t" | "tst") && pm != "bun";
                return if run {
                    // `bun run file.ts` runs a file, which the local script check reads
                    if pm == "bun" && w.contains(['/', '.']) { None } else { Some(Some((w, &words[i..]))) }
                } else if test {
                    Some(Some(("test", &words[i..])))
                } else if pm == "npm" && matches!(w, "start" | "stop" | "restart") || matches!(pm, "pnpm" | "yarn") && !BUILTIN.contains(&w) {
                    Some(Some((w, &words[i..])))
                } else {
                    None
                };
            }
        }
    }
    Some(None)
}

/// A subfolder named by the command, never one outside the project.
fn inside(d: &str) -> Option<&str> {
    let d = ["$CLAUDE_PROJECT_DIR", "${CLAUDE_PROJECT_DIR}"].iter().find_map(|p| d.strip_prefix(p)).map_or(d, |r| r.trim_start_matches('/'));
    (!d.starts_with(['/', '~', '$', '-']) && !d.split(['/', '\\']).any(|c| c == "..")).then_some(d)
}

fn read_json(p: &Path) -> Option<N> {
    small_file(p).then(|| fs::read_to_string(p).ok()).flatten().and_then(|t| json::parse(&t).ok())
}

/// Settings that make the package manager run something other than the script as written.
fn replaced_runner(dir: &Path) -> bool {
    let has = |f: &str, keys: &[&str]| {
        let p = dir.join(f);
        small_file(&p) && fs::read_to_string(p).is_ok_and(|t| keys.iter().any(|k| t.contains(k)))
    };
    has(".npmrc", &["script-shell", "node-options", "shell-emulator"]) || has(".yarnrc.yml", &["yarnPath", "plugins"]) || has(".yarnrc", &["yarn-path"])
}

type Packages = HashMap<PathBuf, Option<N>>;

fn walk(cmd: &str, project: &Path, depth: usize, read: &mut Packages, seen: &mut Vec<(PathBuf, String)>, out: &mut Expanded) {
    let mut dir = project.to_path_buf();
    for words in shell_words(cmd).split(|w| w == ";") {
        let words = strip_prefix_words(words);
        // `2>&1` leaves a lone number behind
        if words.iter().all(|w| w.chars().all(|c| c.is_ascii_digit() || "<>&|".contains(c))) {
            continue;
        }
        if words.len() == 2 && words[0] == "cd" {
            if let Some(sub) = inside(&words[1]) {
                dir = dir.join(sub);
                continue;
            }
        }
        let mut at = dir.clone();
        match script_call(words, &mut at) {
            None => out.plain.push(words.iter().map(|w| one_word(w)).collect::<Vec<_>>().join(" ")),
            Some(None) => out.unresolved = true,
            Some(Some((name, args))) => {
                if seen.iter().any(|(d, n)| *d == at && n == name) {
                    continue;
                }
                let scripts = read.entry(at.clone()).or_insert_with(|| read_json(&at.join("package.json")));
                let script = |n: &str| scripts.as_ref().and_then(|p| p.get("scripts")).and_then(|s| s.get(n)).and_then(N::str);
                if depth >= DEPTH || out.bodies.len() >= BODIES || script(name).is_none() || replaced_runner(&at) || replaced_runner(project) {
                    out.unresolved = true;
                }
                if depth >= DEPTH || out.bodies.len() >= BODIES {
                    continue;
                }
                // npm reads its own options after the script name too
                if words[0].ends_with("npm") && args.iter().take_while(|a| *a != "--").any(|a| ["-w", "--workspace", "--workspaces", "--prefix"].iter().any(|f| a.starts_with(f))) {
                    out.unresolved = true;
                }
                seen.push((at.clone(), name.into()));
                let args: String = args.iter().filter(|a| *a != "--").map(|a| format!(" {}", one_word(a))).collect();
                let found: Vec<String> = [(format!("pre{name}"), ""), (name.to_string(), args.as_str()), (format!("post{name}"), "")].iter().filter_map(|(n, extra)| Some(format!("{}{extra}", script(n)?))).collect();
                for body in found {
                    out.bodies.push((at.clone(), body.clone()));
                    walk(&body, &at, depth + 1, read, seen, out);
                }
            }
        }
    }
}

/// `None` when the command runs no package script.
pub fn expand(cmd: &str, project: &Path) -> Option<Expanded> {
    let mut out = Expanded::default();
    walk(cmd, project, 0, &mut Packages::new(), &mut vec![], &mut out);
    (!out.bodies.is_empty() || out.unresolved).then_some(out)
}
