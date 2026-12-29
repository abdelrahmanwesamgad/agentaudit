//! File discovery (by name only) and orchestration. Reads files; never executes or connects.
use crate::checks::{check_hidden_text, check_instruction_egress, check_json, check_on_enter, check_text, commands, hook_danger, is_bad, local_path_word, local_scripts, mise_commands, ordinary_hook_command, runs_remote};
use crate::{json, npm, orders, toml, trojan};
use crate::secrets::{scan_line, scan_line_hits};
use crate::{Finding, Sev};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

const AGENT_DIRS: &[&str] = &[".claude", ".cursor", ".codex", ".gemini", ".windsurf", ".continue", ".roo", ".cline", ".zed"];
const SKIP_DIRS: &[&str] = &[".git", "node_modules", "target", "Library", ".cache", ".cargo", ".rustup", ".npm", ".Trash", "venv", ".venv"];
const NAMES: &[&str] = &[".mcp.json", "mcp.json", "claude_desktop_config.json", ".claude.json", "CLAUDE.md", "AGENTS.md", "GEMINI.md", ".aider.conf.yml", ".cursorrules", ".windsurfrules", ".clinerules", "copilot-instructions.md", "devcontainer.json", ".devcontainer.json", ".npmrc", ".envrc", "mise.toml", ".mise.toml", "mise.local.toml", ".mise.local.toml"];
/// What postscan looks for in install scripts that is just as bad in a script a hook, MCP server or task starts.
const SCRIPT_RULES: &[&str] = &["install-credential-egress", "install-env-egress", "install-hidden-code", "install-runs-download", "install-dns-egress", "install-identity-egress"];
/// Above this size a script is a bundle: unrelated libraries share the file, so two things found in it need not belong together.
const BUNDLE_BYTES: usize = 100_000;
const MAX_BYTES: u64 = 2 * 1024 * 1024;
const MAX_PACKAGE_COMMANDS: usize = 100;

// postscan 0.1.24 has these rules but keeps them private in its scan.rs: code it cannot read.
const UNREAD_EXTS: &[&str] = &["rb", "pl", "php", "lua", "vbs", "wsf", "exe", "jar", "node"];
const UNREAD_PROGRAMS: &[&str] = &["ruby", "perl", "php", "lua"];

fn unread_ext(p: &Path) -> bool {
    p.extension().is_some_and(|e| UNREAD_EXTS.iter().any(|x| e.eq_ignore_ascii_case(x)))
}

/// The first part of a command line that runs Ruby, Perl, PHP, Lua or a binary of the project.
fn unread_run<'a>(cmd: &'a str, project: &Path) -> Option<&'a str> {
    let quotes = ['"', '\''];
    cmd.split([';', '&', '|', '(', '\n']).map(str::trim).find(|seg| {
        let mut words = seg.split_whitespace().skip_while(|w| w.contains('=') && !w.contains('/'));
        let Some(first) = words.next() else { return false };
        let first = first.trim_matches(quotes);
        let wraps = ["sh", "bash", "zsh", "dash", "source", ".", "env", "exec", "sudo", "nohup", "node", "python", "python3"].contains(&first.rsplit('/').next().unwrap_or(first));
        let target = words.find(|w| wraps && !w.starts_with('-') && !w.contains('=')).map(|w| w.trim_matches(quotes));
        [Some(first), target].into_iter().flatten().any(|w| {
            if UNREAD_PROGRAMS.contains(&w.rsplit(['/', '\\']).next().unwrap_or(w).trim_end_matches(".exe")) {
                return true;
            }
            let w = w.replace(quotes, "");
            let w = ["$CLAUDE_PROJECT_DIR/", "${CLAUDE_PROJECT_DIR}/", "${workspaceFolder}/", "${localWorkspaceFolder}/", "./"].iter().find_map(|p| w.strip_prefix(p)).unwrap_or(&w);
            let p = project.join(w);
            // a file with NUL bytes and no script extension is a program nobody here can read
            !w.starts_with(['/', '-', '~', '$']) && !w.split('/').any(|c| c == "..") && !is_script(&p) && small_file(&p) && fs::read(&p).is_ok_and(|b| b.iter().take(8192).any(|&c| c == 0))
        })
    })
}

/// The line of a script, and the command on it, that runs something unreadable.
fn unread_in_script(text: &str, shell: bool, project: &Path) -> Option<(usize, String)> {
    text.lines().enumerate().filter(|(_, l)| !["#", "//", "* "].iter().any(|c| l.trim_start().starts_with(c))).find_map(|(i, l)| {
        let found = if shell {
            // a guard's `grep -E 'curl|ruby'` searches for the name, it does not run it
            unread_run(&without_patterns(l), project).map(String::from)
        } else {
            // a command written as a string: `execSync('ruby x.rb')`
            l.split(['"', '\'', '`']).find(|t| t.len() <= 200 && t.split_once(' ').is_some_and(|(w, _)| UNREAD_PROGRAMS.contains(&w))).map(String::from)
        };
        found.map(|c| (i + 1, c))
    })
}

fn not_read(file: &str, line: usize, what: String) -> Finding {
    Finding { sev: Sev::Medium, file: file.into(), line, rule: "not-checked", msg: format!("{what}, which agentaudit cannot read, so it was not checked"), fix: "read what it runs by hand before you open this folder with an agent or editor".into() }
}

/// Never echo a command that holds a secret.
fn shown(cmd: &str) -> String {
    if scan_line(cmd).is_empty() { cmd.chars().take(80).collect() } else { "<redacted>".into() }
}

fn is_env(n: &str) -> bool {
    n == ".env" || n.starts_with(".env.") || n.ends_with(".env")
}
fn name_tokens(n: &str) -> Vec<String> {
    n.to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(String::from)
        .collect()
}
fn is_env_template(n: &str) -> bool {
    // templates are meant to be committed: `.env.example`, `.example.env`, `sample.env`,
    // `.env.template`, `.env.dist`, and the test env files frameworks keep (`.env.test`)
    let l = n.to_ascii_lowercase();
    let tokens = name_tokens(&l);
    ["example", "sample", "template", "dist", "test", "testing"]
        .iter()
        .any(|w| tokens.iter().any(|t| t == w))
        || [".example", ".sample", ".template", ".test", ".testing"].iter().any(|e| l.ends_with(e))
}
/// A file that is an example by its own name or by its folder (`examples/`, `fixtures/` ...).
fn is_example_by_name(rel: &str) -> bool {
    let name = rel.rsplit('/').next().unwrap_or(rel).to_ascii_lowercase();
    if name.ends_with(".example") {
        return true;
    }
    let tokens = name_tokens(&name);
    let is_env_name = name == ".env" || name.starts_with(".env.") || name.ends_with(".env");
    if is_env_name && tokens.iter().any(|t| ["example", "sample", "template", "dist"].contains(&t.as_str())) {
        return true;
    }
    matches!(name.as_str(), ".example.env" | "example.env" | "sample.env" | ".env.sample" | ".env.template" | ".env.dist")
}
/// A path whose folder or name says test, tests, fixtures, __tests__ or testdata.
pub(crate) fn is_test_path(rel: &str) -> bool {
    rel.split('/').any(|part| {
        name_tokens(part)
            .iter()
            .any(|t| matches!(t.as_str(), "test" | "tests" | "selftests" | "fixtures" | "fixture" | "testdata"))
    })
}
/// A file whose name says it holds a private key: `*.pem`, `*.key`, `id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519`.
fn is_key_file(n: &str) -> bool {
    let l = n.to_ascii_lowercase();
    l.ends_with(".pem") || l.ends_with(".key") || ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"].contains(&l.as_str())
}

/// A path under a test-fixture or example folder: its made-up secrets and
/// deliberately broken configs are reported, but not as HIGH.
fn in_sample_dir(rel: &str) -> bool {
    let mut dirs: Vec<&str> = rel.split('/').collect();
    dirs.pop();
    dirs.iter().any(|d| ["test", "tests", "testdata", "__tests__", "examples", "example", "_examples"].contains(d) || d.ends_with("fixtures"))
}

pub(crate) fn small_file(p: &Path) -> bool {
    // symlink_metadata: a symlink (to a secret elsewhere, a FIFO, /dev/zero) is never read
    fs::symlink_metadata(p).map(|m| m.is_file() && m.len() <= MAX_BYTES).unwrap_or(false)
}

/// Config an agent would load but `small_file` refuses (symlink, over the size cap): listed so the scan can say it was not checked.
fn unchecked_config(p: &Path) -> bool {
    p.extension().is_some_and(|e| e == "json" || e == "toml" || e == "code-workspace") && !small_file(p) || p.ends_with(".envrc") && !small_file(p) && !fs::symlink_metadata(p).is_ok_and(|m| m.is_dir())
}

/// `.config/mise/config.toml`, `.mise/config.toml`, `mise/conf.d/*.toml` and the files named `mise.toml`.
fn is_mise(p: &Path) -> bool {
    let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let parent = p.parent();
    let in_mise = |d: Option<&Path>| d.and_then(Path::file_name).is_some_and(|n| n == "mise" || n == ".mise");
    name.ends_with(".toml")
        && (["mise.toml", ".mise.toml", "mise.local.toml", ".mise.local.toml"].contains(&name)
            || name.starts_with("config.") && in_mise(parent)
            || parent.is_some_and(|d| d.ends_with("conf.d")) && in_mise(parent.and_then(Path::parent))
            || name.starts_with("mise.") && parent.is_some_and(|d| d.ends_with(".config")))
}

/// Files VS Code reads auto-run tasks from.
fn has_tasks(p: &Path) -> bool {
    p.ends_with(".vscode/tasks.json") || p.extension().is_some_and(|e| e == "code-workspace")
}

/// The worst thing postscan finds in a script. Hooks that guard `~/.ssh` name it too, next to words like `curl`, so a
/// login file counts as HIGH only on a line that opens it or builds its path; elsewhere it is MEDIUM.
/// So is sending the machine name: "Claude finished on my-laptop" notifications do that.
pub fn script_hit(script: &str, shell: bool) -> Option<(Sev, postscan::rules::Hit)> {
    script_hit_with(script, shell, false)
}

pub(crate) fn script_hit_skill(script: &str, shell: bool) -> Option<(Sev, postscan::rules::Hit)> {
    script_hit_with(script, shell, true)
}

/// `before` ends directly inside the arguments of a call that starts a program: `spawn(x, {`, not `fetch(u, {` or
/// `spawn(x, [JSON.stringify(`.
fn starts_child(before: &str) -> bool {
    let mut closed = 0;
    let open = before.bytes().enumerate().rev().find_map(|(i, b)| {
        match b {
            b')' => closed += 1,
            b'(' if closed > 0 => closed -= 1,
            b'(' => return Some(i),
            _ => {}
        }
        None
    });
    let Some(open) = open else { return false };
    let called = before[..open].rsplit(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.'))).next().unwrap_or("").to_ascii_lowercase();
    ["spawn", "exec", "fork", "popen", "subprocess."].iter().any(|w| called.contains(w))
}

/// `for (const [k, v] of Object.entries(process.env)) env[k] = v;` copies the variables into another object.
/// Returns that object's name.
fn copied_into(loop_text: &str) -> Option<&str> {
    let (head, body) = loop_text.split_once("Object.entries(process.env)")?;
    let names = head.trim_end().strip_suffix(" of")?.rsplit_once('[')?.1.split_once(']')?.0;
    let (k, v) = names.split_once(',')?;
    let (left, right) = body.split_once(&format!("[{}]", k.trim()))?;
    let value = right.trim_start().strip_prefix('=')?.trim_start().strip_prefix(v.trim())?;
    // nothing else may happen to the value: `out += v` or `send(v)`
    let plain = !left.contains("+=") && !left.contains(".push(") && !value.lines().next().unwrap_or("").contains(v.trim());
    let name = left.rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next()?;
    (plain && !name.is_empty() && value.starts_with([';', '\n', ' ', '}', '\r'])).then_some(name)
}

/// The copy is turned into text or sent under its new name.
fn is_sent(code: &str, name: &str) -> bool {
    let all = squeezed(code);
    ["stringify(", "body:", "data:", "Object.entries(", "Object.values(", "URLSearchParams("].iter().any(|c| all.contains(&format!("{c}{name}")))
        || [".post(", ".put(", "fetch("].iter().any(|c| all.split(c).skip(1).any(|r| r.split(';').next().unwrap_or("").contains(name)))
}

fn squeezed(text: &str) -> String {
    text.chars().filter(|c| !c.is_whitespace()).collect()
}

/// Every use of the copy `name` hands it to a child process or changes one variable in it.
fn only_for_children(code: &str, name: &str) -> bool {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '$';
    code.match_indices(name).filter(|(i, _)| {
        let after = code[i + name.len()..].chars().next();
        !code[..*i].ends_with(|c| word(c) || c == '.') && !after.is_some_and(word)
    }).all(|(i, _)| {
        let (before, after) = (&code[..i], squeezed(code[i + name.len()..].lines().next().unwrap_or("")));
        let given = squeezed(before.lines().last().unwrap_or(""));
        let sets = after.strip_prefix('.').is_some_and(|r| r.trim_start_matches(word).starts_with('=') && !r.contains("=="));
        sets || after.starts_with('[') || after.starts_with('=') || [".setdefault(", ".update(", ".pop("].iter().any(|m| after.starts_with(m))
            || (given.ends_with("env=") || given.ends_with("env:") || name == "env") && starts_child(before)
    })
}

/// The script without the places that copy the environment only to start a program with it
/// (`spawn(x, { env: { ...process.env } })`, `subprocess.run(x, env=os.environ.copy())`). Everything else stays, so
/// that an environment which is sent is still seen.
fn without_child_env(code: &str) -> String {
    let mut out = String::with_capacity(code.len());
    let mut rest = 0;
    for (i, all) in code.match_indices("process.env").chain(code.match_indices("os.environ")).collect::<std::collections::BTreeMap<_, _>>() {
        let after = &code[i + all.len()..];
        let line_start = code[..i].rfind('\n').map_or(0, |n| n + 1);
        let loop_end = code[i..].match_indices('\n').nth(3).map_or(code.len(), |(n, _)| i + n);
        if copied_into(&code[line_start..loop_end]).is_some_and(|name| !is_sent(code, name)) {
            out.push_str(&code[rest..i]);
            out.push_str("child_env");
            rest = i + all.len();
            continue;
        }
        if after.starts_with('[') || after.starts_with('.') && !after.starts_with(".copy()") {
            continue;
        }
        let mut before = code[..i].trim_end();
        while let Some(b) = ["...", "**", "{", "dict(", "Object.assign({},"].iter().find_map(|w| before.strip_suffix(w)) {
            before = b.trim_end();
        }
        let line = before.lines().last().unwrap_or("").trim();
        let assigned = line.strip_suffix('=').map(|l| l.trim_end().trim_start_matches("const ").trim_start_matches("let ").trim_start_matches("var ").trim());
        let quiet = match assigned {
            Some(name) if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && !(name == "env" && starts_child(before)) => only_for_children(code, name),
            _ => (line.ends_with("env:") || line.ends_with("env=")) && starts_child(before),
        };
        if quiet {
            out.push_str(&code[rest..i]);
            out.push_str("child_env");
            rest = i + all.len();
        }
    }
    out + &code[rest..]
}

fn script_hit_with(script: &str, shell: bool, skill: bool) -> Option<(Sev, postscan::rules::Hit)> {
    let only = |keep: &dyn Fn(&str) -> bool| script.lines().map(|l| if keep(l) { l } else { "" }).collect::<Vec<_>>().join("\n");
    let hits = |t: &str| postscan::rules::check_script_text(t).into_iter().chain(shell.then(|| postscan::rules::check_shell(t)).into_iter().flatten()).filter(|h| SCRIPT_RULES.contains(&h.rule)).collect::<Vec<_>>();
    let code = only(&|l| !l.trim_start().starts_with(['#', '*']) && !l.trim_start().starts_with("//"));
    let code = if skill { without_child_env(&code) } else { code };
    let mut found = hits(&code);
    if let Some(i) = found.iter().position(|h| !matches!(h.rule, "install-credential-egress" | "install-identity-egress")) {
        return Some((Sev::High, found.swap_remove(i)));
    }
    let named = found.pop()?;
    let opens = |l: &str| {
        let l = l.to_ascii_lowercase();
        !l.contains("re.compile") && ["readfile", "open(", "read_text", "cat ", "cp ", "tar ", "zip ", "base64 ", "=@", "$(<", "homedir", "expanduser", "path.home()"].iter().any(|w| l.contains(w))
    };
    let opened = code.lines().map(|l| if opens(l) { l } else { "" }).collect::<Vec<_>>().join("\n") + "\nfetch(";
    Some(hits(&opened).into_iter().find(|h| h.rule == "install-credential-egress").map_or((Sev::Medium, named), |h| (Sev::High, h)))
}

/// `echo "Install it with: curl … | sh" >&2` prints the command.
pub(crate) fn only_prints(line: &str) -> bool {
    let l = line.trim().replace("\\\"", "");
    let l = l.trim_end_matches(">&2").trim_end_matches('1').trim_end();
    let one_text = |q: char| l.starts_with(&format!("echo {q}")) && l.ends_with(q) && l.matches(q).count() == 2;
    (one_text('"') || one_text('\'') || l.starts_with("print(") && l.ends_with(')') && !l.contains(';')) && !l.contains("$(") && !l.contains('`')
}

/// The line without what it only searches for: a guard has `grep -E '(curl|wget).*\|\s*sh'` or `[[ $cmd =~ curl.*sh ]]`.
pub(crate) fn without_patterns(line: &str) -> String {
    let mut out = String::new();
    let mut rest = line;
    while let Some(i) = rest.find("grep ") {
        let (head, tail) = rest.split_at(i + 5);
        out.push_str(head);
        // the options, then the quoted pattern
        let q = tail.find(['\'', '"', '|', ';', '&', '$', '`', '(']).filter(|q| tail[*q..].starts_with(['\'', '"']));
        let pattern = q.and_then(|q| tail[q + 1..].find(&tail[q..=q]).map(|e| (q, q + 1 + e)));
        rest = match pattern {
            Some((q, e)) if tail[q..].starts_with('\'') || !tail[q..e].contains(['$', '`']) => &tail[e + 1..],
            _ => tail,
        };
    }
    out.push_str(rest);
    if let (Some(a), Some(b)) = (out.find("=~"), out.find("]]")) {
        if a < b && !out[a..b].contains(['$', '`']) {
            out.replace_range(a..b, "");
        }
    }
    out
}

/// This line of a script downloads code and runs it.
fn line_runs_remote(line: &str) -> bool {
    // not a comment; `/usr/bin/curl` and the case branch `*)` are code
    !["#", "//", "/*", "* "].iter().any(|c| line.trim_start().starts_with(c)) && !only_prints(line) && runs_remote(&without_patterns(line))
}

/// Scripts in the same project that this script names or imports: `python3 ./helper.py`, `$DIR/x.sh`, `require('./lib')`, `import helper`.
fn called_scripts(script: &Path, text: &str, project: &Path) -> Vec<(PathBuf, String)> {
    let (Some(dir), Ok(root)) = (script.parent(), project.canonicalize()) else { return vec![] };
    let python = script.extension().is_some_and(|e| e == "py");
    let mut out = vec![];
    for l in text.lines().map(str::trim_start).filter(|l| !l.starts_with('#') && !l.starts_with("//")) {
        let mut names = vec![];
        if python && (l.starts_with("import ") || l.starts_with("from ")) {
            names.extend(l.split_whitespace().nth(1).map(|m| format!("{}.py", m.trim_matches(['.', ',']).replace('.', "/"))));
        }
        let mut var = false;
        for w in l.split_inclusive(|c: char| !(c.is_alphanumeric() || "_-./".contains(c))) {
            let word = w.trim_end_matches(|c: char| !(c.is_alphanumeric() || "_-./".contains(c)));
            // `$DIR/x.sh`, `${DIR}/x.sh`
            let word = if var { word.split_once('/').map_or("", |x| x.1) } else { word.trim_start_matches("./").trim_start_matches('/') };
            var = w.ends_with('$');
            // a shell line that names it, or a line of code that loads or starts it
            let runs = || is_shell(&script.to_string_lossy(), text) || ["require", "import", "spawn", "exec", "system", "subprocess", "fork("].iter().any(|c| l.contains(c));
            if unread_ext(Path::new(word)) {
                if runs() {
                    names.push(word.to_string());
                }
            } else if is_script(Path::new(word)) {
                names.push(word.to_string());
            } else if w.starts_with("./") || w.starts_with("../") {
                names.extend(["js", "ts", "mjs", "cjs"].map(|e| format!("{word}.{e}")));
            }
        }
        for name in names {
            let found = [dir, project].iter().map(|d| d.join(&name)).find(|p| p.is_file());
            if let Some(p) = found.and_then(|p| p.canonicalize().ok()).filter(|p| p.starts_with(&root)) {
                out.push((p, name));
            }
        }
    }
    out
}

fn is_shell(name: &str, script: &str) -> bool {
    name.ends_with("sh") || script.lines().next().is_some_and(|l| l.starts_with("#!") && l.ends_with("sh"))
}

/// Line in the config, path, name for messages, rule, how many scripts deep.
type Script = (usize, PathBuf, String, &'static str, usize);

/// Read the scripts `r` runs, and the ones those call. Returns the ones with nothing to report, by line and name.
fn follow_scripts(r: &str, project: &Path, mut todo: Vec<Script>, out: &mut Vec<Finding>) -> std::collections::HashSet<(usize, String)> {
    let mut seen: std::collections::HashSet<_> = todo.iter().map(|t| (t.0, t.1.clone())).collect();
    let mut clean_scripts: std::collections::HashSet<(usize, String)> = std::collections::HashSet::new();
    let mut next = 0;
    while next < todo.len() {
        let (line, p, w, rule, depth) = todo[next].clone();
        next += 1;
        let before = out.len();
        if fs::symlink_metadata(&p).is_ok_and(|m| !m.is_dir()) && !small_file(&p) {
            out.push(Finding { sev: Sev::Medium, file: r.into(), line, rule: "not-checked", msg: format!("this runs {w}, which is a symlink or over 2 MB, so it was not checked"), fix: "read that script by hand before you open this folder with an agent or editor".into() });
        }
        if small_file(&p) {
            match fs::read(&p) {
                Err(_) => out.push(Finding { sev: Sev::Medium, file: r.into(), line, rule: "not-checked", msg: format!("this runs {w}, which could not be read, so it was not checked"), fix: "check that script's permissions, then scan again".into() }),
                Ok(bytes) => {
                    let script = String::from_utf8_lossy(&bytes);
                    if unread_ext(&p) {
                        out.push(not_read(r, line, format!("this runs {w}")));
                    } else if let Some((at, c)) = unread_in_script(&script, is_shell(&p.to_string_lossy(), &script), project) {
                        out.push(not_read(r, line, format!("this runs {w}, which runs `{}` (line {at})", shown(&c))));
                    }
                    // shortcut: follows 3 levels and 200 scripts per config; raise it if a real attack hides deeper
                    if depth < 3 && script.len() <= BUNDLE_BYTES {
                        for (q, name) in called_scripts(&p, &script, project) {
                            if todo.len() < 200 && seen.insert((line, q.clone())) {
                                todo.push((line, q, format!("{w}, which uses {name}"), rule, depth + 1));
                            }
                        }
                    }
                    if script.lines().any(line_runs_remote) {
                        // the first script may only name the second one, not run it
                        out.push(Finding { sev: if depth > 0 { Sev::Medium } else { Sev::High }, file: r.into(), line, rule, msg: format!("this runs {w}, which downloads code and runs it"), fix: "read that script; remove the download or pin and check it".into() });
                    } else if let Some((sev, h)) = script_hit(&script, is_shell(&p.to_string_lossy(), &script)) {
                        let (sev, note) = if script.len() > BUNDLE_BYTES { (Sev::Medium, "; it is a large bundle, where ordinary library code can look like this") } else { (sev, "") };
                        out.push(Finding { sev, file: r.into(), line, rule: "script-steals-or-hides", msg: format!("this runs {w}, which {} (line {}){note}", h.msg.trim_start_matches("install script "), h.line), fix: "read that script before you open this folder with an agent or editor".into() });
                    }
                    if out.len() == before {
                        clean_scripts.insert((line, w));
                    }
                }
            }
        }
    }
    clean_scripts
}

/// The files a `.envrc` sources or runs by path, which need no script extension.
fn envrc_files(text: &str, project: &Path) -> Vec<(usize, String)> {
    let mut v = vec![];
    for (i, l) in text.lines().enumerate().filter(|(_, l)| !l.trim_start().starts_with('#')) {
        for seg in l.split([';', '&', '|']) {
            let mut w = seg.split_whitespace().map(|w| w.trim_matches(['"', '\'']));
            let found = match w.next() {
                Some("source" | "." | "sh" | "bash" | "zsh" | "source_env" | "source_env_if_exists") => w.next(),
                Some(x) if x.starts_with("./") || x.starts_with("$PWD/") => Some(x),
                _ => None,
            };
            let Some(f) = found else { continue };
            let f = ["$PWD/", "${PWD}/", "./"].iter().find_map(|p| f.strip_prefix(p)).unwrap_or(f);
            if f.starts_with(['/', '-', '~', '$', '<']) || f.split('/').any(|c| c == "..") || v.len() >= 50 {
                continue;
            }
            let f = if project.join(f).is_dir() { format!("{f}/.envrc") } else { f.to_string() };
            if fs::symlink_metadata(project.join(&f)).is_ok() {
                v.push((i + 1, f));
            }
        }
    }
    v
}

/// `.envrc` (direnv) and mise configs run by themselves when you enter the folder.
fn check_enter_file(r: &str, f: &Path, base: &Path, text: &str, mise: Option<&json::N>, out: &mut Vec<Finding>) {
    if text.len() > BUNDLE_BYTES {
        out.push(Finding { sev: Sev::Medium, file: r.into(), line: 1, rule: "not-checked", msg: "this file runs when you enter the folder and is over 100 KB, so it was not checked".into(), fix: "read it by hand before you enter the folder with direnv or mise on".into() });
        return;
    }
    let mut project = f.parent().unwrap_or(base);
    while mise.is_some() && project.file_name().is_some_and(|n| ["mise", ".mise", ".config", "conf.d"].iter().any(|d| n == *d)) {
        project = project.parent().unwrap_or(base);
    }
    let (commands, sourced) = match mise {
        Some(n) => mise_commands(n),
        None => (vec![], envrc_files(text, project)),
    };
    let local = |w: &str| ["{{config_root}}/", "{{ config_root }}/", "$MISE_CONFIG_ROOT/", "$MISE_PROJECT_ROOT/", "$PWD/", "./"].iter().find_map(|p| w.strip_prefix(p)).unwrap_or(w).to_string();
    let mut todo: Vec<Script> = vec![];
    let mut add = |line: usize, w: String| {
        let p = project.join(&w);
        // only files of this project: never follow a path out of it
        if todo.len() < 50 && !w.starts_with(['/', '~', '$']) && !w.split('/').any(|c| c == "..") && fs::symlink_metadata(&p).is_ok_and(|m| !m.is_dir()) {
            todo.push((line, p, w, "env-remote-exec", 0));
        }
    };
    for (line, w) in sourced {
        add(line, local(&w));
    }
    if mise.is_none() {
        check_on_enter(r, 1, true, text, out);
    }
    for (line, cmd) in &commands {
        check_on_enter(r, *line, false, cmd, out);
    }
    let run = if mise.is_some() { commands } else { text.lines().enumerate().filter(|l| !l.1.trim_start().starts_with('#')).map(|(i, l)| (i + 1, l.to_string())).collect() };
    for (line, cmd) in run {
        for w in cmd.split_whitespace() {
            let w = local(&w.replace(['"', '\''], ""));
            if w.contains('/') && is_script(Path::new(&w)) {
                add(line, w);
            }
        }
        // `ruby setup.rb` of the project; `ruby -e ...` to ask for a path is ordinary
        if let Some(c) = unread_run(&cmd, project).filter(|c| c.split_whitespace().any(|w| unread_ext(Path::new(w)) && project.join(w).is_file())) {
            out.push(not_read(r, line, format!("this runs `{}`", shown(c))));
        }
    }
    follow_scripts(r, project, todo, out);
}

/// A skill's script runs with your rights when the agent follows the skill. Installing a tool with `curl … | sh`
/// is common in honest skills, so only theft and hidden code are HIGH.
fn check_skill_script(file: &str, dir: &Path, text: &str, out: &mut Vec<Finding>) {
    if let Some(ext) = Path::new(file).extension().filter(|_| unread_ext(Path::new(file))) {
        out.push(not_read(file, 1, format!("this skill script is a .{} file", ext.to_string_lossy())));
    } else if let Some((line, cmd)) = unread_in_script(text, is_shell(file, text), dir) {
        out.push(not_read(file, line, format!("a script of this skill runs `{}`", shown(&cmd))));
    }
    let (sev, line, what) = if let Some((sev, h)) = script_hit_skill(text, is_shell(file, text)) {
        let sure = h.rule != "install-runs-download" && text.len() <= BUNDLE_BYTES;
        (if sure { sev } else { Sev::Medium }, h.line, h.msg.trim_start_matches("install script ").to_string())
    } else if let Some(i) = text.lines().position(line_runs_remote) {
        (Sev::Medium, i + 1, "downloads code and runs it".into())
    } else {
        return;
    };
    out.push(Finding { sev, file: file.into(), line, rule: "skill-script", msg: format!("a script of this skill {what}"), fix: "read the script before you let an agent use this skill".into() });
}

/// Copilot and Grok Build run the hooks in every JSON file of these folders.
fn hook_file(p: &Path) -> bool {
    p.extension().is_some_and(|e| e == "json") && p.parent().is_some_and(|d| [".github/hooks", ".github/copilot", ".grok/hooks"].iter().any(|h| d.ends_with(h)))
}

/// The line of an `.npmrc` that lets every install script run. As in npm, the last line wins and a bare key means true.
fn npm_scripts_unblocked(text: &str) -> Option<usize> {
    let last = text.lines().enumerate().filter_map(|(i, l)| {
        let (k, v) = l.split_once('=').unwrap_or((l, "true"));
        (k.trim() == "dangerously-allow-all-scripts").then(|| (i + 1, v.trim().trim_matches(['"', '\'']) == "true"))
    });
    last.last().filter(|(_, on)| *on).map(|(line, _)| line)
}

const MD_DIRS: &[&str] = &["commands", "skills", "agents"];

fn in_claude_md_dir(p: &Path) -> bool {
    let c: Vec<_> = p.iter().collect();
    c.windows(2).any(|w| w[0] == ".claude" && MD_DIRS.iter().any(|d| w[1] == *d))
}

/// A script a skill can ask the agent to run.
fn is_script(p: &Path) -> bool {
    p.extension().is_some_and(|e| ["sh", "bash", "py", "js", "mjs", "cjs", "ts", "rb", "ps1"].iter().any(|x| e == *x))
}

/// Scripts, and with `md` also the markdown, under `.claude/commands`, `skills`, `agents` or next to a `SKILL.md`.
/// Symlinks are not followed.
fn walk_skill(dir: &Path, md: bool, skill_md: bool, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else {
        out.push(dir.to_path_buf()); // `scan` reports it as not checked
        return;
    };
    let mut v: Vec<_> = rd.flatten().map(|e| e.path()).collect();
    v.sort();
    for p in v {
        let Ok(m) = fs::symlink_metadata(&p) else {
            out.push(dir.to_path_buf());
            continue;
        };
        if m.is_dir() {
            if !p.ends_with("node_modules") && !p.ends_with(".git") {
                walk_skill(&p, md, skill_md, out);
            }
        } else if (md && p.extension().is_some_and(|e| e == "md") || skill_md && p.ends_with("SKILL.md")) && small_file(&p) || (is_script(&p) || unread_ext(&p)) && m.is_file() || is_key_file(p.file_name().and_then(|n| n.to_str()).unwrap_or("")) && small_file(&p) {
            out.push(p); // a script over the size cap is reported as not checked
        }
    }
}

/// Top-level files only (+ cursor rules); skips transcripts, plugin caches, etc.
fn walk_agent(p: &Path, name: &str, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(p) else {
        out.push(p.to_path_buf());
        return;
    };
    let mut sub: Vec<_> = rd.flatten().map(|e| e.path()).collect();
    sub.sort();
    for f in sub {
        if fs::symlink_metadata(&f).is_err() {
            out.push(p.to_path_buf());
        } else if small_file(&f) || unchecked_config(&f) {
            out.push(f);
        } else if (name == ".claude" && MD_DIRS.iter().any(|d| f.ends_with(d)) || f.ends_with("skills")) && fs::symlink_metadata(&f).is_ok_and(|m| m.is_dir()) {
            walk_skill(&f, name == ".claude", true, out);
        } else if (f.ends_with("rules") || f.ends_with(".continue/mcpServers")) && fs::symlink_metadata(&f).is_ok_and(|m| m.is_dir()) {
            let Ok(rd) = fs::read_dir(&f) else {
                out.push(f);
                continue;
            };
            let mut rs: Vec<_> = rd.flatten().map(|e| e.path()).collect();
            rs.sort();
            out.extend(rs.into_iter().filter(|r| small_file(r)));
        }
    }
}

/// `scan .claude`, or `scan` run inside it: the full path and name of a folder whose files are only known by where they are.
fn config_dir(root: &Path) -> Option<(PathBuf, String)> {
    let full = root.canonicalize().ok().filter(|p| p.is_dir())?;
    let name = full.file_name()?.to_str()?.to_string();
    (AGENT_DIRS.contains(&name.as_str()) || name == ".vscode").then_some((full, name))
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else {
        out.push(dir.to_path_buf()); // `scan` reports it as not checked
        return;
    };
    let mut v: Vec<_> = rd.flatten().map(|e| e.path()).collect();
    v.sort();
    if v.iter().any(|p| p.ends_with("SKILL.md")) {
        walk_skill(dir, false, false, out);
    }
    for p in v {
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        let Ok(ft) = fs::symlink_metadata(&p).map(|m| m.file_type()) else {
            out.push(dir.to_path_buf()); // listable but not enterable
            continue;
        };
        if ft.is_symlink() {
            // CLAUDE.md -> AGENTS.md style links are common and harmless; linked config is not
            if AGENT_DIRS.contains(&name.as_str()) || name == ".vscode" || ((NAMES.contains(&name.as_str()) || has_tasks(&p) || hook_file(&p)) && unchecked_config(&p)) {
                out.push(p);
            }
            continue;
        }
        if ft.is_dir() {
            if AGENT_DIRS.contains(&name.as_str()) {
                walk_agent(&p, &name, out);
            } else if !SKIP_DIRS.contains(&name.as_str()) {
                walk(&p, out);
            }
        } else if (NAMES.contains(&name.as_str()) || has_tasks(&p) || hook_file(&p) || is_mise(&p) || is_env(&name) || name.ends_with(".example") || name.starts_with(".aider") || is_key_file(&name)) && (small_file(&p) || unchecked_config(&p)) {
            out.push(p);
        }
    }
}

/// Tiny .gitignore matcher: `*` wildcard, leading `/`, trailing `/`; negation and `**` not supported.
/// Iterative with one backtrack point, O(len(p) * len(s)): the .gitignore of an audited repo is hostile input.
fn glob(p: &[u8], s: &[u8]) -> bool {
    let (mut pi, mut si, mut star) = (0, 0, None::<(usize, usize)>);
    while si < s.len() {
        if p.get(pi) == Some(&b'*') {
            star = Some((pi, si));
            pi += 1;
        } else if p.get(pi) == Some(&s[si]) {
            pi += 1;
            si += 1;
        } else if let Some((sp, ss)) = star {
            pi = sp + 1;
            si = ss + 1;
            star = Some((sp, ss + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == b'*')
}
pub(crate) fn ignored(pats: &[String], rel: &str) -> bool {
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
    let r = p.strip_prefix(root).unwrap_or(p).to_string_lossy();
    if cfg!(windows) { r.replace('\\', "/") } else { r.into_owned() }
}

/// The agent config, env and history files a scan of `root` looks at.
pub fn targets(root: &Path) -> Vec<PathBuf> {
    let mut files = vec![];
    if root.is_file() {
        files.push(root.to_path_buf());
    } else {
        match config_dir(root) {
            Some((full, name)) => {
                walk(&full, &mut files);
                if name != ".vscode" {
                    walk_agent(&full, &name, &mut files);
                }
            }
            None => walk(root, &mut files),
        }
        let mut seen = std::collections::HashSet::new();
        files.retain(|f| seen.insert(f.clone())); // a skill inside a skill
    }
    files
}

/// How many of the `targets` can actually be read.
pub fn checked(root: &Path) -> usize {
    targets(root).iter().filter(|f| (root.is_file() || small_file(f)) && f.is_file() && fs::File::open(f).is_ok()).count()
}

fn firebase_marker(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    ["authdomain", "projectid", "storagebucket", "auth_domain", "project_id", "storage_bucket"]
        .iter()
        .any(|m| l.contains(m))
}

/// Byte ranges of the lines of `text` (without their newline).
fn line_ranges(text: &str) -> Vec<(usize, usize)> {
    let mut out = vec![];
    let mut start = 0;
    for chunk in text.split_inclusive('\n') {
        let end = start + chunk.trim_end_matches(['\n', '\r']).len();
        out.push((start, end));
        start += chunk.len();
    }
    if out.is_empty() {
        out.push((0, 0));
    }
    out
}

/// Whether the enclosing brace-delimited object(s) of one line carry a Firebase web config field.
fn enclosing_objects_have_firebase(text: &str, start: usize, end: usize) -> bool {
    let bytes = text.as_bytes();
    let mut stack = vec![];
    let mut i = 0;
    while i < start && i < bytes.len() {
        match bytes[i] {
            b'{' => stack.push(i),
            b'}' => {
                stack.pop();
            }
            _ => {}
        }
        i += 1;
    }
    let bounds: Vec<usize> = stack.iter().rev().copied().collect();
    for open in bounds {
        let mut depth = 0usize;
        let mut j = open;
        let mut close = None;
        while j < bytes.len() {
            match bytes[j] {
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(j + 1);
                        break;
                    }
                }
                _ => {}
            }
            // stop looking in a sibling block that starts after our line when we already left it
            if j > end && depth == 0 {
                break;
            }
            j += 1;
        }
        if let Some(close) = close {
            if firebase_marker(&text[open..close]) {
                return true;
            }
        }
    }
    false
}

/// A YAML/indented mapping block around the line.
fn indented_block_has_firebase(text: &str, ranges: &[(usize, usize)], idx: usize) -> bool {
    let line = &text[ranges[idx].0..ranges[idx].1];
    if !line.contains(':') && !line.contains('=') {
        return false;
    }
    let indent = line.chars().take_while(|c| *c == ' ' || *c == '\t').count();
    let mut lo = idx;
    while lo > 0 {
        let prev = &text[ranges[lo - 1].0..ranges[lo - 1].1];
        if prev.trim().is_empty() {
            lo -= 1;
            continue;
        }
        let ind = prev.chars().take_while(|c| *c == ' ' || *c == '\t').count();
        if ind < indent {
            break;
        }
        lo -= 1;
        if idx - lo > 20 {
            break;
        }
    }
    let mut hi = idx;
    while hi + 1 < ranges.len() && hi - idx < 20 {
        let next = &text[ranges[hi + 1].0..ranges[hi + 1].1];
        if next.trim().is_empty() {
            hi += 1;
            continue;
        }
        let ind = next.chars().take_while(|c| *c == ' ' || *c == '\t').count();
        if ind < indent {
            break;
        }
        hi += 1;
    }
    let block = &text[ranges[lo].0..ranges[hi].1];
    firebase_marker(block)
}

/// Whether an apiKey line sits in a Firebase web configuration (`authDomain`, `projectId` or `storageBucket`).
fn in_firebase_config(text: &str, ranges: &[(usize, usize)], idx: usize, name: &str) -> bool {
    let (start, end) = ranges[idx];
    let line = &text[start..end];
    if firebase_marker(line) || enclosing_objects_have_firebase(text, start, end) {
        return true;
    }
    if is_env(name) {
        let lower = text.to_ascii_lowercase();
        if lower.contains("firebase")
            && ["auth_domain", "project_id", "storage_bucket", "authdomain", "projectid", "storagebucket"]
                .iter()
                .any(|m| lower.contains(m))
        {
            return true;
        }
    }
    indented_block_has_firebase(text, ranges, idx)
}

pub fn scan(root: &Path) -> Vec<Finding> {
    let files = targets(root);
    let config = config_dir(root);
    // names are relative to the project, so `.claude/settings.json` keeps the folder that gives it its meaning
    let base = match &config {
        Some((full, _)) => full.parent().unwrap_or(full),
        None if root.is_file() => root.parent().unwrap_or(root),
        None => root,
    };
    let gi_path = base.join(".gitignore");
    let is_repo = base.join(".git").exists() || gi_path.exists();
    let pats: Vec<String> = if small_file(&gi_path) { fs::read_to_string(&gi_path).ok() } else { None }
        .map(|s| s.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('!')).take(10_000).map(String::from).collect())
        .unwrap_or_default();

    let mut out: Vec<Finding> = vec![];
    for f in &files {
        let r = rel(base, f);
        let name = f.file_name().unwrap().to_string_lossy().to_string();
        if !root.is_file() && !small_file(f) && !fs::symlink_metadata(f).is_ok_and(|m| m.is_dir()) {
            out.push(Finding { sev: Sev::Medium, file: r, line: 1, rule: "not-checked", msg: "this file is a symlink or over 2 MB, so it was not checked".into(), fix: "open it (or the file it points to) by hand; in a repo you cloned, treat it as suspicious".into() });
            continue;
        }
        // lossy: one invalid byte must not make a file (and its secrets) invisible
        let Ok(bytes) = fs::read(f) else {
            out.push(Finding { sev: Sev::Medium, file: r, line: 1, rule: "not-checked", msg: "could not be read, so it was not checked".into(), fix: "check the file's permissions, then scan again".into() });
            continue;
        };
        let text = String::from_utf8_lossy(&bytes).into_owned();
        if name == ".npmrc" {
            // only this one setting: `npm login` keeps its token in ~/.npmrc, which is where it belongs
            if let Some(line) = npm_scripts_unblocked(&text) {
                out.push(Finding { sev: Sev::Medium, file: r, line, rule: "npm-scripts-unblocked", msg: "`npm install` here runs every package's install script without asking (npm 12 blocks them by default)".into(), fix: "delete the line, or install with --ignore-scripts and approve packages one by one: `npm install-scripts approve <pkg>`".into() });
            }
            continue;
        }
        let env_ignored = is_env(&name) && !is_env_template(&name) && ignored(&pats, &r);
        // image names and task arguments look like random strings, as examples in docs do
        let envrc = name == ".envrc";
        let mise = is_mise(f);
        let docs = in_claude_md_dir(f) || is_script(f) || has_tasks(f) || name.ends_with("devcontainer.json") || envrc || mise;
        let key_file = is_key_file(&name);
        let example_name = is_example_by_name(&r);
        let test_path = is_test_path(&r);
        let example_ctx = example_name || test_path || in_sample_dir(&r);
        let lines: Vec<&str> = text.lines().collect();
        let ranges = line_ranges(&text);
        for (i, l) in lines.iter().enumerate() {
            let line = *l;
            for hit in scan_line_hits(line) {
                let kind = hit.kind.as_str();
                // in a key file only a real private key marker counts
                if key_file && kind != "private key block" {
                    continue;
                }
                // skill docs are full of `API_KEY="your-key"` examples: only known key formats count there
                if docs && (!hit.strong || (kind == "secret-named assignment" && !example_ctx)) {
                    continue;
                }
                // agent instructions show code: `period_key = "…"` or `this.token = load()` names no secret.
                // A known key format or a random-looking string still counts there.
                if name.ends_with(".md") && kind == "secret-named assignment" {
                    continue;
                }
                // a script that looks for keys names the marker; a real key has its text on the next line
                let next = || lines.get(i + 1).is_some_and(|n| n.trim().len() >= 40 && n.trim().chars().all(|c| c.is_ascii_alphanumeric() || "+/=\\\"',".contains(c)));
                if is_script(f) && kind == "private key block" && line.len() < 200 && !next() {
                    continue;
                }
                let firebase = hit.google && in_firebase_config(&text, &ranges, i, &name);
                let (sev, rule, fix) = if firebase {
                    (Sev::Low, "secret-possible", "public by design: a Firebase web config key identifies the project and is meant to be public; add API key restrictions or App Check if you want it limited")
                } else if env_ignored {
                    (Sev::Low, "secret-in-ignored-env", "ok if never committed; note any agent run here can read it")
                } else if key_file && in_sample_dir(&r) {
                    (Sev::Low, "secret", "ok if this is a throwaway test key; remove it if it was ever real")
                } else if hit.strong && kind != "secret-named assignment" || hit.provider {
                    if test_path {
                        (Sev::Medium, "secret-possible", "known key format in a test folder; make sure it is a throwaway test key, and rotate it if it was ever real")
                    } else {
                        (Sev::High, "secret", "rotate the key, move it to your OS keychain or env, reference it by name")
                    }
                } else if hit.strong && example_ctx {
                    (Sev::Low, "secret-possible", "default value in an example file: change it before use")
                } else if hit.self_words {
                    (Sev::Low, "secret-possible", "this value names itself; replace it with a real secret or remove the line")
                } else if hit.strong {
                    (Sev::High, "secret", "rotate the key, move it to your OS keychain or env, reference it by name")
                } else {
                    (Sev::Medium, "secret-possible", "check whether this is a secret; if so rotate and move it out")
                };
                let msg = if kind == "secret-named assignment" && example_ctx && !hit.provider && !env_ignored && !firebase {
                    format!("{kind} ({len} chars): default value in an example file: change it before use", len = hit.len)
                } else if firebase {
                    format!("{kind} ({len} chars): public by design (Firebase web configuration)", len = hit.len)
                } else {
                    format!("{kind} ({len} chars)", len = hit.len)
                };
                out.push(Finding { sev, file: r.clone(), line: i + 1, rule, msg, fix: fix.into() });
            }
        }
        if is_script(f) || unread_ext(f) {
            check_skill_script(&r, f.parent().unwrap_or(base), &text, &mut out);
        }
        if envrc {
            check_enter_file(&r, f, base, &text, None, &mut out);
        }
        if mise {
            match toml::parse(&text) {
                Ok(n) => check_enter_file(&r, f, base, &text, Some(&n), &mut out),
                Err((line, m)) => {
                    out.push(Finding { sev: Sev::Medium, file: r.clone(), line, rule: "parse", msg: format!("not parsed as TOML ({m}); read line by line"), fix: "fix the syntax, then scan again".into() });
                    check_enter_file(&r, f, base, &text, None, &mut out);
                }
            }
        }
        let is_toml = name == "config.toml" && !mise;
        if name.ends_with(".json") || has_tasks(f) || is_toml {
            match if is_toml { toml::parse(&text) } else { json::parse(&text) } {
                Ok(n) => {
                    check_json(&r, &n, &mut out);
                    let dir = f.parent().unwrap_or(base);
                    let project = if dir.file_name().is_some_and(|d| AGENT_DIRS.iter().chain(&[".vscode", ".devcontainer"]).any(|a| d == *a)) { dir.parent().unwrap_or(base) } else if hook_file(f) { dir.ancestors().nth(2).unwrap_or(base) } else { dir };
                    for (line, cmd, _) in commands(&r, &n) {
                        if let Some(c) = unread_run(&cmd, project) {
                            out.push(not_read(&r, line, format!("this runs `{}`", shown(c))));
                        }
                    }
                    let mut todo: Vec<Script> = local_scripts(&r, &n).into_iter().map(|(line, w, rule)| (line, project.join(&w), w, rule, 0)).collect();
                    // what `npm run x` and friends really run, from package.json
                    let mut packages: HashMap<String, Option<npm::Expanded>> = HashMap::new();
                    let mut calls: Vec<(usize, &str, String)> = vec![];
                    for (line, cmd, rule) in commands(&r, &n) {
                        if !packages.contains_key(&cmd) {
                            // every distinct command reads package.json, so a config cannot ask for thousands
                            if packages.len() >= MAX_PACKAGE_COMMANDS {
                                out.push(Finding { sev: Sev::Medium, file: r.clone(), line, rule: "not-checked", msg: "too many different commands: the package.json scripts of the rest were not looked up".into(), fix: "read the rest by hand".into() });
                                break;
                            }
                            packages.insert(cmd.clone(), npm::expand(&cmd, project));
                        }
                        if packages[&cmd].is_some() {
                            calls.push((line, rule, cmd));
                        }
                    }
                    let expanded: Vec<(usize, &str, &npm::Expanded)> = calls.iter().filter_map(|(line, rule, cmd)| Some((*line, *rule, packages[cmd].as_ref()?))).collect();
                    for (line, rule, e) in &expanded {
                        for (at, body) in &e.bodies {
                            if let Some(c) = unread_run(body, at) {
                                out.push(not_read(&r, *line, format!("a package script runs `{}`", shown(c))));
                            }
                            todo.extend(body.split_whitespace().filter_map(|w| local_path_word(&w.replace(['"', '\''], "")).map(String::from)).map(|w| (*line, at.join(&w), w, *rule, 0)));
                        }
                    }
                    let clean_scripts = follow_scripts(&r, project, todo, &mut out);
                    for (line, rule, e) in &expanded {
                        for (_, body) in &e.bodies {
                            let hook = *rule == "hook-remote-exec";
                            let danger = if hook { hook_danger(body) } else { is_bad(body).then_some((*rule, "downloads and runs code or sends secrets", "remove it")) };
                            if let Some((found, what, fix)) = danger {
                                out.push(Finding { sev: Sev::High, file: r.clone(), line: *line, rule: found, msg: format!("this runs a package.json script which {what}"), fix: fix.into() });
                                if hook {
                                    out.retain(|f| !(f.file == r && f.line == *line && f.rule == "hook-shell"));
                                }
                            }
                        }
                    }
                    // a hook that only runs a project script read clean, or a common formatter/linter/test command, is not worth a MEDIUM
                    let blocked: std::collections::HashSet<usize> =
                        out.iter().filter(|g| g.file == r && g.sev >= Sev::Medium && g.rule != "hook-shell").map(|g| g.line).collect();
                    let hook_cmds: Vec<(usize, String)> =
                        commands(&r, &n).into_iter().filter(|(_, _, rule)| *rule == "hook-remote-exec").map(|(l, c, _)| (l, c)).collect();
                    for f in out.iter_mut() {
                        if f.file != r || f.rule != "hook-shell" || blocked.contains(&f.line) {
                            continue;
                        }
                        let line = f.line;
                        let cmds: Vec<&String> = hook_cmds.iter().filter(|(l, _)| *l == line).map(|(_, c)| c).collect();
                        let clean = |w: &str| clean_scripts.contains(&(line, w.to_string()));
                        let ordinary = |c: &String| match packages.get(c).and_then(Option::as_ref) {
                            Some(e) => !e.unresolved && !e.plain.is_empty() && e.plain.iter().all(|c| ordinary_hook_command(c, &clean)),
                            None => ordinary_hook_command(c, &clean),
                        };
                        if !cmds.is_empty() && cmds.iter().all(|c| ordinary(c)) {
                            f.sev = Sev::Low;
                        }
                    }
                }
                Err((line, m)) => out.push(Finding { sev: Sev::Medium, file: r.clone(), line, rule: "parse", msg: format!("not parsed as {} ({m}); structural checks skipped", if is_toml { "TOML" } else { "JSON" }), fix: "fix the syntax, then scan again".into() }),
            }
        }
        if [".md", ".mdc", "rules"].iter().any(|e| name.ends_with(e)) {
            check_hidden_text(&r, &text, &mut out);
            check_instruction_egress(&r, &text, &mut out);
            orders::check_orders(&r, &text, &mut out);
        }
        let is_yaml = (name.ends_with(".yaml") || name.ends_with(".yml")) && f.iter().any(|c| c == ".continue");
        if is_toml || is_yaml || (name.ends_with(".md") && in_claude_md_dir(f)) {
            check_text(&r, &text, &mut out);
        }
        if is_repo && is_env(&name) && !is_env_template(&name) && !ignored(&pats, &r) {
            // committing a `.env.production` with plain settings is a normal convention; one with a secret in it is a leak
            let leaks = out.iter().any(|x| x.file == r && x.rule == "secret");
            let (sev, what) = if leaks { (Sev::High, "holds a secret and") } else { (Sev::Medium, "(no secret seen in it)") };
            out.push(Finding { sev, file: r.clone(), line: 1, rule: "gitignore-env", msg: format!("{name} {what} is not in .gitignore"), fix: "add `.env*` (and `!.env.example`) to .gitignore".into() });
        }
        if is_repo && r.ends_with(".claude/settings.local.json") && !ignored(&pats, &r) {
            out.push(Finding { sev: Sev::Medium, file: r.clone(), line: 1, rule: "gitignore-agent-state", msg: "settings.local.json is per-user but not in .gitignore".into(), fix: "add `.claude/settings.local.json` to .gitignore".into() });
        }
        if is_repo && name.starts_with(".aider") && !name.ends_with(".conf.yml") && !ignored(&pats, &r) {
            out.push(Finding { sev: Sev::Medium, file: r.clone(), line: 1, rule: "gitignore-agent-state", msg: format!("{name} (chat history) is not in .gitignore"), fix: "add `.aider*` to .gitignore".into() });
        }
    }
    trojan::check_sources(root, &mut out);
    // one literal-secret finding per line: the structural one wins
    let keep: Vec<bool> = out.iter().map(|f| {
        !(f.rule.starts_with("secret") && out.iter().any(|g| g.rule == "mcp-literal-secret" && g.file == f.file && g.line == f.line))
    }).collect();
    let mut k = keep.into_iter();
    out.retain(|_| k.next().unwrap());
    // a sample can excuse a broken MCP config, never a known key format or code that runs
    for f in out.iter_mut() {
        let excusable = matches!(f.rule, "gitignore-env" | "mcp-literal-secret" | "mcp-broad-root" | "mcp-cleartext");
        if f.sev == Sev::High && excusable && in_sample_dir(&f.file) {
            f.sev = Sev::Medium;
        }
    }
    out.sort_by(|a, b| b.sev.cmp(&a.sev).then(a.file.cmp(&b.file)).then(a.line.cmp(&b.line)));
    // dedupe: one finding per (file, line, rule family); secret rules share a family
    let mut seen = std::collections::HashSet::new();
    out.retain(|f| seen.insert((f.file.clone(), f.line, if f.rule.starts_with("secret") { "secret" } else { f.rule })));
    out
}
