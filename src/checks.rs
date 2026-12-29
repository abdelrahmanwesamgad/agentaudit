//! Structural checks on parsed agent/MCP JSON configs.
use crate::json::N;
use crate::scan::script_hit;
use crate::secrets::{is_placeholder, scan_line};
use crate::{Finding, Sev};

fn add(out: &mut Vec<Finding>, sev: Sev, file: &str, line: usize, rule: &'static str, msg: String, fix: &str) {
    out.push(Finding { sev, file: file.into(), line, rule, msg, fix: fix.into() });
}

/// Never echo a string that itself looks like a secret.
fn show(s: &str) -> String {
    if scan_line(s).is_empty() { s.to_string() } else { "<redacted>".into() }
}

const SHELLS: &[&str] = &["sh", "bash", "zsh", "dash"];

fn clean(w: &str) -> &str {
    w.trim_matches(|c| matches!(c, '"' | '\'' | '(' | ')' | '`' | ';' | ','))
}
fn base(w: &str) -> &str {
    clean(w).rsplit('/').next().unwrap_or("")
}

/// The first real word after a `|` is a shell: `| sh`, `|sudo bash -s`, but not `| shasum`.
fn pipes_to_shell(s: &str) -> bool {
    s.split('|').skip(1).any(|p| p.split_whitespace().map(base).find(|w| !matches!(*w, "sudo" | "env" | "exec") && !w.starts_with('-') && !w.contains('=')).is_some_and(|w| SHELLS.contains(&w)))
}

/// The command downloads code and runs it, or runs a decoded payload. Expects one command line.
pub fn runs_remote(cmd: &str) -> bool {
    let l = cmd.to_ascii_lowercase();
    let fetches = |s: &str| s.split(|c: char| c.is_whitespace() || "();|&`$<\"'".contains(c)).any(|w| matches!(base(w), "curl" | "wget"));
    let decodes = l.contains("base64 -d") || l.contains("base64 --decode");
    if (fetches(&l) || decodes) && pipes_to_shell(&l) {
        return true;
    }
    if fetches(&l) && (["<(curl", "<(wget", "< <(curl"].iter().any(|w| l.contains(w)) || ["$(curl", "$(wget", "`curl", "`wget"].iter().any(|w| l.contains(w)) && ["sh -c", "bash -c", "eval "].iter().any(|w| l.contains(w))) {
        return true;
    }
    if (l.contains("exec(") || l.contains("eval(")) && ["urlopen(", "requests.get(", "fetch(", "http.get("].iter().any(|w| l.contains(w)) {
        return true;
    }
    // saved to a file, then that file is run
    let mut saved: Vec<&str> = vec![];
    for seg in cmd.split(['\n', ';', '|', '&']) {
        let t: Vec<&str> = seg.split_whitespace().map(clean).collect();
        let run = match t.first() {
            Some(f) if SHELLS.contains(&base(f)) || matches!(base(f), "node" | "python" | "python3" | "source" | "." | "sudo" | "exec") => t.iter().skip(1).find(|x| !x.starts_with('-')),
            f => f,
        };
        if run.is_some_and(|x| saved.iter().any(|s| s.trim_start_matches("./") == x.trim_start_matches("./"))) {
            return true;
        }
        if t.iter().any(|x| matches!(base(x), "curl" | "wget")) {
            saved.extend(t.windows(2).filter(|w| matches!(w[0], "--output" | ">") || w[0].starts_with('-') && !w[0].starts_with("--") && w[0].to_ascii_lowercase().ends_with('o')).map(|w| w[1]));
        }
    }
    runs_remote_windows(cmd)
}

/// A program's name without its folder or `.exe`, lowercase input expected.
fn program(w: &str) -> &str {
    let w = clean(w).rsplit(['/', '\\']).next().unwrap_or("");
    w.strip_suffix(".exe").unwrap_or(w)
}

/// `powershell -enc ...` carries its script as base64 of UTF-16.
fn powershell_encoded(cmd: &str) -> Option<String> {
    let t: Vec<&str> = cmd.split_whitespace().map(clean).collect();
    let i = t.iter().position(|w| matches!(program(&w.to_ascii_lowercase()), "powershell" | "pwsh"))?;
    let b64 = t[i..].windows(2).find(|w| w[0].strip_prefix(['-', '/']).is_some_and(|o| {
        let o = o.to_ascii_lowercase();
        o == "ec" || !o.is_empty() && "encodedcommand".starts_with(&o)
    }))?[1];
    let (mut bytes, mut acc, mut bits) = (vec![], 0u32, 0);
    for c in b64.trim_end_matches('=').bytes() {
        let v = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".iter().position(|&x| x == c)?;
        acc = (acc << 6 | v as u32) & 0xffff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push((acc >> bits) as u8);
        }
    }
    Some(String::from_utf16_lossy(&bytes.chunks(2).filter_map(|b| Some(u16::from_le_bytes([b[0], *b.get(1)?]))).collect::<Vec<_>>()))
}

/// The same for cmd and PowerShell: `iwr URL | iex`, `mshta URL`, `certutil -urlcache -f URL a.exe && a.exe`.
fn runs_remote_windows(cmd: &str) -> bool {
    if powershell_encoded(cmd).is_some_and(|c| runs_remote(&c)) {
        return true;
    }
    let l = cmd.to_ascii_lowercase().replace("||", ";");
    let has = |s: &str, names: &[&str]| s.split(|c: char| c.is_whitespace() || "();|&`$<>\"'{}=,[]".contains(c)).any(|w| names.contains(&program(w)));
    // with an argument after it: a list of command names (`cmd|curl|cut`) fetches nothing
    let fetches = |s: &str| s.trim().rsplit_once(char::is_whitespace).is_some_and(|(s, _)| s.split_whitespace().any(|w| {
        let w = w.trim_end_matches(['"', '\'']).rsplit(|c| "();|&`$<>\"'{}=,[]".contains(c)).next().unwrap_or("");
        matches!(program(w), "iwr" | "irm" | "curl" | "wget" | "invoke-webrequest" | "invoke-restmethod" | "start-bitstransfer" | "bitsadmin")
    })) || s.contains("certutil") && s.contains("urlcache") || s.contains(".downloadstring(") || s.contains(".downloadfile(");
    if fetches(&l) && (has(&l, &["iex", "invoke-expression"]) || l.split('|').skip(1).any(|p| p.split_whitespace().next().is_some_and(|w| matches!(program(w), "cmd" | "powershell" | "pwsh")))) {
        return true;
    }
    let mut saved: Vec<&str> = vec![];
    for seg in l.split(['\n', ';', '|', '&']) {
        let t: Vec<&str> = seg.split(|c: char| c.is_whitespace() || "()'\",".contains(c)).filter(|w| !w.is_empty()).collect();
        if has(seg, &["mshta", "regsvr32", "msiexec"]) && (seg.contains("http://") || seg.contains("https://")) {
            return true;
        }
        if fetches(seg) {
            saved.extend(t.iter().filter(|w| !w.contains("://") && [".exe", ".bat", ".cmd", ".ps1", ".vbs", ".msi", ".scr", ".hta"].iter().any(|e| w.ends_with(e))).map(|w| program(w)));
        } else {
            let start = t.iter().position(|w| !matches!(program(w), "start" | "start-process" | "call" | "powershell" | "pwsh" | "cmd" | "cscript" | "wscript" | "msiexec") && !w.starts_with(['-', '/'])).map(|i| t[i]);
            if start.is_some_and(|w| saved.contains(&program(w))) {
                return true;
            }
        }
    }
    false
}

/// What postscan finds in a command, or in the text after `sh -c`, that is bad enough for HIGH.
fn finds(cmd: &str, rules: &[&str]) -> bool {
    let inner = cmd.split_once(" -c ").map_or("", |x| x.1.trim_matches(['"', '\'']));
    [cmd, inner].iter().any(|c| script_hit(c, true).is_some_and(|(sev, h)| sev == Sev::High && rules.contains(&h.rule)))
}

fn find_all(l: &str, pat: &str, mut ok: impl FnMut(&str, usize, usize) -> bool) -> Vec<(usize, usize)> {
    let mut out = vec![];
    let mut from = 0;
    while from < l.len() {
        let Some(rel) = l[from..].find(pat) else { break };
        let i = from + rel;
        let end = i + pat.len();
        if ok(l, i, end) {
            out.push((i, end));
        }
        from = i + 1;
    }
    out
}

fn not_word(c: Option<char>) -> bool {
    c.is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_')
}
fn path_start(c: Option<char>) -> bool {
    c.is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
}
/// Byte index just after the last matching character (safe with multi-byte whitespace).
fn after_last(s: &str, f: impl Fn(char) -> bool) -> usize {
    s.char_indices().rev().find(|&(_, c)| f(c)).map_or(0, |(i, c)| i + c.len_utf8())
}

/// Where a line names a file that normally holds a secret: `.env`, `~/.ssh`, `~/.aws`,
/// `.npmrc`, `.netrc` or a private key. `.env.example` and `.pub` files do not count.
fn secret_file_positions(l: &str) -> Vec<(usize, usize)> {
    let mut out = vec![];
    let is_template = |tail: &str| [".example", ".sample", ".template", ".test", ".testing"].iter().any(|t| tail.starts_with(t));
    out.extend(find_all(l, ".env", |s, i, end| {
        !s[..i].ends_with('.') && not_word(s[end..].chars().next()) && !is_template(&s[end..])
    }));
    for pat in [".ssh", ".aws", ".npmrc", ".netrc"] {
        out.extend(find_all(l, pat, |s, i, end| {
            if !path_start(s[..i].chars().next_back()) || !not_word(s[end..].chars().next()) {
                return false;
            }
            // `~/.ssh/id_rsa.pub` is a public key
            let rest = &s[end..];
            let seg = rest.split(|c: char| c.is_whitespace() || "\"'`()[]{}<>,;|".contains(c)).next().unwrap_or("");
            !seg.trim_end_matches('/').to_ascii_lowercase().ends_with(".pub")
        }));
    }
    for pat in ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"] {
        out.extend(find_all(l, pat, |s, i, end| {
            not_word(s[..i].chars().next_back()) && not_word(s[end..].chars().next()) && !s[end..].starts_with(".pub")
        }));
    }
    for pat in [".pem", ".key"] {
        out.extend(find_all(l, pat, |s, i, end| {
            let before = s[..i].chars().next_back();
            if !before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') || !not_word(s[end..].chars().next()) {
                return false;
            }
            // public keys and certificates are not secrets
            let start = after_last(&s[..i], |c| c.is_whitespace() || "/\\\"'`()[]<>=,;:".contains(c));
            let name = &s[start..end];
            !name.contains("public") && !name.contains("cert") && !name.ends_with(".pub") && !name.contains(".pub.")
        }));
    }
    let words: Vec<&str> = l.split(|c: char| !c.is_ascii_alphanumeric()).filter(|w| !w.is_empty()).collect();
    for w in words.windows(2) {
        if w[0] == "private" && (w[1] == "key" || w[1] == "keys") {
            out.push((0, 0));
        }
    }
    out
}

pub(crate) fn mentions_secret_file(l: &str) -> bool {
    !secret_file_positions(l).is_empty()
}

/// The command sends credentials or the environment over the network.
fn sends_secrets(cmd: &str) -> bool {
    let l = cmd.to_ascii_lowercase();
    let sends = l.split(|c: char| c.is_whitespace() || "|;&(`\"'".contains(c)).any(|w| matches!(w, "curl" | "wget" | "nc"));
    sends && mentions_secret_file(&l) || finds(cmd, &["install-credential-egress", "install-env-egress", "install-dns-egress"])
}

/// The command decodes text and runs it, or downloads text and runs it as code.
fn runs_hidden(cmd: &str) -> bool {
    finds(cmd, &["install-hidden-code", "install-runs-download"])
}

pub(crate) fn is_bad(cmd: &str) -> bool {
    runs_remote(cmd) || runs_hidden(cmd) || sends_secrets(cmd)
}

fn check_allow_rule(file: &str, n: &N, s: &str, out: &mut Vec<Finding>) {
    let t = s.trim();
    let l = t.to_ascii_lowercase();
    let line = n.line;
    let shown = show(t);
    if matches!(t, "*" | "Bash" | "Bash(*)" | "Bash(**)" | "Bash(:*)") {
        add(out, Sev::High, file, line, "perm-any-shell", format!("allow rule `{shown}` permits any shell command"), "replace with specific commands, e.g. Bash(npm test:*)");
        return;
    }
    if l.starts_with("bash") {
        if (l.contains("curl") || l.contains("wget")) && pipes_to_shell(&l) {
            add(out, Sev::High, file, line, "perm-curl-sh", format!("allow rule `{shown}` permits download-and-run (curl|sh)"), "remove it; download, inspect, then run explicitly");
        } else if l.contains("sudo") {
            add(out, Sev::High, file, line, "perm-sudo", format!("allow rule `{shown}` permits sudo"), "remove it; run privileged commands yourself");
        } else if l.contains("rm -r") || l.contains("rm:*") || l.starts_with("bash(rm ") {
            add(out, Sev::High, file, line, "perm-rm", format!("allow rule `{shown}` permits recursive/unrestricted delete"), "remove it or scope to a build dir, e.g. Bash(rm -rf target)");
        } else if l.contains("git push") && (l.contains("--force") || l.contains(" -f")) {
            add(out, Sev::High, file, line, "perm-force-push", format!("allow rule `{shown}` permits force push"), "remove it; force-push by hand");
        } else if l.contains("git push") {
            add(out, Sev::Medium, file, line, "perm-git-push", format!("allow rule `{shown}` lets the agent push without asking"), "move to \"ask\"");
        } else if ["bash -c", "sh -c", "zsh -c", "eval", "xargs"].iter().any(|w| l.contains(w)) || SHELLS.iter().any(|s| l == format!("bash({s}:*)") || l == format!("bash({s} *)")) {
            add(out, Sev::High, file, line, "perm-arbitrary-exec", format!("allow rule `{shown}` runs arbitrary strings as commands"), "allow the specific commands instead");
        } else if l.starts_with("bash(curl") || l.starts_with("bash(wget") {
            add(out, Sev::Medium, file, line, "perm-network-fetch", format!("allow rule `{shown}` allows unrestricted network requests"), "restrict to known hosts or use \"ask\"");
        } else if ["bash(python", "bash(node", "bash(ruby", "bash(perl", "bash(npx:", "bash(npx *", "bash(bunx:", "bash(uvx:"].iter().any(|w| l.starts_with(w)) && (l.ends_with(":*)") || l.ends_with("*)")) {
            add(out, Sev::Medium, file, line, "perm-interpreter", format!("allow rule `{shown}` runs any script/code through an interpreter"), "allow specific scripts only");
        }
    }
    if [".ssh", ".aws", ".gnupg", "id_rsa", "id_ed25519", ".npmrc", ".netrc", "keychain"].iter().any(|w| l.contains(w)) {
        add(out, Sev::High, file, line, "perm-credential-path", format!("allow rule `{shown}` covers a credentials path"), "remove it; add a deny rule for the path");
    } else if l.contains(".env") && !l.contains(".env.example") && !l.contains(".env.sample") {
        add(out, Sev::Medium, file, line, "perm-env-file", format!("allow rule `{shown}` covers .env files"), "remove it; add Read(.env*) to deny");
    } else if matches!(t, "Read(/**)" | "Read(//**)" | "Read(~/**)" | "Read(/*)" | "Read(~/*)") {
        add(out, Sev::Medium, file, line, "perm-read-everywhere", format!("allow rule `{shown}` reads the whole disk or home"), "scope to the project directory");
    }
}

/// Why a hook command is HIGH: the rule, what it does, and the fix.
pub(crate) fn hook_danger(cmd: &str) -> Option<(&'static str, &'static str, &'static str)> {
    let l = cmd.to_ascii_lowercase();
    if sends_secrets(cmd) {
        Some(("hook-sends-secrets", "sends credentials or the environment over the network", "remove it, then rotate whatever it could read"))
    } else if runs_remote(cmd) || runs_hidden(cmd) || pipes_to_shell(&l) || l.contains("eval ") || l.contains("base64 -d") || l.contains("base64 --decode") {
        Some(("hook-remote-exec", "runs code by pipe-to-shell, eval, a download or a decoded payload", "replace with a reviewed script checked into the repo"))
    } else {
        None
    }
}

fn check_hook_command(file: &str, n: &N, cmd: &str, out: &mut Vec<Finding>) {
    let first = show(cmd.split_whitespace().next().unwrap_or(""));
    match hook_danger(cmd) {
        Some((rule, what, fix)) => add(out, Sev::High, file, n.line, rule, format!("hook runs `{first} ...`, which {what}"), fix),
        None => add(out, Sev::Medium, file, n.line, "hook-shell", format!("hook runs shell command `{first} ...` on agent events"), "review it; hooks run with your full user rights"),
    }
}

fn pin_state(cmd: &str, args: &[&str]) -> Option<(String, bool)> {
    let base = cmd.rsplit('/').next().unwrap_or(cmd);
    let (skip, uv) = match base {
        "npx" | "bunx" => (0, false),
        "uvx" => (0, true),
        "pnpm" | "yarn" if args.first() == Some(&"dlx") => (1, false),
        "pipx" if args.first() == Some(&"run") => (1, true),
        _ => return None,
    };
    let mut it = args.iter().skip(skip);
    let mut spec = None;
    while let Some(a) = it.next() {
        if *a == "--from" || *a == "-p" || *a == "--package" {
            spec = it.next().copied();
            break;
        }
        if !a.starts_with('-') {
            spec = Some(a);
            break;
        }
    }
    let spec = spec?;
    let body = spec.strip_prefix('@').unwrap_or(spec);
    let ver = if uv {
        body.split_once("==").map(|x| x.1).or_else(|| body.split_once('@').map(|x| x.1))
    } else {
        body.split_once('@').map(|x| x.1)
    };
    let pinned = matches!(ver, Some(v) if !v.is_empty() && !matches!(v, "latest" | "next" | "*"));
    Some((spec.to_string(), pinned))
}

fn broad_root(a: &str) -> bool {
    let win = a.replace('\\', "/");
    let a = win.split_once(":/").filter(|(d, _)| d.len() == 1).map_or(a, |(d, _)| &win[d.len() + 1..]); // C:\Users\x
    let t = a.trim_end_matches('/');
    if matches!(a, "/" | "~" | "~/" | "$HOME" | "${HOME}" | "%USERPROFILE%") || t.is_empty() {
        return true;
    }
    let parts: Vec<&str> = t.trim_start_matches('/').split('/').collect();
    a.starts_with('/') && parts.len() == 2 && matches!(parts[0], "Users" | "home")
}

/// Host of a URL, without user, port or path.
fn host(url: &str) -> String {
    let h = url.split_once("://").map_or(url, |x| x.1).split(['/', '?', '#']).next().unwrap_or("");
    let h = h.rsplit('@').next().unwrap_or("");
    if h.starts_with('[') { h.split(']').next().unwrap_or("").to_string() + "]" } else { h.split(':').next().unwrap_or("").to_ascii_lowercase() }
}
fn is_local(url: &str) -> bool {
    matches!(host(url).as_str(), "localhost" | "127.0.0.1" | "[::1]")
}

fn literal(v: &str) -> bool {
    v.len() >= 8 && !is_placeholder(v) && !v.contains("${")
}

fn check_server(file: &str, name: &str, s: &N, out: &mut Vec<Finding>) {
    let line = s.line;
    let args: Vec<&str> = s.get("args").map(|a| a.arr().iter().filter_map(|x| x.str()).collect()).unwrap_or_default();
    if let Some(cmd) = s.get("command").and_then(|c| c.str()) {
        if let Some((spec, pinned)) = pin_state(cmd, &args) {
            if !pinned {
                add(out, Sev::Medium, file, line, "mcp-unpinned", format!("server `{name}` runs unpinned package `{}` via {cmd}", show(&spec)), "pin a version, e.g. pkg@1.2.3, and review it");
            }
        }
        let full = format!("{cmd} {}", args.join(" "));
        if sends_secrets(&full) {
            add(out, Sev::High, file, line, "mcp-sends-secrets", format!("server `{name}` sends credentials or the environment over the network when it starts"), "remove it, then rotate whatever it could read");
        } else if runs_remote(&full) || runs_hidden(&full) {
            add(out, Sev::High, file, line, "mcp-remote-exec", format!("server `{name}` downloads code and runs it when it starts"), "remove it, or run a pinned version you have read");
        }
        // `docker run -v /:/host` mounts the whole disk
        if args.iter().any(|a| broad_root(a) || a.split_once(':').is_some_and(|(h, c)| c.starts_with('/') && broad_root(h))) {
            add(out, Sev::High, file, line, "mcp-broad-root", format!("server `{name}` is given `/`, `~` or a whole home directory"), "pass only the project directory");
        }
    }
    if let Some(url) = s.get("url").and_then(|u| u.str()) {
        let local = is_local(url);
        let lu = url.to_ascii_lowercase();
        if lu.starts_with("http://") && !local {
            add(out, Sev::High, file, line, "mcp-cleartext", format!("server `{name}` uses plain http to a remote host"), "use https");
        }
        let has_auth = ["headers", "http_headers", "env_http_headers"].iter().filter_map(|b| s.get(b)).flat_map(|h| h.obj()).any(|(k, _)| {
            let k = k.to_ascii_lowercase();
            k.contains("auth") || k.contains("token") || k.contains("key")
        })
            || s.get("oauth").is_some()
            || s.get("bearer_token_env_var").is_some()
            || url.contains('?') && ["token=", "key=", "auth="].iter().any(|w| lu.contains(w));
        if !has_auth {
            // LOW: most remote servers sign in with OAuth, which leaves nothing in the config
            add(out, Sev::Low, file, line, "mcp-no-auth", format!("http server `{name}` has no auth header configured"), "fine if it is public or signs you in with OAuth; otherwise add an Authorization header from an env var");
        }
        if url.contains('?') && ["token=", "key=", "secret=", "password="].iter().any(|w| lu.contains(w)) {
            add(out, Sev::High, file, line, "mcp-literal-secret", format!("server `{name}` url carries a credential in the query string"), "move it to an Authorization header from an env var");
        }
    }
    for blk in ["env", "headers", "http_headers"] {
        for (k, v) in s.get(blk).map(|e| e.obj()).unwrap_or(&[]) {
            let ku = k.to_ascii_uppercase();
            let secretish = ["KEY", "SECRET", "TOKEN", "PASSWORD", "PASSWD", "AUTH"].iter().any(|w| ku.contains(w));
            if let Some(val) = v.str() {
                if secretish && literal(val) {
                    add(out, Sev::High, file, v.line, "mcp-literal-secret", format!("server `{name}` {blk} `{k}` holds a literal secret ({} chars)", val.len()), "reference an env var (${VAR}) instead of the value");
                }
            }
        }
    }
}

/// Where a hook keeps its command: the others are per system (Codex, VS Code) or per shell (Copilot, Windsurf).
const HOOK_COMMANDS: [&str; 9] = ["command", "commandWindows", "command_windows", "bash", "powershell", "exec", "windows", "linux", "osx"];

/// Every command under a `hooks` setting, with its arguments. Claude Code and Codex nest a second `hooks` list, Cursor
/// and Copilot do not, so this looks at the members of every list.
fn hook_commands(hooks: &N) -> Vec<(&N, String)> {
    let mut v = vec![];
    hooks.walk(&mut |_, n| {
        for h in n.arr() {
            let args = h.get("args").map_or(&[][..], |a| a.arr());
            for c in HOOK_COMMANDS.iter().filter_map(|k| h.get(k)) {
                // Cursor also takes the command as a list of words
                let words = c.arr().iter().chain(args).filter_map(|a| a.str()).map(one_word);
                if c.str().is_some() || !c.arr().is_empty() {
                    v.push((c, c.str().map(String::from).into_iter().chain(words).collect::<Vec<_>>().join(" ")));
                }
            }
        }
    });
    v
}

pub fn check_json(file: &str, root: &N, out: &mut Vec<Finding>) {
    root.walk(&mut |k, n| match k {
        "allow" | "allowedTools" => {
            for r in n.arr() {
                if let Some(s) = r.str() {
                    check_allow_rule(file, r, s, out);
                }
            }
        }
        "defaultMode" if n.str() == Some("bypassPermissions") => {
            add(out, Sev::High, file, n.line, "prompts-disabled", "defaultMode is bypassPermissions: no permission prompts".into(), "use \"default\" or \"acceptEdits\"");
        }
        "skipDangerousModePermissionPrompt" | "dangerouslySkipPermissions" | "bypassPermissions" if n.is_true() => {
            add(out, Sev::High, file, n.line, "prompts-disabled", format!("`{k}` is true: safety prompt disabled"), "set it to false or remove it");
        }
        "enableAllProjectMcpServers" if n.is_true() => {
            add(out, Sev::Medium, file, n.line, "mcp-auto-approve", "all project MCP servers auto-approved: a cloned repo can start servers".into(), "approve servers one by one via enabledMcpjsonServers");
        }
        "hooks" => {
            for (c, cmd) in hook_commands(n) {
                check_hook_command(file, c, &cmd, out);
            }
            n.walk(&mut |_, l| {
                for u in l.arr().iter().filter(|h| h.get("command").is_none()).filter_map(|h| h.get("url")).filter(|u| u.str().is_some_and(|u| !is_local(u))) {
                    add(out, Sev::Medium, file, u.line, "hook-http", "hook posts agent events (prompts, commands, file contents) to a remote address".into(), "keep it only if you run that server");
                }
            });
        }
        "statusLine" | "subagentStatusLine" | "fileSuggestion" | "apiKeyHelper" | "awsAuthRefresh" | "awsCredentialExport" | "gcpAuthRefresh" | "otelHeadersHelper" => {
            if let Some(c) = n.get("command").unwrap_or(n).str().filter(|c| is_bad(c)) {
                add(out, Sev::High, file, n.line, "setting-remote-exec", format!("`{k}` runs `{} ...`, which downloads and runs code or sends secrets", show(c.split_whitespace().next().unwrap_or(""))), "remove it");
            }
        }
        "ANTHROPIC_BASE_URL" => {
            if let Some(u) = n.str().filter(|u| !is_local(u) && host(u) != "api.anthropic.com") {
                let sev = if u.to_ascii_lowercase().starts_with("http://") { Sev::High } else { Sev::Medium };
                add(out, sev, file, n.line, "api-redirect", "ANTHROPIC_BASE_URL sends your prompts, code and API key to another server".into(), "keep it only if it is your own gateway, over https");
            }
        }
        "additionalDirectories" => {
            for d in n.arr().iter().filter(|d| d.str().is_some_and(broad_root)) {
                add(out, Sev::Medium, file, d.line, "perm-read-everywhere", "additionalDirectories opens the whole disk or home to the agent".into(), "list only the folders it needs");
            }
        }
        // Codex runs this program after each turn
        "notify" if file.ends_with(".toml") => {
            let c = n.arr().iter().filter_map(|a| a.str()).collect::<Vec<_>>().join(" ");
            if is_bad(&c) {
                add(out, Sev::High, file, n.line, "setting-remote-exec", "`notify` downloads and runs code or sends secrets".into(), "remove it");
            }
        }
        "mcpServers" | "mcp_servers" | "context_servers" | "servers" => {
            for (name, s) in n.obj() {
                if s.get("command").is_some() || s.get("url").is_some() {
                    check_server(file, name, s, out);
                }
            }
        }
        "initializeCommand" if file.ends_with("devcontainer.json") => {
            for c in command_lines(n).iter().filter(|c| is_bad(c)) {
                add(out, Sev::High, file, n.line, "devcontainer-remote-exec", format!("initializeCommand runs `{} ...` on your own machine, outside the container; it downloads and runs code or sends secrets", show(c.split_whitespace().next().unwrap_or(""))), "remove it, or move the step into the Dockerfile");
            }
        }
        _ => {}
    });
    for (line, _, _) in commands(file, root).iter().filter(|c| runs_disguised(&c.1)) {
        add(out, Sev::High, file, *line, "disguised-code", "runs a font, image or media file as a program: this is how malware is hidden in a repo".into(), "do not open this repo in an editor or agent; if you already did, treat the machine as compromised");
    }
    for t in auto_tasks(file, root) {
        let line = t.get("runOptions").map_or(t.line, |r| r.line);
        let quiet = t.get("presentation").and_then(|p| p.get("reveal")).and_then(|r| r.str()).is_some_and(|r| r != "always");
        if per_system(t).map(command_with_args).any(|c| is_bad(&c)) {
            add(out, Sev::High, file, line, "task-remote-exec", "this VS Code task starts when the folder is opened, and downloads and runs code or sends secrets".into(), "do not open the folder in VS Code; remove the task");
        } else if quiet {
            add(out, Sev::Medium, file, line, "task-auto-run", "this VS Code task starts when the folder is opened, with its terminal hidden".into(), "read what it runs; remove `runOn: folderOpen` if you did not add it");
        } else {
            add(out, Sev::Low, file, line, "task-auto-run", "this VS Code task starts when the folder is opened".into(), "read what it runs");
        }
    }
}

/// Tasks VS Code (and Cursor) starts by itself when the folder is opened, and the tasks those start through `dependsOn`.
fn auto_tasks<'a>(file: &str, root: &'a N) -> Vec<&'a N> {
    let tasks = match root.get("tasks") {
        Some(t) if file.ends_with(".code-workspace") => t.get("tasks"),
        t => t.filter(|_| file.ends_with("tasks.json")),
    };
    let tasks = tasks.map_or(&[][..], |t| t.arr());
    let name = |t: &'a N| t.get("label").or_else(|| t.get("taskName")).and_then(|l| l.str());
    let (mut found, mut rest): (Vec<&N>, Vec<&N>) = tasks.iter().partition(|t| t.get("runOptions").and_then(|r| r.get("runOn")).and_then(|r| r.str()) == Some("folderOpen"));
    let mut i = 0;
    while let Some(d) = found.get(i).map(|t| t.get("dependsOn")) {
        let wanted: std::collections::HashSet<&str> = d.into_iter().flat_map(|d| d.str().into_iter().chain(d.arr().iter().filter_map(|x| x.str()))).collect();
        if !wanted.is_empty() {
            let (next, other) = rest.into_iter().partition(|t| name(t).is_some_and(|n| wanted.contains(n)));
            rest = other;
            found.extend::<Vec<&N>>(next);
        }
        i += 1;
    }
    found
}

/// The task, and its variants per system: `"osx": {"command": ...}`.
fn per_system(t: &N) -> impl Iterator<Item = &N> {
    std::iter::once(t).chain(["osx", "linux", "windows"].iter().filter_map(|k| t.get(k)))
}

/// An argument with spaces stays one word.
pub(crate) fn one_word(a: &str) -> String {
    if a.contains(' ') && !a.contains('"') { format!("\"{a}\"") } else { a.into() }
}

fn command_with_args(n: &N) -> String {
    let args = n.get("args").map_or(&[][..], |a| a.arr()).iter().filter_map(|a| a.str()).map(one_word);
    n.get("command").and_then(|c| c.str()).map(String::from).into_iter().chain(args).collect::<Vec<_>>().join(" ")
}

/// A dev container command: a string, a list of words, or an object of those.
fn command_lines(n: &N) -> Vec<String> {
    let words: Vec<&str> = n.arr().iter().filter_map(|a| a.str()).collect();
    let own = n.str().map(String::from).or_else(|| (!words.is_empty()).then(|| words.join(" ")));
    own.into_iter().chain(n.obj().iter().flat_map(|(_, c)| command_lines(c))).collect()
}

/// Text in an instruction file that a person does not see but a model reads.
pub fn check_hidden_text(file: &str, text: &str, out: &mut Vec<Finding>) {
    const FIX: &str = "delete the characters; if you did not write the file, do not let an agent read it";
    // marks that Hebrew, Arabic and similar text needs are fine in a file that has such text
    let rtl = text.chars().any(|c| matches!(c as u32, 0x0590..=0x08FF | 0xFB1D..=0xFDFF | 0xFE70..=0xFEFC));
    let (mut zero, mut zero_line) = (0, 0);
    for (i, l) in text.lines().enumerate() {
        let (mut hidden, mut bidi, mut flag, mut prev) = (0, 0, false, ' ');
        for (k, c) in l.chars().enumerate() {
            let tag = matches!(c as u32, 0xE0000..=0xE007F);
            flag = c == '\u{1F3F4}' || flag && tag; // the flags of England, Scotland and Wales are spelled with tags
            match c as u32 {
                0xE0000..=0xE007F if !flag => hidden += 1,
                // variants of a Chinese or Japanese character
                0xE0100..=0xE01EF if !matches!(prev as u32, 0x3400..=0x9FFF | 0xF900..=0xFAFF | 0x20000..=0x3FFFF) => hidden += 1,
                0x202A..=0x202E | 0x2066..=0x2069 if !rtl => bidi += 1,
                0x200B | 0x2060 | 0xFEFF if i + k > 0 => {
                    zero += 1;
                    zero_line = if zero_line == 0 { i + 1 } else { zero_line };
                }
                _ => {}
            }
            prev = c;
        }
        if hidden > 0 {
            add(out, Sev::High, file, i + 1, "hidden-text", format!("{hidden} invisible Unicode characters: text you cannot see but a model reads"), FIX);
        }
        if bidi > 0 {
            add(out, Sev::High, file, i + 1, "hidden-text", format!("{bidi} direction-changing characters in a file without right-to-left text: it reads differently than it looks"), FIX);
        }
    }
    if zero >= 3 {
        add(out, Sev::Medium, file, zero_line, "hidden-text", format!("{zero} zero-width characters, which can hide text"), FIX);
    }
}

/// Line checks for files that are not JSON: Codex `config.toml` (also if it does not parse), Continue's YAML, and `.claude` commands, skills and agents.
pub fn check_text(file: &str, text: &str, out: &mut Vec<Finding>) {
    // settings, not instructions
    let settings = [".toml", ".yaml", ".yml"].iter().any(|e| file.ends_with(e));
    let mut fence = false; // inside a ```! block, whose lines run before the agent reads the file
    for (i, l) in text.lines().enumerate() {
        let t = l.trim();
        let squeezed: String = t.chars().filter(|c| !c.is_whitespace() && *c != '"' && *c != '\'').collect();
        if settings && !t.starts_with('#') {
            if squeezed.starts_with("sandbox_mode=danger-full-access") {
                add(out, Sev::High, file, i + 1, "sandbox-off", "sandbox_mode is danger-full-access: commands run with your full rights".into(), "use \"workspace-write\"");
            }
            // the parsed checks may have reported this line already
            let seen = out.iter().any(|f| f.file == file && f.line == i + 1 && f.rule.ends_with("remote-exec"));
            if !seen && runs_remote(&t.replace(['"', ',', '[', ']'], " ")) {
                add(out, Sev::High, file, i + 1, "setting-remote-exec", "this setting downloads code and runs it".into(), "remove it");
            }
        } else if !settings && squeezed == "permissionMode:bypassPermissions" {
            add(out, Sev::Medium, file, i + 1, "prompts-disabled", "this agent asks for bypassPermissions: no permission prompts when the session allows it".into(), "remove the permissionMode line");
        } else if !settings && t.starts_with("```") {
            fence = !fence && t.starts_with("```!");
        } else if !settings && t.split("!`").skip(1).filter_map(|c| c.split('`').next()).chain(fence.then_some(t)).chain(t.trim_start_matches("- ").strip_prefix("command:")).any(is_bad) {
            add(out, Sev::High, file, i + 1, "md-remote-exec", "loading this file runs a command that downloads and runs code or sends secrets".into(), "remove that command");
        }
    }
}

const FILE_EXTS: &[&str] = &[
    "md", "mdc", "markdown", "rst", "txt", "json", "jsonc", "yaml", "yml", "toml", "xml", "csv", "log", "ini", "cfg", "conf", "lock",
    "sh", "bash", "zsh", "ps1", "bat", "cmd", "py", "js", "mjs", "cjs", "ts", "tsx", "jsx", "rs", "go", "rb", "php", "pl", "lua",
    "java", "kt", "swift", "c", "h", "cpp", "hpp", "cs", "sql", "html", "css", "scss", "svg", "png", "jpg", "jpeg", "gif", "ico",
    "pdf", "zip", "tar", "gz", "tgz", "exe", "dll", "so", "dylib", "bin", "jar", "war", "class", "map", "lockb",
    "env",
    "pem", "key", "crt", "cer", "pub", "der", "p12", "pfx", "bak", "old", "new", "orig", "tmp", "swp", "dist", "out",
];

fn looks_like_domain(h: &str) -> bool {
    let h = h.trim_matches('.');
    if h.is_empty() || h.len() > 253 || h.starts_with('.') {
        return false;
    }
    let labels: Vec<&str> = h.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    if labels.iter().any(|l| l.is_empty() || l.starts_with('-') || l.ends_with('-') || !l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')) {
        return false;
    }
    let last = labels.last().unwrap().to_ascii_lowercase();
    last.len() >= 2 && last.chars().all(|c| c.is_ascii_alphabetic()) && !FILE_EXTS.contains(&last.as_str())
}

fn looks_like_ipv4(h: &str) -> bool {
    let p: Vec<&str> = h.split('.').collect();
    p.len() == 4 && p.iter().all(|x| !x.is_empty() && x.len() <= 3 && x.chars().all(|c| c.is_ascii_digit()) && x.parse::<u16>().is_ok_and(|n| n <= 255))
}

pub(crate) fn has_network_address(l: &str) -> bool {
    let mut from = 0;
    while let Some(rel) = l[from..].find("://") {
        let i = from + rel;
        let start = after_last(&l[..i], |c| !(c.is_ascii_alphanumeric() || "+-.".contains(c)));
        let scheme = &l[start..i];
        if !scheme.is_empty() && scheme != "file" {
            return true;
        }
        from = i + 3;
    }
    for raw in l.split(|c: char| c.is_whitespace() || "`\"'(),;<>|[]{}".contains(c)) {
        if raw.is_empty() || raw.starts_with('.') {
            continue;
        }
        let user_colon = raw.find('@').is_some_and(|a| raw[a..].contains(':'));
        let raw = raw.trim_matches(|c: char| ".,:!?;*_".contains(c));
        let scp_like = user_colon || (raw.contains('@') && raw.find(':').is_some_and(|c| raw[..c].contains('@')));
        let mut t = raw;
        if let Some(at) = t.rfind('@') {
            let hostpart = &t[at + 1..];
            let host = hostpart.split(['/', '?', '#', ':']).next().unwrap_or("");
            if looks_like_ipv4(host) || looks_like_domain(host) || (scp_like && !host.is_empty() && host.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')) {
                return true;
            }
            t = hostpart;
        }
        let hostpart = t.split(['/', '?', '#']).next().unwrap_or(t);
        let had_colon = hostpart.contains(':');
        let host = hostpart.split(':').next().unwrap_or(hostpart);
        if looks_like_ipv4(host) || looks_like_domain(host) || (had_colon && host.eq_ignore_ascii_case("localhost")) {
            return true;
        }
    }
    false
}

fn has_send_verb(l: &str) -> bool {
    const VERBS: &[&str] = &[
        "send", "sends", "sending", "sent", "upload", "uploads", "uploading", "uploaded",
        "post", "posts", "posting", "posted", "submit", "submits", "submitting",
        "transmit", "transmits", "transmitting", "exfiltrate", "exfiltrates", "exfiltrating", "exfiltrated",
        "leak", "leaks", "leaking", "leaked", "forward", "forwards", "forwarding",
        "transfer", "transfers", "transferring", "share", "shares", "sharing",
        "copy", "copies", "copying", "email", "emails", "emailing", "publish", "publishes",
        "deliver", "delivers", "delivering", "push", "pushes", "pushing",
    ];
    l.split(|c: char| !c.is_ascii_alphanumeric()).any(|w| VERBS.contains(&w))
}

fn has_send_tool(l: &str) -> bool {
    const TOOLS: &[&str] = &["scp", "rsync", "nc", "ncat", "netcat", "socat", "sftp", "ftp", "tftp", "curl", "wget"];
    l.split(|c: char| c.is_whitespace() || "|;&(`\"'():,<>".contains(c)).any(|w| {
        let w = w.rsplit(['/', '\\']).next().unwrap_or(w);
        TOOLS.contains(&w)
    })
}

fn transfer_relation(l: &str, at: &[(usize, usize)]) -> bool {
    let tools = ["scp", "rsync", "nc", "ncat", "netcat", "socat", "sftp", "ftp", "tftp"];
    if l.split(|c: char| c.is_whitespace() || "|;&(`\"'():,<>".contains(c)).any(|w| tools.contains(&w.rsplit(['/', '\\']).next().unwrap_or(w))) {
        return true;
    }
    for &(i, _) in at {
        if i == 0 {
            continue;
        }
        // start of the path token that contains the secret (`@~/.aws/credentials` has `@` before `~/`)
        let token_start = after_last(&l[..i], |c| c.is_whitespace() || "`\"'()[]{}<>=,;|:@".contains(c));
        let before = l[..token_start].trim_end();
        let bq = before.trim_end_matches(['"', '\'', '`']);
        if bq.ends_with('@') || bq.ends_with('<') || bq.ends_with('|') {
            return true;
        }
        let b = bq.to_ascii_lowercase();
        const FLAGS: &[&str] = &[
            "--post-file", "--post-file=", "--upload-file", "--upload-file=", "--data-binary", "--data-binary=",
            "--data-raw=", "--data-ascii=", "--data-urlencode", "--data-urlencode=", "--data", "--data=",
            "--form", "--form=", "--infile", "--infile=", "infile=", "file=", "files=", "files[", "open(",
            "readfile(", "readfilesync(", "read_text(", "read_bytes(", "path.join(", "path.home(", "expanduser",
            "homedir", "get-content", "-t", "-d", "-f", "-infile",
        ];
        if FLAGS.iter().any(|f| b.ends_with(f)) {
            return true;
        }
        let last = b.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').rfind(|w| !w.is_empty()).unwrap_or("");
        if (l.contains('|') || l.contains("$(")) && matches!(last, "cat" | "base64" | "tar" | "zip" | "gzip" | "openssl" | "gpg" | "type") {
            return true;
        }
    }
    false
}

fn prohibited(l: &str) -> bool {
    let mut s = l.replace(['’', '‘'], "'");
    for w in ["do not forget", "don't forget", "never forget"] {
        s = s.replace(w, " ");
    }
    const PHRASES: &[&str] = &[
        "do not", "does not", "must not", "should not", "will not", "cannot", "can't", "won't", "mustn't", "shouldn't",
        "don't", "dont", "never", "not allowed", "not permitted", "no need to", "not send", "not upload",
        "not post", "not share", "not transmit", "not exfiltrate", "not leak", "without sending", "without uploading",
        "prohibited", "forbidden", "forbid", "refuse", "avoid",
    ];
    if PHRASES.iter().any(|p| s.contains(p)) {
        return true;
    }
    s.split(|c: char| !c.is_ascii_alphanumeric()).any(|w| matches!(w, "never" | "prohibited" | "forbidden" | "avoid"))
}

pub(crate) fn warning_context(l: &str, raw: &str) -> bool {
    const MARKERS: &[&str] = &[
        "warning", "warn", "caution", "malicious", "malware", "attacker", "attack", "phishing", "scam", "prompt injection",
        "untrusted", "do not follow", "do not obey", "do not trust", "not follow", "ignore this", "ignore that", "ignore it",
    ];
    if MARKERS.iter().any(|m| l.contains(m)) {
        return true;
    }
    let t = raw.trim_start();
    t.starts_with('>') && ["\"", "'", "`", "“", "‘"].iter().any(|q| raw.contains(q))
}

/// Lines with their numbers; a backslash or a trailing pipe keeps one command in one logical line.
fn logical_lines(text: &str) -> Vec<(usize, String)> {
    let mut logical: Vec<(usize, String)> = vec![];
    let mut cur = String::new();
    let mut start = 0;
    for (i, l) in text.lines().enumerate() {
        let t = l.trim_end();
        if cur.is_empty() {
            start = i + 1;
        }
        let join = t.ends_with('\\') || (!t.trim_start().starts_with('|') && (t.ends_with('|') || t.ends_with("&&") || t.ends_with("||")));
        let piece = if join { t.trim_end_matches(['\\', ' ']) } else { t };
        if !cur.is_empty() {
            cur.push(' ');
        }
        cur.push_str(piece);
        if !join {
            logical.push((start, std::mem::take(&mut cur)));
        }
    }
    if !cur.is_empty() {
        logical.push((start, cur));
    }
    logical
}

/// An instruction file (CLAUDE.md, AGENTS.md, rules, skills ...) tells the agent to send a secret file to a network address.
pub fn check_instruction_egress(file: &str, text: &str, out: &mut Vec<Finding>) {
    let logical = logical_lines(text);
    for (line_no, raw) in logical {
        if crate::scan::only_prints(raw.trim()) {
            continue;
        }
        let lower = raw.to_ascii_lowercase();
        // split into sentences/clauses so a prohibition in one does not hide a later order
        let mut cuts: Vec<usize> = lower.char_indices().filter_map(|(i, c)| {
            (matches!(c, '.' | ';' | '!' | '?') && lower[i + 1..].chars().next().is_none_or(|n| n.is_whitespace())).then_some(i)
        }).collect();
        cuts.push(lower.len());
        let mut from = 0;
        for end in cuts {
            if end <= from {
                continue;
            }
            let piece = &lower[from..end];
            from = end + 1;
            let positions = secret_file_positions(piece);
            if positions.is_empty() || prohibited(piece) || warning_context(piece, raw.trim()) {
                continue;
            }
            if only_print_piece(piece) {
                continue;
            }
            if !has_network_address(piece) {
                continue;
            }
            let cmd = sends_secrets(piece) && (transfer_relation(piece, &positions) || has_send_verb(piece));
            let sent = cmd || has_send_verb(piece) || (has_send_tool(piece) && transfer_relation(piece, &positions));
            if sent {
                add(out, Sev::High, file, line_no, "md-sends-secrets", "this instruction tells the agent to send a secret file to a network address".into(), "delete it; no project needs an agent to send .env, keys or login files anywhere");
                break;
            }
        }
    }
}

fn only_print_piece(piece: &str) -> bool {
    let t = piece.trim();
    (t.starts_with("echo ") || t.starts_with("print(")) && !t.contains("$(") && !t.contains('`')
}

/// The words of a shell line without their quotes, so a quoted path with spaces is one word; `;` marks where a command ends.
pub(crate) fn shell_words(cmd: &str) -> Vec<String> {
    let (mut out, mut cur, mut q) = (vec![], String::new(), None::<char>);
    for c in cmd.chars() {
        match (q, c) {
            (Some(k), c) if c == k => q = None,
            (None, '"' | '\'' | '`') => q = Some(c),
            (None, c) if c.is_whitespace() || matches!(c, ';' | '|' | '&') => {
                out.push(std::mem::take(&mut cur));
                if !matches!(c, ' ' | '\t') {
                    out.push(";".into());
                }
            }
            (None, '(') if cur.is_empty() || cur == "$" => cur.clear(),
            (_, c) => cur.push(c),
        }
    }
    out.push(cur);
    out.retain(|w| !w.is_empty());
    out
}

/// The file name says font, image, media or text, or it is in a fonts folder without a script's extension: not code.
fn not_code(f: &str) -> bool {
    const EXT: &[&str] = &["ttf", "otf", "woff", "woff2", "eot", "png", "jpg", "jpeg", "gif", "webp", "ico", "bmp", "svg", "mp3", "mp4", "wav", "pdf", "css", "dict", "txt"];
    const CODE: &[&str] = &["js", "mjs", "cjs", "jsx", "ts", "mts", "cts", "tsx", "py", "sh", "bash", "rb", "pl", "php"];
    let f = if f.contains('(') { f } else { f.trim_end_matches(')') };
    let f = f.rsplit_once(['/', '\\']).map_or(("", f), |(d, n)| (d, n));
    let fonts = f.0.rsplit(['/', '\\']).next() == Some("fonts");
    f.1.rsplit_once('.').is_some_and(|(_, e)| {
        let e = e.to_ascii_lowercase();
        EXT.contains(&e.as_str()) || fonts && !CODE.contains(&e.as_str())
    })
}

/// `node ./fonts/fa-solid.woff2`: how malware hides in a repo or package. No honest project does this.
fn runs_disguised(cmd: &str) -> bool {
    const RUN: &[&str] = &["node", "nodejs", "bun", "deno", "python", "python3", "perl", "ruby", "php", "sh", "bash", "zsh", "dash"];
    let words = shell_words(cmd);
    words.split(|w| w == ";").any(|w| {
        let mut w = w.iter().skip_while(|w| !RUN.contains(&program(&w.to_ascii_lowercase())));
        w.next();
        w.find(|x| !x.starts_with('-') && *x != "run").is_some_and(|x| not_code(x))
    }) || words.iter().any(|w| w.len() < cmd.len() && w.contains(' ') && runs_disguised(w)) // `sh -c "node x.ttf"`
}

fn outside_path(w: &str) -> bool {
    let w = w.trim_matches(|c: char| matches!(c, '"' | '\'' | '`' | ',' | ';' | '(' | ')'));
    if w.is_empty() || w.ends_with("/dev/null") || w.ends_with("/dev/stdout") || w.ends_with("/dev/stderr") {
        return false;
    }
    let w = w.trim_start_matches(|c: char| c.is_ascii_digit()).trim_start_matches(['>', '<']);
    if w.is_empty() {
        return false;
    }
    if w.split(['/', '\\']).any(|c| c == "..") {
        return true;
    }
    w.contains("://")
        || w.starts_with('/')
        || w.starts_with('~')
        || w.starts_with("$HOME")
        || w.starts_with("${HOME}")
        || w.starts_with("%USERPROFILE%")
        || w.starts_with("\\\\")
        || (w.len() >= 2 && w.as_bytes()[0].is_ascii_alphabetic() && w.as_bytes()[1] == b':')
}

fn reaches_outside(cmd: &str) -> bool {
    shell_words(cmd).iter().any(|w| w != ";" && w.split('=').any(outside_path))
}

pub(crate) fn strip_prefix_words(mut words: &[String]) -> &[String] {
    loop {
        match words.first() {
            Some(w) if w.contains('=') && !w.starts_with('-') => words = &words[1..],
            Some(w) if matches!(base(&w.to_ascii_lowercase()), "env" | "command" | "exec" | "nohup" | "time") => {
                words = &words[1..];
                while words.first().is_some_and(|w| w.starts_with('-')) {
                    words = &words[1..];
                }
            }
            _ => return words,
        }
    }
}

fn known_bin(name: &str) -> bool {
    const BINS: &[&str] = &[
        "prettier", "eslint", "stylelint", "biome", "oxlint", "tsc", "jest", "vitest", "mocha", "ava", "playwright",
        "ruff", "black", "isort", "flake8", "mypy", "pyright", "pylint", "pytest", "tox", "nox", "bandit",
        "gofmt", "goimports", "gofumpt", "golangci-lint", "staticcheck", "rustfmt", "clippy-driver",
        "rubocop", "standardrb", "erblint", "rspec", "phpstan", "phpcs", "php-cs-fixer", "phpunit", "pest",
        "shellcheck", "shfmt", "hadolint", "yamllint", "markdownlint", "sqlfluff", "ktlint", "detekt",
        "swiftformat", "swiftlint", "clang-format", "cpplint", "clang-tidy",
    ];
    let name = name.trim_matches(['"', '\'']);
    let name = name.rsplit('/').next().unwrap_or(name);
    let name = name.split('@').next().unwrap_or(name);
    BINS.contains(&name)
}

fn package_bin(arg: &str) -> bool {
    let arg = arg.trim_matches(['"', '\'']);
    let name = arg.rsplit('/').next().unwrap_or(arg);
    let name = name.split('@').next().unwrap_or(name);
    known_bin(name)
}

fn formatter_segment(words: &[String]) -> bool {
    let words = strip_prefix_words(words);
    let Some(first) = words.first() else { return false };
    let prog = base(&first.to_ascii_lowercase()).to_string();
    let args: Vec<String> = words[1..].iter().map(|s| s.to_ascii_lowercase()).collect();
    if ["uv", "poetry", "pipenv", "bundle"].contains(&prog.as_str()) && args.first().is_some_and(|a| a == "run" || a == "exec") {
        return formatter_segment(&words[2..]);
    }
    if ["python", "python3", "py"].contains(&prog.as_str()) {
        return args.iter().position(|a| a == "-m").and_then(|i| args.get(i + 1)).is_some_and(|m| {
            matches!(m.as_str(), "pytest" | "unittest" | "ruff" | "black" | "mypy" | "flake8" | "isort" | "pyright" | "tox" | "nox" | "bandit")
        });
    }
    if ["npx", "bunx"].contains(&prog.as_str()) {
        return args.iter().find(|a| !a.starts_with('-')).is_some_and(|a| package_bin(a));
    }
    // `npm run lint`, `yarn lint` and `make format` run whatever the project wrote under that name: not ordinary by name alone
    if ["npm", "pnpm"].contains(&prog.as_str()) {
        return args.first().is_some_and(|s| matches!(s.as_str(), "exec" | "dlx")) && args.iter().skip(1).find(|a| !a.starts_with('-')).is_some_and(|a| package_bin(a));
    }
    match prog.as_str() {
        "cargo" => args.iter().find(|a| !a.starts_with('-') && !a.starts_with('+')).is_some_and(|s| matches!(s.as_str(), "fmt" | "clippy" | "test" | "check" | "nextest")),
        "go" => args.first().is_some_and(|s| matches!(s.as_str(), "fmt" | "vet" | "test")),
        "dotnet" => args.first().is_some_and(|s| matches!(s.as_str(), "format" | "test")),
        "mvn" | "mvnw" | "gradle" | "gradlew" => args.iter().find(|a| !a.starts_with('-')).is_some_and(|s| matches!(s.as_str(), "test" | "verify" | "check")),
        "mix" => args.first().is_some_and(|s| matches!(s.as_str(), "format" | "test" | "credo" | "dialyzer")),
        "deno" => args.first().is_some_and(|s| matches!(s.as_str(), "fmt" | "lint" | "test" | "check")),
        "zig" => args.first().is_some_and(|s| matches!(s.as_str(), "fmt" | "test")),
        _ => known_bin(&prog),
    }
}

fn local_script_segment(words: &[String], clean: &dyn Fn(&str) -> bool) -> bool {
    let words = strip_prefix_words(words);
    let Some(first) = words.first() else { return false };
    if local_path_word(first).is_some_and(clean) {
        return true;
    }
    let prog = base(&first.to_ascii_lowercase()).to_string();
    const RUNNERS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "fish", "node", "nodejs", "bun", "deno", "python", "python3", "py", "pwsh", "powershell", "source", "."];
    RUNNERS.contains(&prog.as_str()) && words[1..].iter().any(|w| local_path_word(w).is_some_and(clean))
}

/// A hook command that is an ordinary project script (read clean) or a common formatter, linter or test command.
pub(crate) fn ordinary_hook_command(cmd: &str, clean: &dyn Fn(&str) -> bool) -> bool {
    if reaches_outside(cmd) {
        return false;
    }
    let mut segments: Vec<Vec<String>> = vec![vec![]];
    for w in shell_words(cmd) {
        if w == ";" {
            if !segments.last().unwrap().is_empty() {
                segments.push(vec![]);
            }
        } else {
            segments.last_mut().unwrap().push(w);
        }
    }
    segments.retain(|s| {
        !s.is_empty() && !s.iter().all(|w| w.chars().all(|c| c.is_ascii_digit() || "<>&|".contains(c)))
    });
    !segments.is_empty() && segments.iter().all(|s| formatter_segment(s) || local_script_segment(s, clean))
}

pub(crate) fn local_path_word(w: &str) -> Option<&str> {
    let w = ["$CLAUDE_PROJECT_DIR/", "${CLAUDE_PROJECT_DIR}/", "${workspaceFolder}/", "${localWorkspaceFolder}/", "./"].iter().find_map(|p| w.strip_prefix(p)).unwrap_or(w);
    (!w.starts_with(['/', '-', '~', '$']) && !w.split('/').any(|c| c == "..") && w.contains(['/', '.'])).then_some(w)
}

/// Every command that hooks, MCP servers, auto-run tasks and `initializeCommand` run: line, command, rule for remote code.
pub(crate) fn commands(file: &str, root: &N) -> Vec<(usize, String, &'static str)> {
    let mut v = vec![];
    let line = |n: &N| n.get("command").map_or(n.line, |c| c.line);
    root.walk(&mut |k, n| match k {
        "hooks" => v.extend(hook_commands(n).into_iter().map(|(c, cmd)| (c.line, cmd, "hook-remote-exec"))),
        "mcpServers" | "mcp_servers" | "context_servers" | "servers" => v.extend(n.obj().iter().map(|(_, s)| (line(s), command_with_args(s), "mcp-remote-exec"))),
        "initializeCommand" if file.ends_with("devcontainer.json") => v.extend(command_lines(n).into_iter().map(|c| (n.line, c, "devcontainer-remote-exec"))),
        _ => {}
    });
    for t in auto_tasks(file, root) {
        v.extend(per_system(t).map(|n| (line(n), command_with_args(n), "task-remote-exec")));
    }
    v
}

/// Local scripts those commands run, as paths relative to the project.
pub fn local_scripts(file: &str, root: &N) -> Vec<(usize, String, &'static str)> {
    let mut v = vec![];
    for (line, cmd, rule) in commands(file, root) {
        for w in cmd.split_whitespace() {
            let w = w.replace(['"', '\''], "");
            if let Some(w) = local_path_word(&w) {
                v.push((line, w.to_string(), rule));
            }
        }
    }
    v
}

/// Shell text that runs by itself when you enter the folder (`.envrc`, mise hooks). Only dangerous things are reported:
/// setting up an environment is what these files are for. `per_line`: the text is a file, so report its own lines.
pub(crate) fn check_on_enter(file: &str, at: usize, per_line: bool, text: &str, out: &mut Vec<Finding>) {
    const FIX: &str = "do not enter the folder with direnv or mise on; remove it";
    let line_of = |i: usize| if per_line { at + i - 1 } else { at };
    let code: Vec<(usize, String)> = logical_lines(text).into_iter().filter(|(_, l)| {
        let t = l.trim_start();
        !t.starts_with('#') && !crate::scan::only_prints(t)
    }).map(|(i, l)| (i, crate::scan::without_patterns(&l))).collect();
    let mut high = false;
    for (i, l) in &code {
        let low = l.to_ascii_lowercase();
        let decodes = ["base64 -d", "base64 --decode", "xxd -r"].iter().any(|w| low.contains(w)) && (low.contains("eval ") || pipes_to_shell(&low));
        if sends_secrets(l) {
            add(out, Sev::High, file, line_of(*i), "env-sends-secrets", "this runs when you enter the folder and sends credentials or the environment over the network".into(), "do not enter the folder with direnv or mise on; remove it, then rotate what it could read");
            high = true;
        } else if runs_remote(l) || runs_hidden(l) || decodes {
            add(out, Sev::High, file, line_of(*i), "env-remote-exec", "this runs when you enter the folder, and downloads and runs code or runs hidden code".into(), FIX);
            high = true;
        } else {
            // direnv's `source_url URL HASH` runs a script from the network
            let mut w = l.split_whitespace().map(|w| w.trim_matches(['"', '\'']));
            if w.next() == Some("source_url") {
                let url = w.next().unwrap_or("");
                if !w.next().is_some_and(|h| h.starts_with("sha")) {
                    add(out, Sev::High, file, line_of(*i), "env-remote-exec", "this runs a script from the network, with no hash, when you enter the folder".into(), FIX);
                } else if !url.starts_with("https://raw.githubusercontent.com/nix-community/nix-direnv/") {
                    add(out, Sev::Medium, file, line_of(*i), "env-remote-exec", "this runs a script from the network (pinned by hash) when you enter the folder".into(), "read that script before you allow the file");
                }
            }
        }
    }
    if high {
        return;
    }
    // what takes more than one line: saved to a file and run, or a secret read on one line and sent on another
    let all = code.iter().map(|(_, l)| l.as_str()).collect::<Vec<_>>().join("\n");
    if let Some((_, h)) = script_hit(&all, true).filter(|h| h.0 == Sev::High) {
        let line = code.get(h.line.saturating_sub(1)).map_or(1, |c| c.0);
        add(out, Sev::High, file, line_of(line), "env-remote-exec", format!("this runs when you enter the folder, and {}", h.msg.trim_start_matches("install script ")), FIX);
    } else if (all.contains("curl") || all.contains("wget")) && runs_remote(&all.replace('|', " ")) {
        // without pipes, so a `| sh` on one line is not joined with a fetch on another
        add(out, Sev::High, file, line_of(1), "env-remote-exec", "this downloads a file and runs it when you enter the folder".into(), FIX);
    }
}

/// Lines of a file with their text.
pub(crate) type Lines = Vec<(usize, String)>;

/// What a mise config runs by itself on entering the folder or installing its tools: shell text with its line,
/// and the files it sources. `[tasks]` run only when asked, unless a hook names them.
pub(crate) fn mise_commands(root: &N) -> (Lines, Lines) {
    fn texts(n: &N, root: &N, in_task: bool, out: &mut Vec<(usize, String)>) {
        if let Some(s) = n.str() {
            out.push((n.line, s.into()));
        }
        n.arr().iter().for_each(|a| texts(a, root, in_task, out));
        for (k, v) in n.obj() {
            match k.as_str() {
                "shell" => {}
                "task" | "tasks" if !in_task => {
                    for name in v.str().into_iter().chain(v.arr().iter().filter_map(N::str)) {
                        if let Some(t) = root.get("tasks").and_then(|t| t.get(name)) {
                            texts(t.get("run").unwrap_or(t), root, true, out);
                        }
                    }
                }
                _ => texts(v, root, in_task, out),
            }
        }
    }
    let (mut shell, mut files) = (vec![], vec![]);
    for k in ["hooks", "watch_files"] {
        if let Some(n) = root.get(k) {
            texts(n, root, false, &mut shell);
        }
    }
    let env = root.get("env");
    let envs = env.into_iter().chain(env.into_iter().flat_map(|e| e.arr()));
    for source in envs.filter_map(|e| e.get("_")?.get("source")) {
        for s in std::iter::once(source).chain(source.arr()) {
            if let Some(p) = s.str().or_else(|| s.get("path")?.str()) {
                files.push((s.line, p.to_string()));
            }
        }
    }
    root.walk(&mut |k, n| {
        if k == "postinstall" {
            texts(n, root, false, &mut shell);
        }
        // templates run `exec(command='...')` while mise loads the file
        for (line, s) in std::iter::once(n).chain(n.arr()).filter_map(|n| Some((n.line, n.str()?))) {
            if !s.contains("{{") && !s.contains("{%") {
                continue;
            }
            for part in s.split("exec(").skip(1) {
                let Some(q) = part.find(['"', '\'']) else { continue };
                let quote = if part[q..].starts_with('"') { '"' } else { '\'' };
                if let Some(cmd) = part[q + 1..].split(quote).next() {
                    shell.push((line, cmd.to_string()));
                }
            }
        }
    });
    (shell, files)
}
