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

/// The command sends credentials or the environment over the network.
fn sends_secrets(cmd: &str) -> bool {
    let l = cmd.to_ascii_lowercase();
    let sends = l.split(|c: char| c.is_whitespace() || "|;&(`\"'".contains(c)).any(|w| matches!(w, "curl" | "wget" | "nc"));
    sends && [".ssh/", ".aws/", "id_rsa", "id_ed25519", ".netrc"].iter().any(|w| l.contains(w)) || finds(cmd, &["install-credential-egress", "install-env-egress", "install-dns-egress"])
}

/// The command decodes text and runs it, or downloads text and runs it as code.
fn runs_hidden(cmd: &str) -> bool {
    finds(cmd, &["install-hidden-code", "install-runs-download"])
}

fn is_bad(cmd: &str) -> bool {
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

fn check_hook_command(file: &str, n: &N, cmd: &str, out: &mut Vec<Finding>) {
    let l = cmd.to_ascii_lowercase();
    let first = show(cmd.split_whitespace().next().unwrap_or(""));
    if sends_secrets(cmd) {
        add(out, Sev::High, file, n.line, "hook-sends-secrets", format!("hook runs `{first} ...` and sends credentials or the environment over the network"), "remove it, then rotate whatever it could read");
    } else if runs_remote(cmd) || runs_hidden(cmd) || pipes_to_shell(&l) || l.contains("eval ") || l.contains("base64 -d") || l.contains("base64 --decode") {
        add(out, Sev::High, file, n.line, "hook-remote-exec", format!("hook runs `{first} ...` with pipe-to-shell/eval/decoded payload"), "replace with a reviewed script checked into the repo");
    } else {
        add(out, Sev::Medium, file, n.line, "hook-shell", format!("hook runs shell command `{first} ...` on agent events"), "review it; hooks run with your full user rights");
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
fn one_word(a: &str) -> String {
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

/// The words of a shell line without their quotes, so a quoted path with spaces is one word; `;` marks where a command ends.
fn shell_words(cmd: &str) -> Vec<String> {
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
            let w = ["$CLAUDE_PROJECT_DIR/", "${CLAUDE_PROJECT_DIR}/", "${workspaceFolder}/", "${localWorkspaceFolder}/", "./"].iter().find_map(|p| w.strip_prefix(p)).unwrap_or(&w);
            if !w.starts_with(['/', '-', '~', '$']) && !w.split('/').any(|c| c == "..") && w.contains(['/', '.']) {
                v.push((line, w.to_string(), rule));
            }
        }
    }
    v
}
