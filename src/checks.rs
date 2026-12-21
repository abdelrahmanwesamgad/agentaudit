//! Structural checks on parsed agent/MCP JSON configs.
use crate::json::N;
use crate::secrets::{is_placeholder, scan_line};
use crate::{Finding, Sev};

fn add(out: &mut Vec<Finding>, sev: Sev, file: &str, line: usize, rule: &'static str, msg: String, fix: &str) {
    out.push(Finding { sev, file: file.into(), line, rule, msg, fix: fix.into() });
}

/// Never echo a string that itself looks like a secret.
fn show(s: &str) -> String {
    if scan_line(s).is_empty() { s.to_string() } else { "<redacted>".into() }
}

fn pipes_to_shell(s: &str) -> bool {
    let c = s.replace(' ', "");
    ["|sh", "|bash", "|zsh", "|sudosh", "|sudobash"].iter().any(|p| c.contains(p))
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
        } else if ["bash -c", "sh -c", "zsh -c", "eval", "xargs"].iter().any(|w| l.contains(w)) {
            add(out, Sev::High, file, line, "perm-arbitrary-exec", format!("allow rule `{shown}` runs arbitrary strings as commands"), "allow the specific commands instead");
        } else if l.starts_with("bash(curl") || l.starts_with("bash(wget") {
            add(out, Sev::Medium, file, line, "perm-network-fetch", format!("allow rule `{shown}` allows unrestricted network requests"), "restrict to known hosts or use \"ask\"");
        } else if ["bash(python", "bash(node", "bash(ruby", "bash(perl"].iter().any(|w| l.starts_with(w)) && (l.ends_with(":*)") || l.ends_with("*)")) {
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
    if pipes_to_shell(&l) || l.contains("eval ") || l.contains("base64 -d") || l.contains("base64 --decode") {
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
    let t = a.trim_end_matches('/');
    if matches!(a, "/" | "~" | "~/" | "$HOME" | "${HOME}" | "%USERPROFILE%") || t.is_empty() {
        return true;
    }
    let parts: Vec<&str> = t.trim_start_matches('/').split('/').collect();
    a.starts_with('/') && parts.len() == 2 && matches!(parts[0], "Users" | "home")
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
        if args.iter().any(|a| broad_root(a)) {
            add(out, Sev::High, file, line, "mcp-broad-root", format!("server `{name}` is given `/`, `~` or a whole home directory"), "pass only the project directory");
        }
    }
    if let Some(url) = s.get("url").and_then(|u| u.str()) {
        let local = ["//localhost", "//127.0.0.1", "//[::1]"].iter().any(|h| url.contains(h));
        let lu = url.to_ascii_lowercase();
        if lu.starts_with("http://") && !local {
            add(out, Sev::High, file, line, "mcp-cleartext", format!("server `{name}` uses plain http to a remote host"), "use https");
        }
        let has_auth = s.get("headers").map(|h| h.obj().iter().any(|(k, _)| {
            let k = k.to_ascii_lowercase();
            k.contains("auth") || k.contains("token") || k.contains("key")
        })).unwrap_or(false)
            || s.get("oauth").is_some()
            || url.contains('?') && ["token=", "key=", "auth="].iter().any(|w| lu.contains(w));
        if !has_auth {
            // LOW: most remote servers sign in with OAuth, which leaves nothing in the config
            add(out, Sev::Low, file, line, "mcp-no-auth", format!("http server `{name}` has no auth header configured"), "fine if it is public or signs you in with OAuth; otherwise add an Authorization header from an env var");
        }
        if url.contains('?') && ["token=", "key=", "secret=", "password="].iter().any(|w| lu.contains(w)) {
            add(out, Sev::High, file, line, "mcp-literal-secret", format!("server `{name}` url carries a credential in the query string"), "move it to an Authorization header from an env var");
        }
    }
    for blk in ["env", "headers"] {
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
        "hooks" => n.walk(&mut |hk, hn| {
            if hk == "command" {
                if let Some(c) = hn.str() {
                    check_hook_command(file, hn, c, out);
                }
            }
        }),
        "mcpServers" | "servers" => {
            for (name, s) in n.obj() {
                if s.get("command").is_some() || s.get("url").is_some() {
                    check_server(file, name, s, out);
                }
            }
        }
        _ => {}
    });
}
