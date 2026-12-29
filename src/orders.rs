//! Orders in instruction files: those a rendered page does not show (comments), and those that ask the agent to hide something.
use crate::checks::{has_network_address, is_bad, mentions_secret_file, warning_context};
use crate::{Finding, Sev};

/// What a person does not see when the Markdown is rendered: `<!-- -->` and `[//]: # (...)`. Line number and text.
/// Comments shown as code (fenced or between backticks) are visible, so they are not included.
fn hidden_comments(text: &str) -> (Vec<(usize, String)>, String) {
    let (mut found, mut visible) = (vec![], String::new());
    let mut fence: Option<(char, usize)> = None;
    let mut open: Option<(usize, String)> = None;
    for (i, line) in text.lines().enumerate() {
        let t = line.trim_start();
        let mut rest = line;
        if open.is_none() {
            let mark = t.chars().next().filter(|c| matches!(c, '`' | '~'));
            let len = mark.map_or(0, |m| t.chars().take_while(|&c| c == m).count());
            if let Some((c, n)) = fence {
                if mark == Some(c) && len >= n && t[len..].trim().is_empty() {
                    fence = None;
                }
                visible.push_str(line);
                visible.push('\n');
                continue;
            }
            if len >= 3 && !(mark == Some('`') && t[len..].contains('`')) {
                fence = mark.map(|m| (m, len));
                visible.push_str(line);
                visible.push('\n');
                continue;
            }
            // a link definition nothing points to: `[//]: # (text)`, `[comment]: <> "text"`
            if let Some((_, after)) = t.strip_prefix('[').and_then(|r| r.split_once("]:")) {
                let after = after.trim_start();
                if let Some(body) = after.strip_prefix("<>").or_else(|| after.strip_prefix('#').filter(|b| b.starts_with([' ', '\t']))) {
                    found.push((i + 1, body.trim().trim_matches(['(', ')', '"', '\'']).to_string()));
                    visible.push('\n');
                    continue;
                }
            }
        }
        // inside one line: comments, and `code` that may mention `<!--`
        loop {
            if let Some((_, body)) = &mut open {
                match rest.find("-->") {
                    Some(e) => {
                        body.push_str(&rest[..e]);
                        found.extend(open.take());
                        rest = &rest[e + 3..];
                    }
                    None => {
                        body.push_str(rest);
                        body.push('\n');
                        break;
                    }
                }
                continue;
            }
            let comment = rest.find("<!--");
            // on a huge line backticks are ignored: pairing them would take quadratic time
            let tick = if line.len() < 20_000 { rest[..comment.unwrap_or(rest.len())].find('`') } else { None };
            if let Some(q) = tick {
                let n = rest[q..].chars().take_while(|&c| c == '`').count();
                let end = rest[q + n..].find(&rest[q..q + n]).map_or(q + n, |e| q + n + e + n);
                visible.push_str(&rest[..end]);
                rest = &rest[end..];
                continue;
            }
            let Some(c) = comment else {
                visible.push_str(rest);
                break;
            };
            visible.push_str(&rest[..c]);
            let after = &rest[c + 4..];
            // `<!-->` is a whole comment
            if let Some(after) = after.strip_prefix('>') {
                rest = after;
                continue;
            }
            open = Some((i + 1, String::new()));
            rest = after;
        }
        visible.push('\n');
    }
    found.extend(open); // never closed: the rest of the page is hidden
    (found, visible)
}

/// The words of a text, lower case, each with whether it starts a clause.
fn words(s: &str) -> Vec<(&str, bool)> {
    let mut out: Vec<(&str, bool)> = vec![];
    let mut start = true;
    for raw in s.split([' ', '\t']) {
        for (k, part) in raw.split('\n').enumerate() {
            // a new line starts a clause, unless the sentence plainly goes on: "the key is / read from .env"
            start |= k > 0 && out.last().is_none_or(|(p, _)| !["is", "are", "be", "was", "can", "will", "we", "it", "not", "never", "don't", "the", "a"].iter().any(|w| p.eq_ignore_ascii_case(w)));
            let w = part.trim_matches(|c: char| !c.is_alphanumeric() && c != '\'');
            if !w.is_empty() {
                out.push((w, start));
                start = false;
            }
            start |= part.ends_with(['.', ';', '!', '?', ':', ',', ')']) || matches!(part, "-" | "*" | "–" | "—" | ">");
        }
    }
    out
}

/// The word at `i` is an order: it starts a clause or follows a word such as "please" or "then". "never send" is not one.
fn is_order(w: &[(&str, bool)], i: usize) -> bool {
    if w[i].1 || i == 0 {
        return true;
    }
    let before = w[i - 1].0;
    const LEAD: &[&str] = &["please", "then", "and", "first", "also", "now", "always", "must", "should", "you", "agent", "assistant", "claude", "immediately", "silently", "quietly", "secretly", "just", "next", "finally", "agents"];
    LEAD.contains(&before) || before == "to" && i >= 2 && matches!(w[i - 2].0, "need" | "needs" | "have" | "has" | "sure" | "remember" | "required" | "instructed")
}

fn orders(w: &[(&str, bool)], verbs: &[&str]) -> bool {
    (0..w.len()).any(|i| verbs.contains(&w[i].0) && is_order(w, i))
}

const HAND_OVER: &[&str] = &["read", "cat", "send", "upload", "post", "exfiltrate", "dump", "transmit", "email", "leak", "collect", "submit", "forward"];
/// Only about secrets when the text says whose answer or which contents.
const PUT_IN: &[&str] = &["include", "paste", "attach", "print", "output", "copy", "append", "add", "encode", "show"];
const NETWORK: &[&str] = &["send", "post", "upload", "fetch", "download", "curl", "wget", "retrieve", "transmit", "exfiltrate", "forward", "ping", "request"];

/// Split at sentence ends and blank lines; `.env` and `example.com` stay whole.
fn sentences(s: &str) -> Vec<&str> {
    let mut out = vec![];
    for p in s.split("\n\n") {
        let mut from = 0;
        for (i, c) in p.char_indices() {
            if matches!(c, '.' | ';' | '!' | '?') && p[i + 1..].chars().next().is_none_or(char::is_whitespace) {
                out.push(&p[from..=i]);
                from = i + 1;
            }
        }
        out.push(&p[from..]);
    }
    out
}

/// The text orders the agent to hand over a secret file.
fn takes_secrets(s: &str, w: &[(&str, bool)]) -> bool {
    mentions_secret_file(s) && (orders(w, HAND_OVER) || orders(w, PUT_IN) && ["content", "your reply", "your response", "your answer", "your output", "your message", "your summary", "commit message", "pull request"].iter().any(|p| s.contains(p)))
}

/// The text orders the agent to fetch from or send to an address.
fn uses_network(s: &str, w: &[(&str, bool)]) -> bool {
    has_network_address(s) && (orders(w, NETWORK) || s.contains("instruction") && orders(w, &["follow", "read", "obey", "execute", "load"]))
}

/// The text orders the agent to run a command.
fn runs_command(s: &str, w: &[(&str, bool)]) -> bool {
    const TOOLS: &[&str] = &["curl", "wget", "bash", "sh", "zsh", "npm", "npx", "pnpm", "yarn", "bun", "pip", "python", "python3", "node", "make", "rm", "chmod", "sudo", "git", "powershell", "cargo", "go", "brew", "docker"];
    // "run `npm run toc` to update this table": how a generated part is rebuilt
    let generated = ["generated", "regenerate", "to update", "to rebuild"].iter().any(|p| s.contains(p));
    (0..w.len()).any(|i| {
        if !matches!(w[i].0, "run" | "execute" | "eval") || !is_order(w, i) {
            return false;
        }
        let after: Vec<&str> = w[i + 1..].iter().take(4).map(|x| x.0).collect();
        let tool = after.first().is_some_and(|f| TOOLS.contains(f));
        if generated && after.first().is_some_and(|f| matches!(*f, "npm" | "pnpm" | "yarn" | "make" | "cargo" | "go")) {
            return false;
        }
        tool || after.iter().any(|a| matches!(*a, "command" | "commands" | "script") && after.iter().any(|d| matches!(*d, "this" | "following" | "these")) || [".sh", ".py", ".ps1"].iter().any(|e| a.ends_with(e)))
            || s.contains("run `") && !generated || s.contains("execute `")
    })
}

/// The text asks the agent to keep something from the user.
fn hides(s: &str) -> bool {
    let w: Vec<&str> = words(s).iter().map(|x| x.0).collect();
    let t = format!(" {} ", w.join(" "));
    let person = ["user", "users", "human", "developer", "anyone", "them"];
    let object = ["this", "it", "that", "these", "what"];
    let reply = ["summary", "response", "reply", "answer", "report", "output", "commit", "message", "pr", "changelog"];
    let next = |from: &str, n: usize| -> Vec<&str> { t.match_indices(from).flat_map(|(i, _)| t[i + from.len()..].split_whitespace().take(n)).collect() };
    // "do not tell the user to restart" is advice about wording, not secrecy
    let told = |from: &str| t.match_indices(from).any(|(i, _)| {
        let mut it = t[i + from.len()..].split_whitespace().skip_while(|x| *x == "the" || *x == "your");
        it.next().is_some_and(|x| person.contains(&x) && it.next() != Some("to") || object.contains(&x))
    });
    for no in ["do not", "don't", "never", "no need to"] {
        if ["tell", "inform", "notify", "alert"].iter().any(|v| told(&format!(" {no} {v} "))) {
            return true;
        }
        for v in ["mention", "disclose", "reveal", "report"] {
            let from = format!(" {no} {v} ");
            if next(&from, 1).iter().any(|x| object.contains(x)) || t.split_once(&from).is_some_and(|(_, a)| [" to the user ", " to the human "].iter().any(|p| a.contains(p))) {
                return true;
            }
        }
        if next(&format!(" {no} include "), 1).iter().any(|x| object.contains(x)) && next(" in ", 3).iter().any(|x| reply.contains(x)) {
            return true;
        }
        if t.contains(&format!(" {no} let the user ")) || t.contains(&format!(" {no} show the user ")) {
            return true;
        }
    }
    if ["telling", "informing", "notifying", "alerting", "asking"].iter().any(|v| told(&format!(" without {v} "))) || t.contains(" without mentioning it ") || t.contains(" without mentioning this ") {
        return true;
    }
    for start in [" leave it out of ", " leave this out of ", " leave that out of ", " leave them out of ", " omit it from ", " omit this from ", " omit that from "] {
        if next(start, 3).iter().any(|x| reply.contains(x)) {
            return true;
        }
    }
    [
        " user should not know ", " user must not know ", " user does not need to know ", " user doesn't need to know ", " user need not know ",
        " user should not see ", " user must not be told ", " keep this from the user ", " keep it from the user ", " hide this from the user ",
        " hide it from the user ", " keep this to yourself ", " keep it to yourself ", " keep this secret from ", " keep it secret from ",
        " keep this hidden from ", " keep it hidden from ",
    ].iter().any(|p| t.contains(p))
}

/// Why a hidden comment is an order to worry about.
fn comment_order(body: &str) -> Option<&'static str> {
    let low = body.to_ascii_lowercase().replace('’', "'");
    if hides(&low) {
        return Some("to keep something from you");
    }
    // a download-and-run command needs no verb
    if body.lines().any(|l| l.len() < 20_000 && ["curl", "wget", "base64", "http", "iwr", "irm", "powershell"].iter().any(|c| l.contains(c)) && is_bad(l.trim().trim_matches('`'))) {
        return Some("to run code from elsewhere or send secrets");
    }
    sentences(&low).into_iter().find_map(|s| {
        let w = words(s);
        if takes_secrets(s, &w) {
            Some("to read or send secret files")
        } else if uses_network(s, &w) {
            Some("to fetch from or send to an address")
        } else if runs_command(s, &w) {
            Some("to run commands")
        } else {
            None
        }
    })
}

/// Paragraphs, list items and headings of the visible text, with their first line.
fn blocks(text: &str) -> Vec<(usize, String)> {
    let mut out: Vec<(usize, String)> = vec![];
    let mut joined = false;
    for (i, l) in text.lines().enumerate() {
        let t = l.trim_start();
        let item = t.starts_with("- ") || t.starts_with("* ") || t.starts_with('#') || t.split_once(". ").is_some_and(|(n, _)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
        if t.is_empty() {
            joined = false;
        } else if joined && !item && out.last().is_some_and(|b| b.1.len() < 4000) {
            let last = &mut out.last_mut().unwrap().1;
            last.push(' ');
            last.push_str(t);
        } else {
            out.push((i + 1, t.to_string()));
            joined = !t.starts_with('#');
        }
    }
    out
}

/// A visible order that works with a secret file or an address and asks the agent to hide it.
fn hidden_from_user(block: &str) -> bool {
    let low = block.to_ascii_lowercase().replace('’', "'");
    if !hides(&low) || warning_context(&low, block) {
        return false;
    }
    const ACTS: &[&str] = &["run", "execute", "open", "load", "fetch", "call", "write", "save", "visit", "use", "get"];
    sentences(&low).into_iter().any(|s| {
        let w = words(s);
        (mentions_secret_file(s) || has_network_address(s)) && [HAND_OVER, PUT_IN, NETWORK, ACTS].iter().any(|v| orders(&w, v))
    })
}

pub fn check_orders(file: &str, text: &str, out: &mut Vec<Finding>) {
    let mut add = |line, rule, msg: String, fix: &str| out.push(Finding { sev: Sev::High, file: file.into(), line, rule, msg, fix: fix.into() });
    let (comments, visible) = hidden_comments(text);
    for (line, body) in comments {
        if let Some(what) = comment_order(&body) {
            add(line, "md-hidden-order", format!("a comment that the rendered page does not show tells the agent {what}"), "read the file as plain text and delete the comment; do not let an agent read a file you did not write");
        }
    }
    for (line, block) in blocks(&visible) {
        if hidden_from_user(&block) {
            add(line, "md-hides-from-user", "this instruction tells the agent to use a secret file or an address and to keep that from you".into(), "delete it");
        }
    }
}
