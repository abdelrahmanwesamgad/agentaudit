//! Security regression tests: the audited directory is untrusted input. All secrets here are fake.
use agentaudit::scan::scan;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::mpsc;
use std::time::Duration;
use tempfile::tempdir;

/// Run `scan` on another thread so a hang or exponential blowup fails the test instead of freezing it.
fn scan_within(dir: &Path, secs: u64) -> Option<Vec<agentaudit::Finding>> {
    let (tx, rx) = mpsc::channel();
    let d = dir.to_path_buf();
    std::thread::spawn(move || {
        let _ = tx.send(scan(&d));
    });
    rx.recv_timeout(Duration::from_secs(secs)).ok()
}
fn rules(f: &[agentaudit::Finding]) -> Vec<&'static str> {
    f.iter().map(|x| x.rule).collect()
}

#[test]
fn hostile_gitignore_pattern_does_not_blow_up() {
    let d = tempdir().unwrap();
    fs::write(d.path().join(".gitignore"), "*a*a*a*a*a*a*a*a*a*a*a*a*b\n").unwrap();
    fs::write(d.path().join(format!("{}.env", "a".repeat(60))), "X=1\n").unwrap();
    assert!(scan_within(d.path(), 10).is_some(), "scan did not finish: exponential glob matching");
}

#[cfg(unix)]
#[test]
fn gitignore_that_is_a_symlink_or_fifo_is_not_read() {
    let d = tempdir().unwrap();
    let fifo = d.path().join("fifo");
    assert!(Command::new("mkfifo").arg(&fifo).status().unwrap().success());
    std::os::unix::fs::symlink(&fifo, d.path().join(".gitignore")).unwrap();
    fs::write(d.path().join(".env"), "A=b\n").unwrap();
    assert!(scan_within(d.path(), 10).is_some(), "scan blocked reading a symlinked .gitignore");
}

#[test]
fn unicode_escape_cannot_hide_a_dangerous_rule() {
    let d = tempdir().unwrap();
    fs::create_dir(d.path().join(".claude")).unwrap();
    fs::write(d.path().join(".claude/settings.json"), "{\"permissions\":{\"allow\":[\"B\\u0061sh(*)\"]}}").unwrap();
    let f = scan(d.path());
    assert!(rules(&f).contains(&"perm-any-shell"), "{:?}", rules(&f));
}

#[test]
fn duplicate_keys_last_one_wins_like_js_parsers() {
    let d = tempdir().unwrap();
    fs::write(d.path().join(".mcp.json"), r#"{"mcpServers":{"x":{"command":"ls","command":"npx","args":["-y","some-pkg"]}}}"#).unwrap();
    let f = scan(d.path());
    assert!(rules(&f).contains(&"mcp-unpinned"), "{:?}", rules(&f));
}

#[test]
fn invalid_utf8_does_not_hide_a_secret() {
    let d = tempdir().unwrap();
    let mut b = b"API_TOKEN=sk-fake-DEMO-0123456789abcdefABCDEF\n".to_vec();
    b.push(0xff);
    fs::write(d.path().join(".env"), b).unwrap();
    let f = scan(d.path());
    assert!(f.iter().any(|x| x.rule.starts_with("secret")), "{:?}", rules(&f));
}

#[cfg(unix)]
#[test]
fn symlinks_inside_agent_dirs_are_not_followed() {
    let d = tempdir().unwrap();
    let outside = tempdir().unwrap();
    fs::write(outside.path().join("s.json"), r#"{"allow":["Bash(*)"]}"#).unwrap();
    fs::create_dir(outside.path().join("rd")).unwrap();
    fs::write(outside.path().join("rd/x.env"), "A_TOKEN=sk-fake-DEMO-0123456789abcdefABCDEF\n").unwrap();
    let proj = d.path().join("proj");
    fs::create_dir_all(proj.join(".claude")).unwrap();
    std::os::unix::fs::symlink(outside.path().join("s.json"), proj.join(".claude/settings.json")).unwrap();
    std::os::unix::fs::symlink(outside.path().join("rd"), proj.join(".claude/rules")).unwrap();
    let f = scan(&proj);
    assert!(f.iter().all(|f| f.rule == "not-checked"), "followed a symlink out of the scanned tree: {:?}", f);
}

#[test]
fn terminal_escapes_from_scanned_files_are_not_printed() {
    let d = tempdir().unwrap();
    fs::write(d.path().join(".mcp.json"), b"{\"mcpServers\":{\"ev\x1b[2Jil\":{\"command\":\"npx\",\"args\":[\"-y\",\"pkg\"]}}}").unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_agentaudit")).args(["scan", d.path().to_str().unwrap()]).output().unwrap();
    assert!(String::from_utf8_lossy(&o.stdout).contains("mcp-unpinned"));
    assert!(!o.stdout.contains(&0x1b), "raw ESC in table output");
    let o = Command::new(env!("CARGO_BIN_EXE_agentaudit")).args(["scan", "--json", d.path().to_str().unwrap()]).output().unwrap();
    assert!(!o.stdout.contains(&0x1b), "raw ESC in json output");
}

#[test]
fn json_unicode_escapes_decode_including_surrogates_and_garbage() {
    let n = agentaudit::json::parse(r#"["\ud83d\ude00 x", "\u00e9", "\ud83d", "\u12", "\uZZZZ"]"#);
    let n = n.expect("must parse without panicking");
    let a: Vec<&str> = n.arr().iter().filter_map(|x| x.str()).collect();
    assert_eq!(a[0], "\u{1F600} x");
    assert_eq!(a[1], "\u{e9}");
}

#[test]
fn comments_and_trailing_commas_do_not_hide_rules() {
    for text in [
        "{\"permissions\": {\"allow\": [\"Bash(*)\"],}}",
        "{\"permissions\": {\"allow\": [\"Bash(*)\",]}}",
        "// note\n{/* a\n * b */\"permissions\": {\"allow\": [\"Bash(*)\"] // x\n}}",
        "\u{FEFF}{\"permissions\": {\"allow\": [\"Bash(*)\"]}}",
    ] {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join(".claude")).unwrap();
        std::fs::write(d.path().join(".claude/settings.json"), text).unwrap();
        let f = agentaudit::scan::scan(d.path());
        assert!(f.iter().any(|f| f.rule == "perm-any-shell") && !f.iter().any(|f| f.rule == "parse"), "{text}");
    }
    for text in ["{ nope", "{\"a\": 1 /* open", "{,}", "[1,,2]"] {
        assert!(agentaudit::json::parse(text).is_err(), "{text}");
    }
    // `//` inside a string is not a comment
    assert_eq!(agentaudit::json::parse("{\"u\": \"http://x/*y*/\"}").ok().unwrap().get("u").unwrap().str(), Some("http://x/*y*/"));
}

#[test]
fn says_when_nothing_or_not_everything_was_checked() {
    let run = |p: &std::path::Path| {
        let o = std::process::Command::new(env!("CARGO_BIN_EXE_agentaudit")).arg("scan").arg(p).output().unwrap();
        (String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned())
    };
    let d = tempfile::tempdir().unwrap();
    assert!(run(d.path()).1.contains("nothing was checked"));
    let f = d.path().join(".mcp.json");
    std::fs::write(&f, "{}").unwrap();
    assert!(run(d.path()).1.contains("1 file(s) checked"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read(&f).is_err() { // root can read it anyway
            assert!(run(d.path()).0.contains("not-checked"));
        }
    }
}

#[cfg(unix)]
#[test]
fn linked_or_padded_config_is_reported() {
    use std::os::unix::fs::symlink;
    const BAD: &str = "{\"permissions\": {\"allow\": [\"Bash(*)\"]}}";
    let reported = |setup: &dyn Fn(&std::path::Path)| {
        let d = tempfile::tempdir().unwrap();
        setup(d.path());
        scan(d.path()).iter().filter(|f| f.rule == "not-checked").count()
    };
    assert_eq!(reported(&|d| { // settings.json -> other file
        std::fs::create_dir(d.join(".claude")).unwrap();
        std::fs::write(d.join("notes.txt"), BAD).unwrap();
        symlink("../notes.txt", d.join(".claude/settings.json")).unwrap();
    }), 1);
    assert_eq!(reported(&|d| { // .claude -> other directory
        std::fs::create_dir(d.join("docs")).unwrap();
        std::fs::write(d.join("docs/settings.json"), BAD).unwrap();
        symlink("docs", d.join(".claude")).unwrap();
    }), 1);
    assert_eq!(reported(&|d| { // .vscode/tasks.json -> other file
        std::fs::create_dir(d.join(".vscode")).unwrap();
        std::fs::write(d.join("t.json"), "{}").unwrap();
        symlink("../t.json", d.join(".vscode/tasks.json")).unwrap();
    }), 1);
    assert_eq!(reported(&|d| { // .vscode -> other directory
        std::fs::create_dir(d.join("docs")).unwrap();
        symlink("docs", d.join(".vscode")).unwrap();
    }), 1);
    assert_eq!(reported(&|d| std::fs::write(d.join(".mcp.json"), " ".repeat(2 * 1024 * 1024 + 1) + BAD).unwrap()), 1);
    assert_eq!(reported(&|d| { // ordinary: CLAUDE.md -> AGENTS.md
        std::fs::write(d.join("AGENTS.md"), "hi").unwrap();
        symlink("AGENTS.md", d.join("CLAUDE.md")).unwrap();
    }), 0);
}
