use agentaudit::{json, scan::scan, secrets::scan_line, Sev};
use std::path::Path;
use std::process::Command;

fn fx(n: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(n)
}
fn has(fs: &[agentaudit::Finding], rule: &str, file: &str, line: usize) -> bool {
    fs.iter().any(|f| f.rule == rule && f.file == file && f.line == line)
}

#[test]
fn demo_fixture_findings() {
    let f = scan(&fx("demo"));
    for (rule, file, line) in [
        ("prompts-disabled", ".claude/settings.json", 3),
        ("perm-any-shell", ".claude/settings.json", 5),
        ("perm-curl-sh", ".claude/settings.json", 6),
        ("perm-rm", ".claude/settings.json", 7),
        ("perm-force-push", ".claude/settings.json", 8),
        ("perm-credential-path", ".claude/settings.json", 9),
        ("perm-env-file", ".claude/settings.json", 10),
        ("hook-remote-exec", ".claude/settings.json", 18),
        ("secret", ".claude/settings.json", 23),
        ("secret", ".env", 2),
        ("gitignore-env", ".env", 1),
        ("gitignore-agent-state", ".claude/settings.local.json", 1),
        ("mcp-unpinned", ".mcp.json", 3),
        ("mcp-unpinned", ".mcp.json", 4),
        ("mcp-broad-root", ".mcp.json", 3),
        ("mcp-no-auth", ".mcp.json", 5),
        ("mcp-cleartext", ".mcp.json", 6),
        ("mcp-literal-secret", ".mcp.json", 9),
        ("mcp-literal-secret", ".mcp.json", 14),
    ] {
        assert!(has(&f, rule, file, line), "missing {rule} {file}:{line}");
    }
    // pinned package (@example/db@1.2.3, line 13) must not be flagged
    assert!(!f.iter().any(|x| x.rule == "mcp-unpinned" && x.line == 13));
    // plain `npm test` allow must not be flagged
    assert!(!f.iter().any(|x| x.file.ends_with("settings.local.json") && x.rule.starts_with("perm")));
    // hook finding reported once
    assert_eq!(f.iter().filter(|x| x.rule == "hook-remote-exec").count(), 1);
}

#[test]
fn clean_fixture_has_no_findings() {
    let f = scan(&fx("clean"));
    assert!(f.is_empty(), "{:?}", f);
}

#[test]
fn never_prints_secret_values() {
    let all = format!("{:?}", scan(&fx("demo")));
    assert!(!all.contains("0123456789abcdef") && !all.contains("fake-DEMO-password"));
}

#[test]
fn secret_shapes() {
    assert!(!scan_line("key = sk-fake-DEMO-0123456789abcdef").is_empty());
    assert!(scan_line("API_KEY=${API_KEY}").is_empty());
    assert!(scan_line("let x = 1;").is_empty());
}

#[test]
fn json_lines_and_errors() {
    let n = json::parse("{\n \"a\": [\n  \"x\",\n  {\"b\": 1}\n ]\n}").unwrap();
    assert_eq!(n.get("a").unwrap().line, 2);
    assert_eq!(n.get("a").unwrap().arr()[0].line, 3);
    assert!(json::parse("{\"a\": 1,,}").is_err());
    assert!(json::parse("{\"a\": 1} x").is_err());
}

#[test]
fn cli_exit_codes_and_json() {
    let bin = env!("CARGO_BIN_EXE_agentaudit");
    let d = Command::new(bin).args(["scan", "--json"]).arg(fx("demo")).output().unwrap();
    assert_eq!(d.status.code(), Some(1));
    let out = String::from_utf8(d.stdout).unwrap();
    assert!(out.contains("\"severity\":\"HIGH\""));
    json::parse(&out).expect("--json output must be valid JSON");
    let c = Command::new(bin).arg("scan").arg(fx("clean")).output().unwrap();
    assert_eq!(c.status.code(), Some(0));
    let u = Command::new(bin).arg("bogus").output().unwrap();
    assert_eq!(u.status.code(), Some(2));
    assert!(Sev::High > Sev::Medium);
}
