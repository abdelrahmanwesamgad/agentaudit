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

#[test]
fn normal_setups_are_not_high() {
    let d = tempfile::tempdir().unwrap();
    let w = |n: &str, c: &str| std::fs::write(d.path().join(n), c).unwrap();
    w(".gitignore", "target\n");
    w(".mcp.json", r#"{"mcpServers":{"a":{"type":"http","url":"https://mcp.example.com/mcp"}}}"#);
    w(".env.production", "API_URL=https://api.example.com\n");
    w(".env.example", "DJANGO_SECRET_KEY=local-only-change-me\n");
    let f = scan(d.path());
    let sev = |rule: &str| f.iter().find(|x| x.rule == rule).unwrap().sev;
    assert!(sev("mcp-no-auth") == Sev::Low && sev("gitignore-env") == Sev::Medium && sev("secret-possible") == Sev::Medium, "{f:?}");
    assert!(f.iter().all(|x| x.sev != Sev::High), "{f:?}");

    // the same files with a real-looking key are
    w(".env.production", "PAYMENT=sk-fake-DEMO-0123456789abcdef\n");
    w(".env.example", "PAYMENT=sk-fake-DEMO-0123456789abcdef\n");
    let f = scan(d.path());
    for (rule, file) in [("gitignore-env", ".env.production"), ("secret", ".env.production"), ("secret", ".env.example")] {
        assert!(f.iter().any(|x| x.rule == rule && x.file == file && x.sev == Sev::High), "{rule} {file}: {f:?}");
    }
}

#[test]
fn keys_glued_to_a_name_or_url_are_found() {
    let t = "ghp_fakefakefakefakefakefakefakefake1234";
    for l in [format!("X={t}"), format!("curl https://x.invalid/?a={t}"), format!("git clone https://{t}@github.invalid/a/b"), "u=eyJfake.eyJfake0123456789abcdef.fakefake".into()] {
        assert!(scan_line(&l).iter().any(|(k, _, strong)| *strong && (k == "github token" || k == "jwt")), "{l}");
    }
}

#[test]
fn newer_key_formats() {
    let keys = ["ghu_", "npm_", "hf_", "gsk_", "shpat_", "dop_v1_", "whsec_"].map(|p| format!("{p}{}", "Fake0123".repeat(9)));
    for k in keys.iter().map(String::as_str).chain(["ASIAFAKEFAKEFAKEFAKE", "pypi-AgEIfake-fake_fakefakefakefakefakefakefakefakefakefake"]) {
        assert!(scan_line(&format!("v: {k}")).iter().any(|(.., strong)| *strong), "{k}");
    }
    for l in ["hf_transformers_model_loader_for_causal_lm", "npm_config_registry_and_other_long_names", "gsk_a_very_long_function_name_that_goes_on_and_on_and_on"] {
        assert!(scan_line(l).iter().all(|(.., strong)| !strong), "{l}");
    }
}

#[cfg(unix)]
#[test]
fn deep_folders_are_scanned_and_closed_ones_named() {
    let d = tempfile::tempdir().unwrap();
    let deep = d.path().join("d/".repeat(20));
    std::fs::create_dir_all(&deep).unwrap();
    std::fs::write(deep.join(".env.example"), "X=ghp_fakefakefakefakefakefakefakefake1234\n").unwrap();
    let locked = d.path().join("locked");
    std::fs::create_dir(&locked).unwrap();
    std::fs::set_permissions(&locked, std::os::unix::fs::PermissionsExt::from_mode(0o000)).unwrap();
    let f = scan(d.path());
    std::fs::set_permissions(&locked, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    assert!(f.iter().any(|x| x.rule == "secret"), "{f:?}");
    assert!(f.len() == 1 || f.iter().any(|x| x.rule == "not-checked" && x.file == "locked"), "{f:?}");
}
