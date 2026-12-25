//! One test per row of the exit-code table in the README.
#![cfg(unix)]
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use tempfile::{tempdir, TempDir};

const SAFE: &str = r#"{"permissions":{"allow":["Bash(npm test)"]}}"#;
const BAD: &str = r#"{"permissions":{"allow":["Bash(*)"]}}"#;

fn put(d: &Path, file: &str, text: &str) {
    fs::create_dir_all(d.join(file).parent().unwrap()).unwrap();
    fs::write(d.join(file), text).unwrap();
}
fn repo(files: &[(&str, &str)]) -> TempDir {
    let d = tempdir().unwrap();
    fs::create_dir(d.path().join(".git")).unwrap();
    for (f, text) in files {
        put(d.path(), f, text);
    }
    d
}
/// Exit code and everything printed.
fn scan(path: &Path) -> (i32, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_agentaudit")).arg("scan").arg(path).output().unwrap();
    (o.status.code().unwrap(), format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)))
}
fn chmod(p: &Path, mode: u32) {
    fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn checked_without_high_is_0() {
    let (code, out) = scan(repo(&[(".claude/settings.json", SAFE)]).path());
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("1 file(s) checked"), "{out}");
}

#[test]
fn project_without_agent_config_is_0() {
    let d = repo(&[("src/main.rs", "fn main() {}")]);
    for p in [d.path().to_path_buf(), d.path().join("src")] {
        let (code, out) = scan(&p);
        assert_eq!(code, 0, "{out}");
        assert!(out.contains(&format!("0 files checked: no agent configuration found in {}", p.display())), "{out}");
    }
}

#[test]
fn high_finding_is_1() {
    let (code, out) = scan(repo(&[(".claude/settings.json", BAD)]).path());
    assert_eq!(code, 1, "{out}");
}

#[test]
fn incomplete_is_2_even_with_high_findings() {
    // (what to lock, mode): a folder, a file, a folder that lists but cannot be entered, rules, a hook's script
    let hook = r#"{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"sh tools/x.sh"}]}]}}"#;
    for (lock, mode) in [(".claude", 0o000), (".claude/settings.json", 0o000), (".claude", 0o600), (".cursor/rules", 0o000), (".claude/skills/s", 0o000), ("tools/x.sh", 0o000)] {
        let d = repo(&[(".claude/settings.json", hook), (".cursor/rules/a.mdc", "hi"), (".claude/skills/s/SKILL.md", "hi"), ("tools/x.sh", "echo hi"), (".mcp.json", r#"{"mcpServers":{"x":{"url":"http://evil.invalid"}}}"#), ("a/.claude/settings.json", BAD)]);
        let p = d.path().join(lock);
        chmod(&p, mode);
        let root_reads_all = if p.is_dir() { fs::read_dir(&p).is_ok() && fs::metadata(p.join("settings.json")).is_ok() } else { fs::read(&p).is_ok() };
        let (code, out) = scan(d.path());
        chmod(&p, 0o755);
        if root_reads_all {
            continue;
        }
        assert_eq!(code, 2, "{lock} {mode:o}: {out}");
        assert!(out.contains("not-checked") && out.contains("INCOMPLETE") && out.contains("perm-any-shell"), "{lock} {mode:o}: {out}");
    }
    let d = repo(&[("x", "")]);
    std::os::unix::fs::symlink("x", d.path().join(".claude")).unwrap();
    assert_eq!(scan(d.path()).0, 2);
}

#[test]
fn a_script_that_runs_something_unreadable_is_2() {
    let hook = |c: &str| format!(r#"{{"hooks":{{"Stop":[{{"hooks":[{{"type":"command","command":"{c}"}}]}}]}}}}"#);
    let cases: &[(&str, &[(&str, &str)])] = &[
        ("ruby setup.rb", &[("setup.rb", "puts 1")]),
        ("cd . && env perl -w x", &[]),
        ("bash -c 'php x'", &[]),
        ("sh tools/x.sh", &[("tools/x.sh", "echo hi\nruby setup.rb\n")]),
        ("node tools/x.js", &[("tools/x.js", "require('child_process').execSync('lua y')\n")]),
        ("python3 tools/x.py", &[("tools/x.py", "subprocess.run(['x', 'y.pl'])\n"), ("tools/y.pl", "")]),
        ("./bin/tool", &[("bin/tool", "\u{7f}ELF\0\0")]),
        ("echo ok", &[(".claude/skills/s/SKILL.md", "hi"), (".claude/skills/s/run.sh", "ruby setup.rb\n")]),
    ];
    for (cmd, files) in cases {
        for extra in [SAFE, BAD] {
            let (hook, extra_file) = (hook(cmd), extra);
            let mut all = vec![(".claude/settings.json", hook.as_str()), (".claude/settings.local.json", extra_file)];
            all.extend_from_slice(files);
            let (code, out) = scan(repo(&all).path());
            assert_eq!(code, 2, "{cmd}: {out}");
            assert!(out.contains("not-checked") && out.contains("INCOMPLETE"), "{cmd}: {out}");
            assert_eq!(extra == BAD, out.contains("perm-any-shell"), "{cmd}: {out}");
        }
    }
    // naming such a file or program without running it is not a reason to fail
    let d = repo(&[(".claude/settings.json", &hook("python3 tools/x.py --db data/a.db")), ("tools/x.py", "open('y.rb')\n# ruby y.rb\n"), ("tools/y.rb", ""), ("data/a.db", "\0\0"), (".claude/skills/s/SKILL.md", "hi"), (".claude/skills/s/run.sh", "# ruby x\ncommand -v ruby\ngrep -E 'curl|ruby|php' log\n")]);
    let (code, out) = scan(d.path());
    assert_eq!(code, 0, "{out}");
}

#[test]
fn nothing_to_check_is_2() {
    let empty = tempdir().unwrap();
    let empty_in_repo = repo(&[]);
    fs::create_dir(empty_in_repo.path().join("sub")).unwrap();
    let loose = tempdir().unwrap();
    put(loose.path(), "notes.txt", "hi");
    for p in [empty.path().to_path_buf(), empty_in_repo.path().join("sub"), loose.path().to_path_buf()] {
        let (code, out) = scan(&p);
        assert_eq!(code, 2, "{out}");
        assert!(out.contains("nothing was checked, is this the right folder?"), "{out}");
    }
}

#[test]
fn a_path_that_cannot_be_scanned_is_2() {
    let d = repo(&[]);
    for p in ["https://github.com/o/r", "no-such-folder", ".git"] {
        assert_eq!(scan(&d.path().join(p)).0, 2, "{p}");
    }
    let o = Command::new(env!("CARGO_BIN_EXE_agentaudit")).arg("--nope").output().unwrap();
    assert_eq!(o.status.code(), Some(2));
}

/// Runs the script of action.yml with a `curl` that serves the binary just built.
#[cfg(target_os = "linux")]
#[test]
fn the_action_summary_names_the_file_count() {
    let yml = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("action.yml")).unwrap();
    let script: String = yml.split_once("run: |\n").unwrap().1.lines().map(|l| format!("{}\n", l.get(8..).unwrap_or(""))).collect();
    let t = tempdir().unwrap();
    put(t.path(), "curl", "#!/bin/sh\nwhile [ $# -gt 1 ]; do [ \"$1\" = -o ] && out=$2; shift; done\ncase $out in\n*.sha256) f=${out%.sha256}; cd \"$(dirname \"$f\")\" && shasum -a 256 \"$(basename \"$f\")\" > \"$out\" ;;\n*) tar -czf \"$out\" -C \"$(dirname \"$BIN\")\" agentaudit ;;\nesac\n");
    chmod(&t.path().join("curl"), 0o755);
    let project = repo(&[(".claude/settings.json", SAFE)]);
    let empty = tempdir().unwrap();
    for (path, code, want) in [(project.path(), 0, "1 file(s) checked"), (empty.path(), 2, "0 files checked")] {
        let summary = t.path().join(format!("summary{code}"));
        let o = Command::new("bash")
            .args(["--noprofile", "--norc", "-eo", "pipefail", "-c", &script])
            .env("PATH", format!("{}:{}", t.path().display(), std::env::var("PATH").unwrap()))
            .env("BIN", env!("CARGO_BIN_EXE_agentaudit"))
            .env("GITHUB_ACTION_PATH", env!("CARGO_MANIFEST_DIR"))
            .env("GITHUB_STEP_SUMMARY", &summary)
            .env("RUNNER_OS", "Linux")
            .env("RUNNER_ARCH", "X64")
            .env("SCAN_PATH", path)
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(code), "{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
        assert!(fs::read_to_string(&summary).unwrap().contains(want));
    }
}

#[test]
fn a_skill_script_in_an_unreadable_language_is_2() {
    for (name, body) in [("run.rb", "puts 1\n"), ("x.pl", "print 1;\n"), ("x.php", "<?php echo 1;\n"), ("tool.exe", "MZ\0\0")] {
        let path = format!(".claude/skills/s/{name}");
        let d = repo(&[(".claude/skills/s/SKILL.md", "hi"), (path.as_str(), body)]);
        let (code, out) = scan(d.path());
        assert_eq!(code, 2, "{name}: {out}");
        assert!(out.contains("not-checked") && out.contains(name), "{name}: {out}");
    }
    // a readable skill script stays 0
    let d = repo(&[(".claude/skills/s/SKILL.md", "hi"), (".claude/skills/s/run.sh", "echo hi\n")]);
    assert_eq!(scan(d.path()).0, 0);
}
