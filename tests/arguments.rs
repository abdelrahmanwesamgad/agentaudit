//! Wrong arguments are errors, and `tool | head` must not crash.
#![cfg(unix)]
use std::process::{Command, Stdio};

#[test]
fn a_closed_stdout_is_not_a_crash() {
    let d = tempfile::tempdir().unwrap();
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let o = Command::new(env!("CARGO_BIN_EXE_agentaudit")).args(["scan", "."]).current_dir(d.path()).stdout(writer).stderr(Stdio::piped()).output().unwrap();
    assert!(!String::from_utf8_lossy(&o.stderr).contains("panicked"), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(o.status.code(), Some(0));
}

#[test]
fn extra_or_unknown_arguments_are_errors() {
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir(d.path().join("node_modules")).unwrap();
    for args in [&["scan", ".", "other"][..], &["scan", ".", "--jsn"], &["scan", "--jsn"]] {
        let o = Command::new(env!("CARGO_BIN_EXE_agentaudit")).args(args).current_dir(d.path()).output().unwrap();
        assert_eq!(o.status.code(), Some(2), "{args:?}");
        assert!(o.stdout.is_empty(), "{args:?}");
    }
}
