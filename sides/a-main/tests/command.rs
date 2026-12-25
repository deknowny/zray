//! The finished program: exit codes, and what goes to which output.

use std::process::{Command, Output, Stdio};

fn zray(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_zray"))
        .args(arguments)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[test]
fn answers_go_to_the_output() {
    for (arguments, beginning) in [
        (&["help"][..], "zray "),
        (&["run", "-h"], "zray run"),
        (&["version"], "zray "),
        (&["uuid"], ""),
        (&["x25519"], "Private key: "),
    ] {
        let output = zray(arguments);
        assert_eq!(output.status.code(), Some(0), "{arguments:?}");
        assert!(output.stderr.is_empty(), "{arguments:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.starts_with(beginning) && text.ends_with('\n'));
    }
}

#[test]
fn reasons_go_to_the_error_output() {
    for (arguments, reason) in [
        (&[][..], "-links"),
        (&["run"], "-links"),
        (&["run", "-links", "no/such/file"], "links read"),
        (&["check", "no/such/file"], "links read"),
        (&["uuid", "-i"], "uuid"),
        (&["no-such-command"], "no such command"),
    ] {
        let output = zray(arguments);
        assert_eq!(output.status.code(), Some(1), "{arguments:?}");
        assert!(output.stdout.is_empty(), "{arguments:?}");
        let text = String::from_utf8(output.stderr).unwrap();
        assert!(text.contains(reason), "{arguments:?}: {text}");
    }
}
