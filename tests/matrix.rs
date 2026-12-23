//! Runs `lab/compat.py`: this client and Xray's against releases of every server in
//! `lab/servers.json`. Downloads them on the first run (Linux x86-64).
//!
//! `cargo test --test matrix -- --ignored`; the reference client is `XRAY_BIN`.

use std::process::Command;

#[test]
#[ignore = "requires XRAY_BIN=/path/to/xray, python3, openssl and the internet for the releases"]
fn matrix_of_servers() {
    let Some(xray) = std::env::var_os("XRAY_BIN") else {
        return;
    };
    // The output is inherited, so the table is seen in a green run too.
    let status = Command::new("python3")
        .args(["-I", concat!(env!("CARGO_MANIFEST_DIR"), "/lab/compat.py")])
        .env("ZRAY", env!("CARGO_BIN_EXE_zray"))
        .env("XRAY", xray)
        .status()
        .unwrap();
    assert!(status.success(), "see the table above");
}
