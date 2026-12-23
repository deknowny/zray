//! What the `zray` command says about itself: help pages, the version line, the config verdict.
//!
//! Every page ends with a newline and is meant for standard output.

/// Shown for `zray help` and when the command is unknown.
pub const OVERVIEW: &str = "\
zray carries connections over VLESS and REALITY. It reads Xray-compatible JSON settings.

  zray run -c client.json    start with the settings in client.json
  zray check links.txt       tell which share links of a file work
  zray uuid                  make a user ID
  zray x25519                make a REALITY key pair
  zray version               tell which zray this is

`zray` without a command does the same as `zray run`.
`zray help <command>` explains one command.

Exit code: 0 when the command did its job, 1 when it failed; the reason goes to stderr.
";

/// Help for `run`.
pub const RUN: &str = "\
zray run [-c FILE] [-format auto|json] [-test | -dump]
zray run -links FILE [-index N] [-listen IP:PORT] [-user U -password P] [-allow-unverified]

Starts zray and keeps it running until it is interrupted.

  -c FILE, -config FILE   settings to use; `stdin:` reads them from standard input
  -format auto|json       how the settings are written; JSON is the only format zray reads
  -test                   check the settings and exit without opening any connection
  -dump                   print the settings as zray understood them, in JSON, and exit

One settings file per run. Without -c, zray takes config.json from the current folder;
if there is none, it reads standard input.

With -links: a local SOCKS5 and HTTP proxy through one share link, without a settings file.

  -links FILE             links, one per line, or a base64 subscription
  -index N                which link to use, from 0 (default 0)
  -listen IP:PORT         where to listen (default 127.0.0.1:1080)
  -user U, -password P    what clients must give; required beyond this computer
  -allow-unverified       use a link that turns the certificate check off (insecure=1)

Try the settings first, then start:
  zray run -test -c client.json
  zray run -c client.json

Exit code: 0 after a normal stop or a passed check, 1 when the settings are bad or zray
could not start.
";

/// Help for `uuid`.
pub const UUID: &str = "\
zray uuid [-i TEXT]

Prints an ID for a VLESS user: a new random one each time.

  -i TEXT   derive the ID from TEXT instead (30 bytes at most). The same text always gives
            the same ID, in Xray too, so anyone who guesses the text knows the ID.

Examples:
  zray uuid
  zray uuid -i kitchen-tablet

Exit code: 0, or 1 when TEXT is too long.
";

/// Help for `x25519`.
pub const X25519: &str = "\
zray x25519 [-i PRIVATE_KEY] [--std-encoding]

Prints a key pair for REALITY. The private key stays on the server, the public key goes to
the clients.

  -i PRIVATE_KEY    print the public key that belongs to this private key (base64url)
  --std-encoding    print ordinary base64 instead of base64url

Example:
  zray x25519

Exit code: 0, or 1 when PRIVATE_KEY is not a valid key.
";

/// Help for `version`.
pub const VERSION: &str = "\
zray version

Prints the name and the version of this program.

Exit code: 0.
";

/// Printed by `zray run -test` when the settings can be used.
pub const SETTINGS_ACCEPTED: &str = "zray: the settings are valid";

/// The page for a command, or `None` for a command zray does not have.
pub fn help_for(command: &str) -> Option<&'static str> {
    Some(match command {
        "run" => RUN,
        "check" => super::check::HELP,
        "uuid" => UUID,
        "x25519" => X25519,
        "version" => VERSION,
        _ => return None,
    })
}

/// The line `zray version` prints.
pub fn version_line() -> String {
    format!("zray {}", env!("CARGO_PKG_VERSION"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_listed_command_has_a_page() {
        let listed: Vec<&str> = OVERVIEW
            .lines()
            .filter_map(|line| line.strip_prefix("  zray ")?.split_whitespace().next())
            .collect();
        assert_eq!(listed, ["run", "check", "uuid", "x25519", "version"]);
        for command in listed {
            let page = help_for(command).unwrap();
            assert!(page.starts_with(&format!("zray {command}")), "{command}");
            assert!(page.contains("Exit code: 0"), "{command}");
            assert!(page.ends_with('\n') && page.lines().all(|line| line.len() <= 92));
        }
        assert_eq!(help_for("tls"), None);
    }

    #[test]
    fn the_program_calls_itself_zray() {
        assert_eq!(version_line(), concat!("zray ", env!("CARGO_PKG_VERSION")));
        assert!(SETTINGS_ACCEPTED.starts_with("zray"));
    }
}
