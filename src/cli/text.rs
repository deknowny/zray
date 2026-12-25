//! What the `zray` command says about itself: help pages and the version line.
//!
//! Every page ends with a newline and is meant for standard output.

/// Shown for `zray help` and when the command is unknown.
pub const OVERVIEW: &str = "\
zray carries connections through share links: a local SOCKS5 and HTTP proxy.

  zray run -links links.txt  start the proxy with the links of links.txt
  zray check links.txt       tell which share links of a file work
  zray uuid                  make a user ID
  zray x25519                make a REALITY key pair
  zray version               tell which zray this is

`zray help <command>` explains one command.

Exit code: 0 when the command did its job, 1 when it failed; the reason goes to stderr.
";

/// Help for `run`.
pub const RUN: &str = "\
zray run -links FILE [-index N] [-listen IP:PORT] [-user U -password P] [-allow-unverified]

Starts a local SOCKS5 and HTTP proxy that sends everything through one share link at a
time, and keeps it running until it is interrupted. It begins with the first link of the
file, and does not start if it cannot use that one; others it cannot use are left out.
When the server in use refuses, or does not answer for 8 s, others are tried. One that
answers takes its place: at once after a refusal, later if the silence lasts.

  -links FILE             links, one per line, or a base64 subscription
  -index N                use this link only, from 0
  -listen IP:PORT         where to listen (default 127.0.0.1:1080)
  -user U, -password P    what clients must give; required beyond this computer
  -allow-unverified       do not check the certificate if the link says so (insecure=1);
                          without this it is checked like any other

Try the links first, then start:
  zray check links.txt
  zray run -links links.txt

Exit code: 0 after a normal stop, 1 when the link is bad or zray could not start.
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
    }
}
