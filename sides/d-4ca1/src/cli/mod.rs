//! The `zray` command line: which command was asked for, and the small commands themselves.

mod check;
mod local;
mod network;
mod servers;
mod text;

use std::ffi::OsString;
use std::io::{self, Write as _};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use zray_machine::Random as _;

use crate::client::driver::SystemRandom;
use crate::error::{Result, ZrayError};
use crate::reality::PrivateKey;

/// What was asked for, with its options understood.
#[derive(Debug, Eq, PartialEq)]
enum Command {
    Run(local::LocalOptions),
    Check(check::CheckOptions),
    /// The text to derive the ID from; `None`: a random one.
    Uuid(Option<String>),
    X25519(KeyOptions),
    Version,
    /// A page to show.
    Help(&'static str),
    Unknown,
}

#[derive(Default, Eq, PartialEq)]
struct KeyOptions {
    /// `None`: a new one.
    private: Option<[u8; 32]>,
    standard: bool,
}

/// Without the key itself.
impl std::fmt::Debug for KeyOptions {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("KeyOptions")
            .field("private", &self.private.is_some())
            .field("standard", &self.standard)
            .finish()
    }
}

const fn usage(command: &'static str, reason: &'static str) -> ZrayError {
    ZrayError::Protocol {
        protocol: command,
        reason,
    }
}

/// The name of an option, with one dash or two; `None`: not an option.
fn option(argument: &str) -> Option<&str> {
    let name = argument.strip_prefix('-')?;
    Some(name.strip_prefix('-').unwrap_or(name))
}

fn asks_for_help(argument: &str) -> bool {
    matches!(option(argument), Some("h" | "help"))
}

impl Command {
    /// `arguments`: without the program's name.
    fn parse(mut arguments: Vec<String>) -> Result<Self> {
        // Without a command, what is there are the options of `run`.
        let command = match arguments.first() {
            Some(first) if asks_for_help(first) => {
                arguments.remove(0);
                "help".to_owned()
            }
            Some(first) if option(first).is_none() => arguments.remove(0),
            _ => "run".to_owned(),
        };
        if arguments.first().is_some_and(|first| asks_for_help(first))
            && let Some(page) = text::help_for(&command)
        {
            return Ok(Self::Help(page));
        }
        match command.as_str() {
            "run" => local::LocalOptions::parse(arguments).map(Self::Run),
            "check" => check::CheckOptions::parse(arguments).map(Self::Check),
            "uuid" => parse_uuid(arguments).map(Self::Uuid),
            "x25519" => parse_x25519(arguments).map(Self::X25519),
            "version" if arguments.is_empty() => Ok(Self::Version),
            "version" => Err(usage("version", "it takes no options")),
            "help" => match arguments.as_slice() {
                [] => Ok(Self::Help(text::OVERVIEW)),
                [command] => Ok(text::help_for(command).map_or(Self::Unknown, Self::Help)),
                _ => Err(usage("help", "one command at a time")),
            },
            _ => Ok(Self::Unknown),
        }
    }
}

fn parse_uuid(arguments: Vec<String>) -> Result<Option<String>> {
    let wrong = |reason| Err(usage("uuid", reason));
    let mut derived = None;
    let mut arguments = arguments.into_iter();
    while let Some(argument) = arguments.next() {
        match (option(&argument), derived.is_some()) {
            (Some("i"), false) => match arguments.next() {
                Some(text) => derived = Some(text),
                None => return wrong("-i needs a text"),
            },
            (Some("i"), true) => return wrong("-i is given twice"),
            (Some(_), _) => return wrong("unknown option"),
            (None, _) => return wrong("a text goes after -i; quote it if it has spaces"),
        }
    }
    Ok(derived)
}

fn parse_x25519(arguments: Vec<String>) -> Result<KeyOptions> {
    let wrong = |reason| Err(usage("x25519", reason));
    let mut options = KeyOptions::default();
    let mut arguments = arguments.into_iter();
    while let Some(argument) = arguments.next() {
        match option(&argument) {
            Some("std-encoding") => options.standard = true,
            Some("i") if options.private.is_some() => return wrong("-i is given twice"),
            Some("i") => {
                let Some(text) = arguments.next() else {
                    return wrong("-i needs a private key");
                };
                options.private = parse_key(&text);
                if options.private.is_none() {
                    return wrong("-i needs a private key: 32 bytes in base64");
                }
            }
            Some(_) => return wrong("unknown option"),
            None => return wrong("a private key goes after -i"),
        }
    }
    Ok(options)
}

/// A key in either alphabet, padded or not: both are what `zray x25519` itself prints.
fn parse_key(text: &str) -> Option<[u8; 32]> {
    let text = text.trim_end_matches('=');
    let text = text.replace('+', "-").replace('/', "_");
    URL_SAFE_NO_PAD.decode(text).ok()?.try_into().ok()
}

fn uuid(derived: Option<&str>) -> Result<String> {
    let id = match derived {
        Some(text) => crate::named_id::id_from_text(text)
            .map_err(|_| usage("uuid", "the text after -i is longer than 30 bytes"))?,
        None => {
            let mut bytes = [0; 16];
            SystemRandom.fill(&mut bytes);
            uuid::Builder::from_random_bytes(bytes).into_uuid()
        }
    };
    Ok(format!("{id}\n"))
}

fn x25519(options: &KeyOptions) -> String {
    let private = options.private.unwrap_or_else(|| {
        let mut bytes = [0; 32];
        SystemRandom.fill(&mut bytes);
        bytes
    });
    let private = PrivateKey::from_bytes(private);
    let encode = |key: &[u8; 32]| {
        if options.standard {
            STANDARD.encode(key)
        } else {
            URL_SAFE_NO_PAD.encode(key)
        }
    };
    format!(
        "Private key: {}\nPublic key: {}\n",
        encode(private.as_bytes()),
        encode(private.public_key().as_bytes())
    )
}

/// Runs the command line and returns when the command is done.
///
/// # Errors
///
/// The command line is wrong, or the command failed.
pub fn main(arguments: impl IntoIterator<Item = OsString>) -> Result<()> {
    let arguments = arguments
        .into_iter()
        .map(OsString::into_string)
        .collect::<std::result::Result<_, _>>()
        .map_err(|_| usage("zray", "the command line is not UTF-8"))?;
    match Command::parse(arguments)? {
        Command::Run(options) => wait_for(local::run(options)),
        Command::Check(options) => wait_for(check::run(options)),
        Command::Uuid(derived) => print(&uuid(derived.as_deref())?),
        Command::X25519(options) => print(&x25519(&options)),
        Command::Version => print(&format!("{}\n", text::version_line())),
        Command::Help(page) => print(page),
        Command::Unknown => {
            eprintln!("{}", text::OVERVIEW);
            Err(usage("zray", "no such command"))
        }
    }
}

/// A closed pipe is an error to report, not a panic.
fn print(text: &str) -> Result<()> {
    let mut output = io::stdout().lock();
    output
        .write_all(text.as_bytes())
        .and_then(|()| output.flush())
        .map_err(|source| ZrayError::io("output", source))
}

fn wait_for(command: impl Future<Output = Result<()>>) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|source| ZrayError::io("threads", source))?;
    let result = runtime.block_on(command);
    // A name lookup still under way must not hold the exit.
    runtime.shutdown_background();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(line: &str) -> Result<Command> {
        Command::parse(line.split_whitespace().map(str::to_owned).collect())
    }

    #[test]
    fn every_command_is_understood() {
        assert!(matches!(parse("run -links x"), Ok(Command::Run(_))));
        assert!(matches!(parse("--links x"), Ok(Command::Run(_))));
        assert!(matches!(parse("check x"), Ok(Command::Check(_))));
        assert_eq!(parse("uuid").unwrap(), Command::Uuid(None));
        for line in ["uuid -i a", "uuid --i a"] {
            assert_eq!(parse(line).unwrap(), Command::Uuid(Some("a".to_owned())));
        }
        let standard = KeyOptions {
            private: None,
            standard: true,
        };
        assert_eq!(
            parse("x25519 --std-encoding").unwrap(),
            Command::X25519(standard)
        );
        assert_eq!(parse("version").unwrap(), Command::Version);
        assert_eq!(parse("vless").unwrap(), Command::Unknown);
    }

    #[test]
    fn help_is_found_from_both_sides() {
        for line in ["help", "-h", "-help", "--help"] {
            assert_eq!(parse(line).unwrap(), Command::Help(text::OVERVIEW));
        }
        for command in ["run", "check", "uuid", "x25519", "version"] {
            let page = Command::Help(text::help_for(command).unwrap());
            for line in [
                format!("help {command}"),
                format!("--help {command}"),
                format!("{command} -h"),
                format!("{command} --help"),
            ] {
                assert_eq!(parse(&line).unwrap(), page, "{line}");
            }
        }
        assert_eq!(parse("help vless").unwrap(), Command::Unknown);
        assert!(parse("help run check").is_err());
    }

    #[test]
    fn a_wrong_line_is_refused_and_not_quoted() {
        for line in [
            "",
            "run",
            "run -links",
            "run -links x -c SECRET",
            "check",
            "uuid SECRET",
            "uuid -i",
            "uuid -i a -i SECRET",
            "uuid -x SECRET",
            "x25519 SECRET",
            "x25519 -i",
            "x25519 -i SECRET",
            "version SECRET",
        ] {
            let error = parse(line).expect_err(line).to_string();
            assert!(!error.contains("SECRET"), "{line}: {error}");
        }
    }

    #[test]
    fn ids_are_random_unless_derived() {
        assert_ne!(uuid(None).unwrap(), uuid(None).unwrap());
        assert_eq!(uuid(None).unwrap().len(), 37);
        assert_eq!(uuid(Some("a")).unwrap(), uuid(Some("a")).unwrap());
        assert!(uuid(Some(&"x".repeat(31))).is_err());
    }

    /// Alice's keys, RFC 7748, section 6.1.
    #[test]
    fn the_public_key_belongs_to_the_private_one() {
        let bytes = |text: &str| -> [u8; 32] { hex::decode(text).unwrap().try_into().unwrap() };
        let private = bytes(
            "77076d0a7318a57d3c16c17251b26645\
                             df4c2f87ebc0992ab177fba51db92c2a",
        );
        let public = bytes(
            "8520f0098930a754748b7ddcb43ef75a\
                            0dbf3a0d26381af4eba4a98eaa9b4e6a",
        );
        for (standard, encoded) in [
            (
                false,
                [private, public].map(|key| URL_SAFE_NO_PAD.encode(key)),
            ),
            (true, [private, public].map(|key| STANDARD.encode(key))),
        ] {
            assert_eq!(parse_key(&encoded[0]), Some(private));
            let printed = x25519(&KeyOptions {
                private: Some(private),
                standard,
            });
            let [private, public] = encoded;
            assert_eq!(
                printed,
                format!("Private key: {private}\nPublic key: {public}\n")
            );
        }
        assert_ne!(
            x25519(&KeyOptions::default()),
            x25519(&KeyOptions::default())
        );
    }
}
