//! The `zray` command: runs a settings file and makes IDs and keys for one.

mod named_id;
mod text;

mod check;
mod local;

use std::ffi::OsString;
use std::fs;
use std::io::{self, Read};
use std::path::PathBuf;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use rand::TryRng;
use rand::rngs::SysRng;
use uuid::{Builder, Uuid};

use crate::config::{Config, XrayConfig};
use crate::error::{Result, ZrayError};
use crate::observability::init_tracing;
use crate::runtime::RuntimeState;
use crate::transport::reality::PrivateKey;

/// Runs the CLI using process arguments.
pub async fn run_from_env() -> Result<()> {
    run(std::env::args_os()).await
}

/// Runs the CLI using an explicit argument vector.
pub async fn run(args: impl IntoIterator<Item = OsString>) -> Result<()> {
    match CliCommand::parse(args)? {
        CliCommand::Help { topic } => print_help(topic.as_deref()),
        CliCommand::Version => {
            println!("{}", text::version_line());
            Ok(())
        }
        CliCommand::Run(options) => run_config(options).await,
        CliCommand::Local(options) => local::run(options).await,
        CliCommand::Check(options) => check::run(options).await,
        CliCommand::Uuid { input } => {
            println!("{}", generate_uuid(input.as_deref())?);
            Ok(())
        }
        CliCommand::X25519 {
            input,
            standard_encoding,
        } => {
            print_x25519(input.as_deref(), standard_encoding)?;
            Ok(())
        }
    }
}

async fn run_config(options: RunOptions) -> Result<()> {
    if !matches!(options.format.as_str(), "auto" | "json") {
        return Err(cli_error("config format is unsupported"));
    }
    let (config, raw) = load_config(config_file(&options)?)?;
    if options.dump {
        println!(
            "{}",
            serde_json::to_string_pretty(&raw).map_err(ZrayError::from)?
        );
        return Ok(());
    }
    if options.test {
        println!("{}", text::SETTINGS_ACCEPTED);
        return Ok(());
    }

    let logging = init_tracing()?;
    let state = RuntimeState::new().with_log_guard(logging.worker_guard);
    tokio::select! {
        result = state.run_config(config) => result,
        signal = tokio::signal::ctrl_c() => {
            signal.map_err(|source| ZrayError::io("signal ctrl-c", source))?;
            state.shutdown.cancel();
            Ok(())
        }
    }
}

fn load_config(path: ConfigSource) -> Result<(Config, XrayConfig)> {
    let input = match path {
        ConfigSource::Path(path) => {
            fs::read_to_string(&path).map_err(|source| ZrayError::io("config read", source))?
        }
        ConfigSource::Stdin => {
            let mut input = String::new();
            io::stdin()
                .read_to_string(&mut input)
                .map_err(|source| ZrayError::io("config stdin read", source))?;
            input
        }
    };
    let raw = XrayConfig::from_json(&input)?;
    let config = Config::normalize(raw.clone())?;
    Ok((config, raw))
}

/// The settings to use: the one named, `config.json` here, or standard input.
fn config_file(options: &RunOptions) -> Result<ConfigSource> {
    match options.config_files.as_slice() {
        [one] => Ok(one.clone()),
        [] => {
            let here = PathBuf::from("config.json");
            Ok(if here.is_file() {
                ConfigSource::Path(here)
            } else {
                ConfigSource::Stdin
            })
        }
        _ => Err(cli_error("only one config file is supported")),
    }
}

fn print_help(topic: Option<&str>) -> Result<()> {
    let page = match topic {
        None => text::OVERVIEW,
        Some(command) => {
            text::help_for(command).ok_or_else(|| cli_error("command is unsupported"))?
        }
    };
    print!("{page}");
    Ok(())
}

fn generate_uuid(input: Option<&str>) -> Result<Uuid> {
    match input {
        None | Some("") => {
            let mut bytes = [0; 16];
            fill_random(&mut bytes)?;
            Ok(Builder::from_random_bytes(bytes).into_uuid())
        }
        Some(input) => {
            named_id::id_from_text(input).map_err(|_| cli_error("uuid input is too long"))
        }
    }
}

fn print_x25519(input: Option<&str>, standard_encoding: bool) -> Result<()> {
    let private = match input {
        Some(input) if !input.is_empty() => PrivateKey::from_base64_url(input)?,
        _ => {
            let mut bytes = [0; 32];
            fill_random(&mut bytes)?;
            PrivateKey::from_bytes(bytes)
        }
    };
    let public = private.public_key();
    if standard_encoding {
        println!("Private key: {}", STANDARD.encode(private.as_bytes()));
        println!("Public key: {}", STANDARD.encode(public.as_bytes()));
    } else {
        println!(
            "Private key: {}",
            URL_SAFE_NO_PAD.encode(private.as_bytes())
        );
        println!("Public key: {}", URL_SAFE_NO_PAD.encode(public.as_bytes()));
    }
    Ok(())
}

fn fill_random(output: &mut [u8]) -> Result<()> {
    SysRng
        .try_fill_bytes(output)
        .map_err(|source| ZrayError::io("system random read", io::Error::other(source)))
}

/// Options of `zray run`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RunOptions {
    config_files: Vec<ConfigSource>,
    format: String,
    test: bool,
    dump: bool,
}

impl Default for RunOptions {
    fn default() -> Self {
        Self {
            config_files: Vec::new(),
            format: "auto".to_owned(),
            test: false,
            dump: false,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum ConfigSource {
    Path(PathBuf),
    Stdin,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum CliCommand {
    Run(RunOptions),
    Check(check::CheckOptions),
    Local(local::LocalOptions),
    Version,
    Help {
        topic: Option<String>,
    },
    Uuid {
        input: Option<String>,
    },
    X25519 {
        input: Option<String>,
        standard_encoding: bool,
    },
}

impl CliCommand {
    fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Self> {
        let mut args = normalize_compatible_args(args);
        if args.is_empty() {
            args.push("run".to_owned());
        }
        let command = args.remove(0);
        match command.as_str() {
            "run"
                if args
                    .iter()
                    .any(|arg| arg.trim_start_matches('-') == "links") =>
            {
                Ok(Self::Local(local::LocalOptions::parse(args)?))
            }
            "run" => Ok(Self::Run(parse_run_options(args)?)),
            "check" => Ok(Self::Check(check::CheckOptions::parse(args)?)),
            "version" => Ok(Self::Version),
            "help" => Ok(Self::Help {
                topic: args.first().cloned(),
            }),
            "uuid" => parse_uuid(args),
            "x25519" => parse_x25519(args),
            _ => Err(cli_error("command is unsupported")),
        }
    }
}

fn normalize_compatible_args(args: impl IntoIterator<Item = OsString>) -> Vec<String> {
    let mut args = args
        .into_iter()
        .skip(1)
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    if args
        .first()
        .is_some_and(|arg| arg == "-version" || arg == "--version")
    {
        args[0] = "version".to_owned();
    } else if args
        .first()
        .is_some_and(|arg| arg == "-h" || arg == "--help")
    {
        args[0] = "help".to_owned();
    } else if args.first().is_some_and(|arg| arg.starts_with('-')) {
        args.insert(0, "run".to_owned());
    }
    args
}

fn parse_run_options(args: Vec<String>) -> Result<RunOptions> {
    let mut options = RunOptions::default();
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        match arg.as_str() {
            "-test" | "--test" => options.test = true,
            "-dump" | "--dump" => options.dump = true,
            "-config" | "--config" | "-c" => {
                index += 1;
                let Some(value) = args.get(index) else {
                    return Err(cli_error("config path is missing"));
                };
                options.config_files.push(config_source(value));
            }
            "-format" | "--format" => {
                index += 1;
                let Some(value) = args.get(index) else {
                    return Err(cli_error("config format is missing"));
                };
                options.format = value.to_ascii_lowercase();
            }
            value if value.starts_with("-config=") => {
                options.config_files.push(config_source(&value[8..]));
            }
            value if value.starts_with("-c=") => {
                options.config_files.push(config_source(&value[3..]));
            }
            value if value.starts_with("-format=") => {
                options.format = value[8..].to_ascii_lowercase();
            }
            value if !value.starts_with('-') => options.config_files.push(config_source(value)),
            _ => return Err(cli_error("argument is unsupported")),
        }
        index += 1;
    }
    Ok(options)
}

fn parse_uuid(args: Vec<String>) -> Result<CliCommand> {
    let mut input = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "-i" => {
                index += 1;
                input = args.get(index).cloned();
            }
            value if value.starts_with("-i=") => input = Some(value[3..].to_owned()),
            _ => return Err(cli_error("argument is unsupported")),
        }
        index += 1;
    }
    Ok(CliCommand::Uuid { input })
}

fn parse_x25519(args: Vec<String>) -> Result<CliCommand> {
    let mut input = None;
    let mut standard_encoding = false;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "-i" => {
                index += 1;
                input = args.get(index).cloned();
            }
            "--std-encoding" => standard_encoding = true,
            value if value.starts_with("-i=") => input = Some(value[3..].to_owned()),
            _ => return Err(cli_error("argument is unsupported")),
        }
        index += 1;
    }
    Ok(CliCommand::X25519 {
        input,
        standard_encoding,
    })
}

fn config_source(value: &str) -> ConfigSource {
    if value == "stdin:" {
        ConfigSource::Stdin
    } else {
        ConfigSource::Path(PathBuf::from(value))
    }
}

const fn cli_error(reason: &'static str) -> ZrayError {
    ZrayError::Protocol {
        protocol: "cli",
        reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_compatible_run_flags() {
        let command = CliCommand::parse([
            OsString::from("zray"),
            OsString::from("-test"),
            OsString::from("-config=examples/socks_freedom.json"),
        ])
        .unwrap();

        let CliCommand::Run(options) = command else {
            panic!("expected run command");
        };
        assert!(options.test);
        assert_eq!(
            options.config_files,
            vec![ConfigSource::Path(PathBuf::from(
                "examples/socks_freedom.json"
            ))]
        );
    }

    #[test]
    fn text_input_gives_a_stable_uuid() {
        // SHA-1 over 16 zero bytes and the text, computed with Python's hashlib.
        assert_eq!(
            generate_uuid(Some("zray test user")).unwrap().to_string(),
            "a2779f60-4a8a-53be-9119-c1af8485b086"
        );
    }

    #[test]
    fn unknown_commands_and_second_files_are_refused() {
        for command in ["api", "tls", "convert"] {
            assert!(CliCommand::parse([OsString::from("zray"), command.into()]).is_err());
        }
        let source = |name: &str| ConfigSource::Path(PathBuf::from(name));
        let options = RunOptions {
            config_files: vec![source("a.json"), source("b.json")],
            ..RunOptions::default()
        };
        assert!(config_file(&options).is_err());
    }
}
