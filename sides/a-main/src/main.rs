//! The `zray` command.

use std::process::ExitCode;

fn main() -> ExitCode {
    match zray::cli::main(std::env::args_os().skip(1)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}
