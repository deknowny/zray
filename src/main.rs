//! Command-line entry point for the zray runtime.

#[tokio::main]
async fn main() {
    if let Err(error) = zray::cli::run_from_env().await {
        eprintln!("zray: {error}");
        std::process::exit(1);
    }
}
