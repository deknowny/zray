set -e
mkdir -p clients
cargo build --locked --release --bin zray
cp target/release/zray clients/main
