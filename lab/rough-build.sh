set -e
python3 ci/tools.py xray
sudo modprobe sch_netem || sudo apt-get install -y "linux-modules-extra-$(uname -r)"
mkdir -p clients
cargo build --locked --release --bin zray
cp target/release/zray clients/after
git apply lab/before.patch
cargo build --locked --release --bin zray
cp target/release/zray clients/before
