XRAY_BIN ?= xray

.PHONY: test lint compat

test:
	cargo test --workspace --all-targets

lint:
	cargo fmt --all --check
	cargo clippy --workspace --all-targets -- -D warnings

compat:
	XRAY_BIN=$(XRAY_BIN) cargo test --test compat -- --ignored
