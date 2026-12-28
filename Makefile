CARGO ?= cargo +nightly

.PHONY: build release test clippy fmt run-mainnet run-testnet run-dev

build:
	$(CARGO) build

release:
	$(CARGO) build --release --features jemalloc

test:
	$(CARGO) test

clippy:
	$(CARGO) clippy --all-targets -- -D warnings

fmt:
	$(CARGO) fmt --all

run-mainnet:
	$(CARGO) run --release --features jemalloc -- --chain bsc --syncmode snap

run-testnet:
	$(CARGO) run --release --features jemalloc -- --chain chapel --syncmode snap

run-dev:
	$(CARGO) run -- --chain dev --mining.dev

