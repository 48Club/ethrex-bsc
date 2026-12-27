CARGO ?= cargo +nightly

.PHONY: build release test clippy fmt run-mainnet run-testnet run-dev

build:
	$(CARGO) build

release:
	$(CARGO) build --release

test:
	$(CARGO) test

clippy:
	$(CARGO) clippy --all-targets -- -D warnings

fmt:
	$(CARGO) fmt --all

run-mainnet:
	$(CARGO) run --release -- --chain bsc

run-testnet:
	$(CARGO) run --release -- --chain bsc-testnet

run-dev:
	$(CARGO) run -- --chain dev --mining.enabled --mining.dev
