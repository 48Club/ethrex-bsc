# CLAUDE.md — `ethrex-bsc` Developer Guide

`ethrex-bsc` is an open-source BNB Smart Chain (BSC) client developed and maintained by **[48Club](https://48.club)** on top of [`48Club/ethrex`](https://github.com/48Club/ethrex) (`bsc` branch).

## Repository Layout

`ethrex-bsc` mirrors the two-repository architecture of `bnb-chain/reth` + `bnb-chain/reth-bsc`:

- **`../ethrex` (`48Club/ethrex`, `bsc` branch)**: Minimal upstream `lambdaclass/ethrex` fork (~2.4k LOC) carrying only generic zero-overhead extension hooks (`ChainExtension`, `CustomPrecompiles` + `StatefulPrecompileHost`, `CustomRpcHandler` with `handle_raw_sync`, `P2PChainHooks`, `ForkId::new_with_forks`, `Store::{get,set}_block_total_difficulty`, sub-second `SnapSync` pivot timing, and `bsc/1`–`bsc/2` RLPx capability framing) over upstream's pure-Rust `EthrexDbPureRust` storage engine.
- **`./ethrex-bsc` (`48Club/ethrex-bsc`, `main` branch)**: Standalone BSC client crate (`ethrex_bsc`) and binary (`ethrex-bsc`).
  - `src/chainspec/`: Mainnet (`bsc`), Chapel (`chapel`), Rialto (`rialto`), Local devnet (`dev`), and custom `genesis.json` specs + bootnodes + EIP-2124 `ForkId`.
  - `src/hardforks/`: `BscHardfork` enum, `BscHardforks` trait, and `ChainHardforks` schedules through Pasteur, Jenner & Hooke (`bnb-chain/bsc v1.8.3`).
  - `src/system_contracts/`: Embedded hex bytecodes across 21 hardforks (`0x1000..0x2007`), ABI codecs, and system transaction builders.
  - `src/consensus/`: Parlia PoSA (`Snapshot`, `go_rng`, `Parlia`, `HeaderVerifier`, `VotePool`, `BlsSigner`, `BscForkChoiceRule`), BEP-657 EIP-4844 rules, and BEP-703 Payment Lane.
  - `src/evm/`: `BscBlockExecutor`, `BscChainExtension`, Nano blacklist, HertzFix storage patches, and BSC precompiles (`0x64..0x72` including Hooke BEP-736 `ML-DSA-65` & `SLH-DSA-SHA2-128s` post-quantum verification, Haber `0x100`, and Jenner BEP-702 `CAS20` stateful precompiles under `src/evm/precompiles/cas20/`).
  - `src/node/`: `BscNodeHandle` (backed by `EngineType::EthrexDbPureRust`), `BscP2PHooks` (`eth/68` + `UpgradeStatus` `0x0b` + `bsc/1` + `bsc/2` + EVN), `BscBlockImporter`, and `BscMiner`.
  - `src/rpc/`: `BscRpcHandler` (`parlia_*`, `miner_*`, `eth_config`, `eth_getFinalized*`, `eth_getHeaderBy*`, `eth_getCAS20TokenInfo*`, `eth_health`, `milliTimestamp`, `admin_nodeInfo`).
  - `src/cli.rs` & `src/main.rs`: `ethrex-bsc` CLI (`node`, `init`, `import`, `export`, `removedb`).

## Upstream Tracking Discipline

- **Always follow `lambdaclass/ethrex` upstream first**: Merge `upstream/main` into `48Club/ethrex` (`bsc` branch) with `--no-ff` (never squash-merge upstream history).
- **Check upstream before building generic features**: For non-BSC-specific capabilities (storage, pruning, P2P, LEVM, standard RPC), inspect upstream `lambdaclass/ethrex` commits/PRs first; only add standalone custom code where BSC consensus/protocol diverges from Ethereum L1, or contribute generic improvements upstream.

## Build & Verification Commands

`ethrex-levm` requires nightly Rust (`rust-toolchain.toml` pins `nightly`):

```bash
cargo +nightly build --release --features jemalloc
cargo +nightly test
cargo +nightly clippy --all-targets -- -D warnings
```

