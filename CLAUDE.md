# CLAUDE.md — `ethrex-bsc` Developer Guide

## Repository Layout

`ethrex-bsc` mirrors the two-repository architecture of `bnb-chain/reth` + `bnb-chain/reth-bsc`:

- **`../ethrex` (`bsc` branch)**: Upstream `lambdaclass/ethrex` fork carrying only minimal generic extension traits (`ChainExtension`, `CustomPrecompiles`, `CustomRpcHandler`, `P2PChainHooks`, `ForkId::new_with_forks`, `Store::{get,set}_block_total_difficulty`, `Environment::{is_bsc_system_tx, fee_sink_override, prohibit_coinbase_execution, eip7702_skip_authority}`, and `bsc/1`–`bsc/2` wire framing).
- **`./ethrex-bsc` (`main` branch)**: Standalone BSC client crate (`ethrex_bsc`) and binary (`ethrex-bsc`).
  - `src/chainspec/`: Mainnet, Chapel, Rialto, Local devnet, and custom `genesis.json` specs + bootnodes + EIP-2124 `ForkId`.
  - `src/hardforks/`: `BscHardfork` enum, `BscHardforks` trait, and `ChainHardforks` schedules through Pasteur & Jenner.
  - `src/system_contracts/`: Embedded hex bytecodes across 21 hardforks, ABI codecs, and system transaction builders.
  - `src/consensus/`: Parlia PoSA (`Snapshot`, `go_rng`, `Parlia`, `HeaderVerifier`, `VotePool`, `BlsSigner`, `BscForkChoiceRule`), BEP-657 EIP-4844 rules, and BEP-703 Payment Lane.
  - `src/evm/`: `BscBlockExecutor`, `BscChainExtension`, Nano blacklist, HertzFix storage patches, and BSC precompiles (`0x64..0x69`, `0x70`, Haber `0x100`).
  - `src/node/`: `BscNodeHandle`, `BscP2PHooks` (`eth/68` + `bsc/1` + `bsc/2` + EVN), `BscBlockImporter`, and `BscMiner`.
  - `src/rpc/`: `BscRpcHandler` (`parlia_*`, `miner_*`, `eth_getFinalized*`, `eth_health`, `milliTimestamp`, `admin_nodeInfo`).
  - `src/cli.rs` & `src/main.rs`: `ethrex-bsc` CLI (`node`, `init`, `import`, `export`, `removedb`).

## Build & Verification Commands

`ethrex-levm` requires nightly Rust (`rust-toolchain.toml` pins `nightly`):

```bash
cargo +nightly check --all-targets
cargo +nightly test
cargo +nightly clippy --all-targets -- -D warnings
```
