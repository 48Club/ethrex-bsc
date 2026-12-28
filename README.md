# ethrex-bsc

`ethrex-bsc` is an open-source **BNB Smart Chain (BSC)** execution and **Parlia PoSA + Plato Fast Finality** consensus client developed by **[48Club](https://48.club)** on top of [`ethrex`](https://github.com/lambdaclass/ethrex), structured after the two-repository [`bnb-chain/reth`](https://github.com/bnb-chain/reth) + [`bnb-chain/reth-bsc`](https://github.com/bnb-chain/reth-bsc) architecture:

1. **`../ethrex` (branch `bsc`)**: Minimal, zero-overhead-when-disabled extension hooks (`ChainExtension`, `CustomPrecompiles` + `StatefulPrecompileHost`, `CustomRpcHandler`, `P2PChainHooks`, `bsc/1` & `bsc/2` RLPx capability framing, `UpgradeStatus` `0x0b`, custom `ForkId` schedules, cumulative `total_difficulty` storage, and 32 KiB Zstd RocksDB state-trie compression).
2. **`./ethrex-bsc` (this repository)**: Downstream standalone BSC client implementing all BNB Smart Chain protocol rules without duplicating Ethereum base client machinery (and without private MEV builder code).

## Implemented BSC Protocol Capabilities

- **Chainspecs & EIP-2124 `ForkId` Parity**:
  - Built-in Mainnet (`--chain bsc`, `chainId = 56`, genesis `0x0d21840a...`), Chapel Testnet (`--chain chapel`, `chainId = 97`, genesis `0x6d3c66c5...`), Rialto QANet (`--chain rialto`, `chainId = 714`), single-validator devnet (`--chain dev`), and custom `genesis.json` loader.
- **Full Hardfork Schedule (Genesis → Pasteur / Jenner)**:
  - Block-number forks: `Ramanujan`, `Niels`, `MirrorSync`, `Bruno`, `Euler`, `Nano`, `Moran`, `Gibbs`, `Planck`, `Luban`, `Plato`, `Hertz`, `HertzFix`.
  - Timestamp forks: `Kepler`, `Feynman`, `FeynmanFix`, `Cancun`, `Haber`, `HaberFix`, `Bohr`, `Pascal` (Prague), `Lorentz` (1.5s), `Maxwell` (0.75s), `Fermi` (0.45s), `Mendel` (Osaka + BEP-657), `Pasteur`, `Jenner` (BEP-702 / BEP-703 / BEP-706).
- **Parlia PoSA & Plato BLS12-381 Fast Finality Consensus**:
  - `SealHash` (`encode_header_with_chain_id` including BEP-402 Bohr optional tail gating), sub-second millisecond `mixHash` timestamps, bit-exact Go `math/rand` (`go_rng`) out-of-turn backoff shuffling, delayed epoch validator & `turn_length` activation, Bohr BEP-404 recents reset, Maxwell BEP-524 finalized pruning, BLS `VotePool` & `VoteAttestation` aggregate verification, and Fast Finality + Total Difficulty `BscForkChoiceRule`.
- **BSC EVM, Built-in System Contracts & Precompiles**:
  - Embedded bytecodes and ABIs for all 21 BSC hardfork system contract upgrades (`0x1000..0x2007`), `SYSTEM_ADDRESS` (`0xffff...fffe`) zero-base-fee gas collection, `BSCValidatorSet.deposit` / `SlashIndicator.slash` / `distributeFinalityReward` / `StakeHub` UTC0 breathe-block `updateValidatorSetV2`, Nano security blacklist, Pasteur coinbase execution prohibition, BEP-657 Mendel `% 5` blob-eligible blocks, and BEP-703 Payment Lane reservation.
  - Custom BSC precompiles: `0x64` (Tendermint header), `0x65` (IAVL proof), `0x66` (cross-chain BLS), `0x67` (CometBFT light block with `GoEd25519Verifier`), `0x68` (Double-sign evidence), `0x69` (Tendermint secp256k1), `0x70` (BEP-706 `MILLI_TIMESTAMP`), Haber `0x100` (`P256VERIFY` at 3,450 gas), and BEP-702 `CAS20` stateful precompiles (`0xca52...` asset & stablecoin tokens, `0xca5f...` factory, `0x7020...01/02` activation & policy registries).
- **Networking, Snap/Full Sync, JSON-RPC & PoSA Validator Miner**:
  - RLPx `eth/68` + `UpgradeStatus` (`0x0b`) + `bsc/1` + `bsc/2` (`BscCapPacket`, `VotesPacket`, `GetBlocksByRangePacket`, `BlocksByRangePacket`), Parlia 2-epoch `SnapSync` + `FullSync` with Zstd-compressed RocksDB state storage (~867 GB Mainnet footprint), EVN transaction broadcast whitelist, beacon-less block import, `parlia_*` / `miner_*` / `eth_getFinalized*` / `eth_getCAS20TokenInfo*` / `milliTimestamp` RPCs, and turn-based PoSA block production.

## Quick Start

```bash
# Build production release binary (with jemalloc on Linux/macOS)
cargo +nightly build --release --features jemalloc

# Run full unit & E2E integration test suite
cargo +nightly test

# Sync BSC Mainnet
./target/release/ethrex-bsc --chain bsc --datadir ~/.ethrex-bsc/mainnet

# Sync BSC Chapel Testnet
./target/release/ethrex-bsc --chain chapel --datadir ~/.ethrex-bsc/chapel

# Run an instant local single-validator PoSA devnet with HTTP JSON-RPC on 127.0.0.1:8545
./target/release/ethrex-bsc --chain dev --mining.dev --http.port 8545
```
