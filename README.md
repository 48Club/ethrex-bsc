# ethrex-bsc

**English** | **[简体中文](./README_CN.md)**

`ethrex-bsc` is an open-source **BNB Smart Chain (BSC)** execution and **Parlia PoSA + Plato BLS12-381 Fast Finality** consensus client written in Rust, **developed and maintained by [48Club](https://48.club)** on top of [`ethrex`](https://github.com/lambdaclass/ethrex).

Following the proven two-repository architecture of [`bnb-chain/reth`](https://github.com/bnb-chain/reth) + [`bnb-chain/reth-bsc`](https://github.com/bnb-chain/reth-bsc), **48Club** maintains the BSC adaptation of `ethrex` across two clean repositories:

1. **[`48Club/ethrex`](https://github.com/48Club/ethrex) (`bsc` branch)** — Minimal upstream fork of [`lambdaclass/ethrex`](https://github.com/lambdaclass/ethrex) (~2.4k LOC of zero-overhead-when-disabled extension hooks: `ChainExtension`, `CustomPrecompiles` + `StatefulPrecompileHost`, `CustomRpcHandler` with zero-DOM `handle_raw_sync`, `P2PChainHooks`, `bsc/1` & `bsc/2` RLPx capability framing, `UpgradeStatus` `0x0b`, and sub-second `SnapSync` pivot timing on top of upstream's pure-Rust `EthrexDB` storage engine) so upstream `ethrex` improvements can be merged cleanly.
2. **[`48Club/ethrex-bsc`](https://github.com/48Club/ethrex-bsc) (this repository)** — Standalone BNB Smart Chain client implementing all BSC consensus, hardfork, system-contract, precompile, P2P, `SnapSync` / `FullSync`, and JSON-RPC rules.

---

## Key Capabilities

- **Networks & EIP-2124 `ForkId` Parity**:
  - Built-in **BSC Mainnet** (`--chain bsc`, `chainId = 56`, genesis `0x0d21840a...`), **Chapel Testnet** (`--chain chapel`, `chainId = 97`, genesis `0x6d3c66c5...`), **Rialto QANet** (`--chain rialto`, `chainId = 714`), instant single-validator **Local Devnet** (`--chain dev --mining.dev`), and custom `genesis.json` support.
- **Complete Hardfork Schedule (Genesis → Jenner & Hooke, `bnb-chain/bsc v1.8.3` / `reth-bsc v1.0.1` Parity)**:
  - Block-number forks: `Ramanujan`, `Niels`, `MirrorSync`, `Bruno`, `Euler`, `Nano`, `Moran`, `Gibbs`, `Planck`, `Luban`, `Plato`, `Hertz`, `HertzFix`.
  - Timestamp forks: `Kepler`, `Feynman`, `FeynmanFix`, `Cancun`, `Haber`, `HaberFix`, `Bohr`, `Pascal` (Prague), `Lorentz` (1.5s), `Maxwell` (0.75s), `Fermi` (0.45s), `Mendel` (Osaka + BEP-657), `Pasteur`, `Jenner` (BEP-702 / BEP-703 / BEP-706), and **`Hooke`** (BEP-736 post-quantum signature verification, scheduled on Chapel Testnet at `1797834600`).
- **Parlia PoSA & Plato BLS12-381 Fast Finality Consensus**:
  - Pre-Bohr and post-Bohr (BEP-402) `SealHash` encoding, sub-second millisecond `mixHash` timestamps, bit-exact Go `math/rand` (`go_rng`) out-of-turn backoff shuffling, delayed epoch validator & `turn_length` activation, Bohr BEP-404 recents reset, Maxwell BEP-524 finalized pruning, BLS `VotePool` & `VoteAttestation` quorum verification, and Fast Finality + Total Difficulty `BscForkChoiceRule`.
- **BSC EVM, Built-in System Contracts & Precompiles**:
  - Embedded bytecodes and ABIs across all 21 BSC hardfork system-contract upgrades (`0x1000..0x2007`), `SYSTEM_ADDRESS` (`0xffff...fffe`) zero-base-fee gas collection, `BSCValidatorSet.deposit` / `SlashIndicator.slash` / `distributeFinalityReward` / `StakeHub` UTC0 breathe-block `updateValidatorSetV2`, Nano security blacklist, Pasteur coinbase execution prohibition, BEP-657 Mendel `% 5` blob-eligible blocks, and BEP-703 Payment Lane reservation.
  - Custom BSC precompiles: `0x64` (Tendermint header), `0x65` (IAVL proof), `0x66` (cross-chain BLS), `0x67` (CometBFT light block with `GoEd25519Verifier`), `0x68` (Double-sign evidence), `0x69` (Tendermint secp256k1), `0x70` (BEP-706 `MILLI_TIMESTAMP`), **`0x71` (Hooke BEP-736 `ML-DSA-65` verification at 9,000 gas)**, **`0x72` (Hooke BEP-736 `SLH-DSA-SHA2-128s` verification at 30,000 gas)**, Haber `0x100` (`P256VERIFY` at 3,450 gas), and **Jenner BEP-702 `CAS20` stateful precompiles** (`0xca52...` asset & stablecoin tokens, `0xca5f...` factory, `0x7020...01/02` activation & policy registries).
- **Networking, 450ms `SnapSync` / `FullSync`, JSON-RPC & PoSA Validator**:
  - RLPx `eth/68` + `UpgradeStatus` (`0x0b`) + `bsc/1` + `bsc/2` (`BscCapPacket`, `VotesPacket`, `GetBlocksByRangePacket` up to 64 blocks, `BlocksByRangePacket`), cold-start Parlia 2-epoch `SnapSync` anchor bootstrap (syncing against pruned BEP-312 Mainnet peers without needing `#0` headers), Zstd-compressed RocksDB state storage (**~867 GiB** initial Mainnet state across 870M accounts & 8.92B storage slots), EVN transaction broadcast whitelist, and turn-based PoSA block production.

---

## BSC Mainnet Benchmarks (`ethrex-bsc` vs `go-bsc`)

> **Full Benchmark Archive & Reproducible Harness**: Complete `c = 16` & `c = 64` `P50 / P90 / P99` tables, `eth_getCAS20TokenInfo` before/after optimization breakdown, `58+`-hour (`423,000+`-block) Mainnet soak telemetry, methodological caveats, raw console captures ([`bench/results/mainnet_2026-12-28.txt`](./bench/results/mainnet_2026-12-28.txt)), and the standalone Go load-generator CLI are consolidated in **[`bench/README.md`](./bench/README.md)** ([简体中文](./bench/README_CN.md)).

Cold-synced from `0` (empty `--datadir`) to live post-Jenner BSC Mainnet (`#141,961,269+` → `#142,384,622+`) and benchmarked side-by-side against `go-bsc` on the **exact same machine** using a native Go 1.27 HTTP/1.1 Keep-Alive load generator over `127.0.0.1` loopback (sequentially tested so the two nodes never contend for CPU; **5,000,000+ JSON-RPC requests, 0% errors**):

- **Hardware**: 32 CPU threads (x86_64 Linux), 125 GiB RAM (`Swap: 0B`), NVMe RAID0 SSD.
- **Dataset**: Live post-Jenner BSC Mainnet state (~870M accounts, ~8.92B storage slots, ~45.6M contracts; `ethrex-bsc` RocksDB 32 KiB Zstd footprint `~867–906 GiB`, `MemoryMax=88G`).

### 0. Cold-Start `0 → Live BSC Mainnet Tip` Sync Speed (`~5h 21m` End-to-End)

| Phase | Scope | Wall-Clock Time | Measured Throughput |
| --- | --- | :---: | --- |
| **1. `SnapSync` + Trie Rebuild & Healing** | `0 → #141,961,269` (870M accounts, 8.92B storage slots, 45.6M contracts → `~867 GiB` Zstd RocksDB) | **`5h 19m 37s`** (`19,177s`) | **`~5.2M` verified accounts/s**, **`463,855` verified slots/s** (`60` peers) |
| **2. `FullSync` Pivot Catch-Up → Live Tip** | Close `~709`-block post-pivot gap into live `450ms` block stream (`eth_syncing = false`) | **`< 2 min`** | **`8.5–16 blocks/s`** (`~4×–7×` BSC's `2.22 blocks/s` production rate) |
| **Total (`0` → Live `450ms` Mainnet Tip)** | Empty disk to fully synced & serving Mainnet JSON-RPC | **`~5h 21m`** | Zero `stateRoot` / consensus errors across `50,000+` live blocks |

### 1. Production Mainnet JSON-RPC Workloads (`c = 64` Keep-Alive Workers)

Samples drawn directly from 160 recent Mainnet blocks, 600 real transactions, 1,000 active Mainnet addresses/slots, PancakeSwap V2 3-hop routing (`WBNB → USDT → BTCB`), and live BEP-702 `CAS20` Mainnet token `CStock` (`0xca5200000000000000000026fa5717eb5d5a7777`):

| # | Workload | `ethrex-bsc` (QPS) | `go-bsc` (QPS) | Speedup (`ethrex / go-bsc`) | `ethrex-bsc` P50 / P99 (ms) | `go-bsc` P50 / P99 (ms) |
| --- | --- | ---: | ---: | :---: | :---: | :---: |
| 1 | `eth_blockNumber` | **280,081** | 231,307 | **1.21×** | `0.05 / 1.56` | `0.10 / 1.52` |
| 2 | `eth_getBlockByNumber` (160 Mainnet blocks) | **60,731** | 49,250 | **1.23×** | `0.97 / 3.67` | `0.91 / 5.13` |
| 3 | `eth_getTransactionReceipt` (600 Mainnet txs) | **68,495** *(71,080 @ c=16)* | 34,550 *(25,712 @ c=16)* | **1.98×** *(2.76× @ c=16)* | `0.79 / 3.77` | `1.84 / 6.21` |
| 4 | **`eth_getLogs` (10-block WBNB `Transfer` scan)** | **9,160** | 1,429 | **6.41×** | **`5.68 / 28.67`** | `43.14 / 87.98` |
| 5 | `eth_getBalance` (1,000 active addrs `@ latest`) | **257,628** | 176,757 | **1.46×** | `0.06 / 1.66` | `0.20 / 1.77` |
| 6 | `eth_call` `WBNB.balanceOf` (1,000 slots `@ latest`) | **187,044** | 148,095 | **1.26×** | `0.26 / 1.44` | `0.29 / 1.90` |
| 7 | **`eth_call` PancakeSwap V2 3-Hop Quote (`WBNB→USDT→BTCB`)** | **170,529** | 111,631 | **1.53×** | **`0.30 / 1.42`** | `0.45 / 2.06` |
| 8 | **`eth_getCAS20TokenInfo` (BEP-702 `CStock`)** | **273,661** | 139,525 | **1.96×** | **`0.07 / 1.50`** | `0.33 / 1.94` |
| 9 | **`eth_getCAS20TokenInfoBatch` (10 mixed addrs/call)** | **210,964** | 96,793 | **2.18×** | **`0.09 / 1.62`** | `0.50 / 2.36` |
| 10 | `eth_call` BEP-702 `CAS20` precompile `balanceOf` | **196,867** | 148,429 | **1.33×** | `0.26 / 1.33` | `0.29 / 1.88` |

### 2. Zero-Repeat Cold Random-Key Cache-Miss Torture Test (RocksDB 32 KiB Zstd vs `go-bsc` Pebble PBSS)

Every single request queries a **unique SHA-256 pseudo-random address/slot never repeated once** (zero warmup, `270k–450k` unique keys per 3.5s test), forcing full MPT traversal and RocksDB 32 KiB Zstd decompression across the 870M-account / 8.92B-slot state:

| Cold Zero-Repeat Workload (`0%` Key Reuse) | Concurrency | `ethrex-bsc` (RocksDB + Zstd) | `go-bsc` (Pebble PBSS) | Speedup |
| --- | :---: | --- | --- | :---: |
| Cold random `eth_getBalance` (272,927 unique keys) | `c = 64` | **77,967 QPS** (`P50 0.66ms / P99 2.24ms`) | 72,740 QPS (`P50 0.69ms / P99 2.65ms`) | **1.07×** |
| Cold random `eth_call WBNB.balanceOf` (308,263 unique slots) | `c = 64` | **88,053 QPS** (`P50 0.56ms / P99 2.35ms`) | 81,355 QPS (`P50 0.59ms / P99 2.63ms`) | **1.08×** |
| Cold random `0xca52..` `eth_getCAS20TokenInfoBatch` | `c = 64` | **130,092 QPS** (`P50 0.44ms / P99 1.41ms`) | 108,186 QPS (`P50 0.49ms / P99 1.97ms`) | **1.20×** |

### 3. Steady-State Resource Footprint & Hardware Requirements (`ethrex-bsc` vs `go-bsc`)

Measured over **13+ hours of continuous live `450ms` BSC Mainnet tracking (`138,000+` post-Jenner blocks)** on the same Linux host, compared against production `go-bsc` / `reth-bsc` baselines:

| Metric | **`ethrex-bsc` Full Node** *(Full MPT + `stateRoot`)* | **`go-bsc` Full Node** *(`--tries-verify-mode=local`)* | `go-bsc` FastNode *(`--tries-verify-mode=none`, no trie)* | `reth-bsc` Full Node *(`--minimal` MDBX)* | `go-bsc` Archive Node *(PBSS)* |
| --- | --- | --- | --- | --- | --- |
| **State Trie & `stateRoot` Verification** | **✅ Full 870M-acct / 8.92B-slot MPT** | ✅ Full PBSS Trie + Snapshot | ❌ No State Trie | ✅ Flat + Hashed + Trie tables | ✅ Full State + History |
| **Steady-State Process RSS** | **`~16.7 GiB`** *(no GC; OS page cache uses free RAM)* | `~90–100 GiB` | `~14.4 GiB` | `mmap`-backed | `~90–120 GiB` |
| **Recommended Server RAM** | **`64 GiB`** *(128 GiB ideal)* | `128–256 GiB` | `64 GiB` | `128 GiB+` | `128–256 GiB` |
| **Steady-State `450ms` Sync CPU** | **`~0.29` core (`28.6%`)** | `1.5–3+` cores | `~1.05` cores (`105%`) | `~0.4–0.8` core | `1.5–3+` cores |
| **Disk Footprint** | **`~867 GiB`** *(`~894 GiB` after 17h; fits single `2 TB` NVMe)* | `~1.9+ TB` *(`3–4 TB` NVMe)* | `~586 GiB` | `~2.5–3.5+ TB` | `~13–15+ TB` |

- **Lower Hardware Barrier for True Full Nodes**: A single **`8–16 core / 64 GiB RAM / 2 TB NVMe`** server comfortably runs a full `stateRoot`-verifying `ethrex-bsc` BSC Mainnet node (`~16.7 GiB` process RSS and `< 0.3` CPU core in steady state — **`3.6×` less CPU** than even a `go-bsc` FastNode that skips state-trie verification). *(Initial `5h 21m` `SnapSync` + Trie Healing bursts multi-core CPU and scales RocksDB/healing caches up to the configured `MemoryMax`.)*

> **Block Execution Throughput**: During `FullSync` catch-up on post-Jenner BSC Mainnet blocks (~100–160 txs / 20–36 Mgas per 450ms block), `ethrex-bsc` executes and commits **`~10–16 blocks/s`** (`~4.5×–7×` faster than BSC's 2.22 blocks/s live block production rate). For ultra-low-latency HFT / MEV block building, [`bnb-chain/reth-bsc`](https://github.com/bnb-chain/reth-bsc) (`revm` + MDBX `mmap` flat state) remains faster on raw block replay, while `ethrex-bsc` provides a compact, low-resource, independent Rust `LEVM` implementation with strong JSON-RPC and log-query performance.

---

## Usage Guide

### 1. System Requirements

- **OS**: Linux (`x86_64` or `aarch64`) or macOS (for development / testnet / local devnet).
- **Hardware (BSC Mainnet)**:
  - **CPU**: `8–16+` cores (`16+` cores recommended for faster initial `5.3h` `SnapSync`; steady-state `450ms` block tracking uses only `~0.29` core).
  - **Memory**: **`64 GiB+` RAM** (`ethrex-bsc` steady-state process RSS is only `~16.7 GiB`, vs `128–256 GiB` typically required by a `go-bsc` Full Node; `128 GiB` ideal for maximum Linux page-cache hit rate under heavy RPC load; **keep swap disabled** for predictable latency).
  - **Disk**: Fast local **NVMe SSD with `>= 1.5–2 TB` space** (initial Zstd-compressed `SnapSync` state is `~867 GiB`, fitting comfortably on a single `2 TB` NVMe drive).
- **Build Dependencies**:
  - Rust **`nightly`** toolchain (`rust-toolchain.toml` selects `nightly` automatically).
  - `clang`, `pkg-config`, `libssl-dev` (Ubuntu/Debian: `apt-get install -y build-essential clang libclang-dev pkg-config libssl-dev`; zero C++ RocksDB build required).

### 2. Clone & Build from Source

`Cargo.toml` pulls [`48Club/ethrex`](https://github.com/48Club/ethrex) (`bsc` branch) automatically over Git, so you only need to clone `ethrex-bsc`:

```bash
git clone https://github.com/48Club/ethrex-bsc.git
cd ethrex-bsc

# Build optimized production binary with jemalloc
cargo +nightly build --release --features jemalloc --bin ethrex-bsc

# Verify binary version
./target/release/ethrex-bsc --version
```

*(For local co-development across both repositories, clone `https://github.com/48Club/ethrex.git` (`-b bsc`) into `../ethrex` and uncomment the `[patch."https://github.com/48Club/ethrex.git"]` block at the bottom of `Cargo.toml`.)*

Run the unit and multi-validator PoSA + BLS Fast Finality E2E test suite:

```bash
cargo +nightly test
```

### 3. Sync BSC Mainnet (Cold-Start `SnapSync` → Live 450ms `FullSync`)

On an empty `--datadir`, `--syncmode snap` automatically bootstraps a verified 2-epoch Parlia snapshot anchor from connected peers, downloads and heals the full BSC Mainnet state trie, and seamlessly switches to `FullSync` + 450ms real-time `eth/68` & `bsc/2` block import (including across subsequent restarts):

```bash
./target/release/ethrex-bsc \
  --chain bsc \
  --datadir /data/ethrex-bsc/mainnet \
  --syncmode snap \
  --http.addr 127.0.0.1 \
  --http.port 8545 \
  --ws.enabled \
  --ws.addr 127.0.0.1 \
  --ws.port 8546 \
  --authrpc.addr 127.0.0.1 \
  --authrpc.port 8551 \
  --p2p.addr 0.0.0.0 \
  --p2p.port 30311 \
  --discovery.port 30311 \
  --target.peers 60 \
  --log.level info
```

Check sync progress and live block height:

```bash
curl -s http://127.0.0.1:8545 -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"eth_syncing","params":[]}'

curl -s http://127.0.0.1:8545 -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"eth_blockNumber","params":[]}'
```

### 4. Sync BSC Chapel Testnet

```bash
./target/release/ethrex-bsc \
  --chain chapel \
  --datadir /data/ethrex-bsc/chapel \
  --syncmode snap \
  --http.addr 127.0.0.1 \
  --http.port 8545 \
  --p2p.port 30311 \
  --discovery.port 30311
```

### 5. Run an Instant Local Single-Validator PoSA Devnet

Spins up an in-memory post-Hooke BSC PoSA devnet producing blocks immediately with the deterministic dev validator (`0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266`):

```bash
./target/release/ethrex-bsc --chain dev --mining.dev --memory --http.port 8545
```

### 6. Production `systemd` Service Example

```ini
[Unit]
Description=ethrex-bsc BNB Smart Chain Client (maintained by 48Club)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=bsc
LimitNOFILE=1048576
MemoryMax=88G
ExecStart=/usr/local/bin/ethrex-bsc \
  --chain bsc \
  --datadir /data/ethrex-bsc/mainnet \
  --syncmode snap \
  --http.addr 127.0.0.1 \
  --http.port 8545 \
  --authrpc.addr 127.0.0.1 \
  --authrpc.port 8551 \
  --p2p.addr 0.0.0.0 \
  --p2p.port 30311 \
  --discovery.port 30311 \
  --target.peers 60 \
  --log.level info
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

---

## CLI Reference & Subcommands

### Key Node Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--chain` (`--network`) | `bsc` | `bsc` (`mainnet`), `chapel` (`testnet`), `rialto` (`qanet`), `dev` (`local`), or path to `genesis.json` |
| `--datadir` | OS data dir | Directory for pure-Rust `EthrexDB` database and `node.key` |
| `--memory` | `false` | Use ephemeral in-memory storage (for tests / devnet) |
| `--syncmode` | `full` | `snap` (recommended for initial Mainnet/Chapel sync; auto-switches to `full` once synced) or `full` |
| `--http.addr` / `--http.port` | `127.0.0.1:8545` | HTTP JSON-RPC listen address and port |
| `--ws.enabled` / `--ws.addr` / `--ws.port` | `false` / `127.0.0.1:8546` | WebSocket JSON-RPC server toggle and bind endpoint |
| `--authrpc.addr` / `--authrpc.port` | `127.0.0.1:8551` | Engine AuthRPC bind endpoint (`--authrpc.jwtsecret` for JWT file) |
| `--p2p.addr` / `--p2p.port` | `0.0.0.0:30311` | RLPx TCP bind address and port (`--no-p2p` disables networking) |
| `--discovery.port` | `30311` | UDP `discv4` discovery port |
| `--target.peers` | `50` | Target connected peer count |
| `--bootnodes` | Built-in per chain | Comma-separated `enode://...` seed nodes (also dialed directly over TCP RLPx on startup) |
| `--mining` (`--mine`) | `false` | Enable Parlia PoSA block production (`--mining.keystore`, `--mining.password`, `--mining.private-key`, `--mining.etherbase`, `--mining.extra-data`, `--mining.gas-price`, `--mining.gas-limit`) |
| `--bls.key` / `--bls.key-file` | None | 32-byte BLS12-381 Fast Finality validator vote key |
| `--evn.enabled` | `false` | Enable BSC Enhanced Validator Network (`--evn.disable-tx-broadcast`, `--evn.whitelist-nodeids`) |
| `--log.level` | `info` | Tracing filter (`error`, `warn`, `info`, `debug`, `trace`) |

### Database & Chain Subcommands

- `ethrex-bsc init [--genesis path/to/genesis.json]` — Initialize database from genesis and exit.
- `ethrex-bsc import <chain.rlp>` — Import RLP-encoded BSC blocks into the database.
- `ethrex-bsc export <out.rlp> [--from 0] [--to N]` — Export canonical RLP blocks.
- `ethrex-bsc removedb` — Delete the chain database directory.

### Supported JSON-RPC Namespaces

- **Standard Ethereum RPCs**: `eth_*` (including `eth_simulateV1`, `eth_createAccessList`, `eth_getProof`, `eth_getLogs`, `eth_call`, `eth_estimateGas`), `net_*`, `web3_*`, `txpool_*`, `debug_*`, `admin_*` (enriched with `protocols.bsc`).
- **BSC Extensions**:
  - `milliTimestamp` & `totalDifficulty` on `eth_getBlockByNumber`, `eth_getBlockByHash`, `eth_getHeaderByNumber`, `eth_getHeaderByHash`.
  - `eth_getFinalizedHeader(verifiedNum)` & `eth_getFinalizedBlock(verifiedNum, fullTx)` (Plato Fast Finality + probabilistic confirmation depth).
  - `eth_getCAS20TokenInfo(address, block)` & `eth_getCAS20TokenInfoBatch(addresses, block)` (Jenner BEP-702 `CAS20` native token inspection).
  - `eth_config` (EIP-7910 BSC fork & precompile schedule, including `Hooke` `0x71` / `0x72`).
  - `eth_health`, `eth_coinbase`, `eth_mining`.
  - `parlia_getValidators`, `parlia_getSnapshot`, `parlia_getJustifiedNumber`, `parlia_getFinalizedNumber`.
  - `miner_start`, `miner_stop`, `miner_setEtherbase`, `miner_setExtra`, `miner_setGasPrice`, `miner_setGasLimit`.

---

## Storage & Operational Notes

- **Pure-Rust `EthrexDB` + `chain_history/` Storage Engine (`lambdaclass/ethrex#8114`)**: `ethrex-bsc` tracks upstream `ethrex`'s zero-C++ pure-Rust storage architecture (`EngineType::EthrexDbPureRust`: inline-Merkle `ethrexdb.dat` + `ethrexdb.code` live state paired with CRC32C-verified `chain_history/seg-*.dat` + `idx-*.sst` chain history), eliminating C++ `librocksdb-sys` build dependencies and LSM multi-level write amplification.
- **Upgrading from Legacy RocksDB Builds**: Existing pre-`EthrexDB` RocksDB `--datadir`s are not compatible with `EthrexDB` (upstream fails closed and refuses to open legacy RocksDB directories). When upgrading from an earlier RocksDB build, start with a fresh `--datadir` (preserving `node.key` if desired) and run `--syncmode snap`.
- **Chain-History Growth**: `SnapSync` defaults to `--history.chain off` (keeping headers only below the sync pivot), while post-pivot canonical `bodies`, `receipts_v2`, and `transaction_locations` accumulate at roughly **`~13–14 GiB/day`** under live `450ms` Mainnet traffic (`~72 GiB` per 1M blocks). Provision `>= 1.5–2 TB` NVMe headroom and monitor disk usage on long-running Mainnet deployments.

---

## License & Credits

Dual-licensed under **[MIT](./LICENSE-MIT)** or **[Apache-2.0](./LICENSE-APACHE)** at your option.

Developed and maintained by **[48Club](https://48.club)**, building upon [`lambdaclass/ethrex`](https://github.com/lambdaclass/ethrex) and protocol specifications / reference test vectors from [`bnb-chain/bsc`](https://github.com/bnb-chain/bsc) and [`bnb-chain/reth-bsc`](https://github.com/bnb-chain/reth-bsc).
