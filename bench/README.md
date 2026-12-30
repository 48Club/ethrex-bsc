# `ethrex-bsc` Mainnet Benchmark Report & Harness

**English** | **[简体中文](./README_CN.md)**

This directory consolidates all live **BSC Mainnet (`chainId = 56`, post-Jenner)** benchmark data, multi-day soak telemetry, methodology notes, raw console captures ([`results/mainnet_2026-12-28.txt`](./results/mainnet_2026-12-28.txt)), and the standalone Go load-generator CLI ([`main.go`](./main.go)) used to compare **`ethrex-bsc`** against **`go-bsc`**.

---

## 1. Environment & Methodology

### 1.1 Hardware & Dataset
- **Host Hardware**: 32 CPU threads (`x86_64` Linux), 125 GiB RAM (`Swap: 0B`), local NVMe RAID0 SSD.
- **Chain State**: Live post-Jenner BSC Mainnet (`#141,961,269` → `#142,384,622+`), covering **~870M accounts**, **~8.92B storage slots**, and **~45.59M contract bytecodes**.
- **Compared Nodes (Co-located on Same Host)**:
  - **`ethrex-bsc` Full Node**: Cold-synced from `0` via `--syncmode snap` into live `450ms` `FullSync`, maintaining the **complete 870M-account / 8.92B-slot MPT state trie with per-block `stateRoot` verification**, RocksDB 32 KiB Zstd compression (`~867–921 GiB` on disk, `MemoryMax=88G`, `Nice=5`).
  - **`go-bsc` Reference Node**: Co-located `go-bsc` FastNode (`--tries-verify-mode=none`, Pebble PBSS `~586–595 GiB` on disk).

### 1.2 Load Generation Protocol
- **Transport**: Native Go 1.27 HTTP/1.1 Keep-Alive harness ([`main.go`](./main.go)) hitting `127.0.0.1` loopback (`DisableCompression: true`, connection pool `2 × c`) to eliminate WAN/NIC RTT jitter.
- **Execution Order**: **Sequential per workload** (`ethrex-bsc` tested first, `300ms` cooldown, then `go-bsc`) so the two clients never contend for CPU cores during a measurement window.
- **Concurrency & Timing**: Tested at **`c = 16`** and **`c = 64`** worker goroutines (`0.4s` warmup + `3.5s` timed window for production workloads; `0s` warmup + `3.5s` timed window for `0%`-reuse cold random-key workloads). Total across all runs: **5,000,000+ JSON-RPC requests, `0` errors**.

### 1.3 Methodological Scope & Caveats
To interpret these numbers accurately:
1. **Same-Host Closed-Loop Microbenchmark**: Running the load generator and both nodes on the same 32-thread host eliminates hardware asymmetry, but the Go HTTP client shares CPU cores at `200k+ QPS`, and both nodes share the host's Linux Page Cache.
2. **Closed-Loop Saturation vs Open-Loop Tail Latency**: Workers issue the next request immediately upon receiving a response (measuring peak saturation QPS). For public RPC SLA capacity planning, open-loop constant-rate stepping (e.g. `paradigmxyz/flood` / `vegeta`) on dedicated load-gen vs SUT hosts should be used to plot rate-vs-P99 curves without coordinated omission.
3. **FullNode vs FastNode Asymmetry**: The co-located `go-bsc` instance runs with `--tries-verify-mode=none` (no MPT hashing on block import), whereas `ethrex-bsc` verifies every `450ms` block's full `stateRoot` while serving RPC traffic.

---

## 2. Cold-Start `0 → Live BSC Mainnet Tip` Sync (`~5h 21m`)

Measured from an empty `--datadir` against public BSC Mainnet peers (`--target.peers 60`):

| Phase | Scope | Wall-Clock Time | Measured Throughput |
| --- | --- | :---: | --- |
| **1. `SnapSync` + Trie Rebuild & Healing** | `0 → #141,961,269` (870M accounts, 8.92B storage slots, 45.59M contracts → `~867 GiB` Zstd RocksDB) | **`5h 19m 37s`** (`19,177s`) | **`~5.2M` verified accounts/s** peak, **`463,855` verified slots/s** sustained |
| **2. `FullSync` Pivot Catch-Up → Live Tip** | Execute & commit `~709` post-pivot Mainnet blocks into live `450ms` stream (`eth_syncing = false`) | **`< 2 min`** | **`8.5–16 blocks/s`** (`~4×–7×` BSC's `2.22 blocks/s` production rate) |
| **Total (`0` → Live `450ms` Mainnet Tip)** | Empty disk to fully synced & serving JSON-RPC | **`~5h 21m`** | `100%` `stateRoot` / `receiptsRoot` parity |

- **Fast Restart Recovery**: On process restart, `ethrex-bsc` detects any unpersisted `128`-block in-memory state-diff window immediately via `Store::can_extend_block_state` (`daa9d4b`) and triggers `SyncManager` head-state rebuild within **`0.37s`**.

---

## 3. Production Mainnet JSON-RPC Benchmarks (`c = 64` & `c = 16`)

Samples are drawn dynamically from 160 recent Mainnet blocks common to both nodes (`#141,995,417..#141,995,576`), 600 real transactions, 1,000 active addresses/slots, PancakeSwap V2 3-hop routing (`1 BNB: WBNB → USDT → BTCB`), and live BEP-702 `CAS20` Mainnet token `CStock` (`0xca5200000000000000000026fa5717eb5d5a7777`).

### 3.1 High Concurrency (`c = 64`, `0.4s` Warmup + `3.5s` Run, `0` Errors)

| # | Workload | `ethrex-bsc` QPS | `go-bsc` QPS | Speedup | `ethrex-bsc` P50 / P90 / P99 (ms) | `go-bsc` P50 / P90 / P99 (ms) |
| --- | --- | ---: | ---: | :---: | :---: | :---: |
| 1 | `eth_blockNumber` | **280,081.1** | 231,306.5 | **1.21×** | `0.05 / 0.73 / 1.56` | `0.10 / 0.75 / 1.52` |
| 2 | `eth_getBlockByNumber` (160 blks, `fullTx=false`) | **60,731.0** | 49,250.1 | **1.23×** | `0.97 / 2.16 / 3.67` | `0.91 / 2.85 / 5.13` |
| 3 | `eth_getTransactionReceipt` (600 txs) | **68,495.3** | 34,550.1 | **1.98×** | `0.79 / 2.15 / 3.77` | `1.84 / 3.04 / 6.21` |
| 4 | **`eth_getLogs` (10-blk WBNB `Transfer`)** | **9,160.3** | 1,429.1 | **6.41×** | **`5.68 / 11.37 / 28.67`** | `43.14 / 65.71 / 87.98` |
| 5 | `eth_getBalance` (1,000 active addrs `@ latest`) | **257,628.4** | 176,756.9 | **1.46×** | `0.06 / 0.77 / 1.66` | `0.20 / 0.82 / 1.77` |
| 6 | `eth_call` `WBNB.balanceOf` (1,000 slots `@ latest`) | **187,043.6** | 148,095.3 | **1.26×** | `0.26 / 0.62 / 1.44` | `0.29 / 0.91 / 1.90` |
| 7 | **`eth_call` PancakeSwap V2 3-Hop Quote** | **170,529.1** | 111,630.7 | **1.53×** | **`0.30 / 0.63 / 1.42`** | `0.45 / 1.09 / 2.06` |
| 8 | **`eth_getCAS20TokenInfo` (BEP-702 `CStock`)** | **273,660.6** | 139,524.9 | **1.96×** | **`0.07 / 0.69 / 1.50`** | `0.33 / 0.89 / 1.94` |
| 9 | **`eth_getCAS20TokenInfoBatch` (10 mixed addrs)** | **210,964.1** | 96,793.0 | **2.18×** | **`0.09 / 0.98 / 1.62`** | `0.50 / 1.30 / 2.36` |
| 10 | `eth_call` BEP-702 `CAS20` precompile `balanceOf` | **196,867.2** | 148,429.4 | **1.33×** | `0.26 / 0.57 / 1.33` | `0.29 / 0.90 / 1.88` |

### 3.2 Moderate Concurrency (`c = 16`, `0.4s` Warmup + `3.5s` Run, `0` Errors)

| # | Workload | `ethrex-bsc` QPS | `go-bsc` QPS | Speedup | `ethrex-bsc` P50 / P90 / P99 (ms) | `go-bsc` P50 / P90 / P99 (ms) |
| --- | --- | ---: | ---: | :---: | :---: | :---: |
| 1 | `eth_blockNumber` | 137,065.2 | **154,281.0** | `0.89×` | `0.06 / 0.27 / 0.68` | `0.07 / 0.20 / 0.58` |
| 2 | `eth_getBlockByNumber` (160 blks, `fullTx=false`) | **39,868.2** | 34,214.0 | **1.17×** | `0.35 / 0.70 / 1.14` | `0.39 / 0.83 / 1.45` |
| 3 | **`eth_getTransactionReceipt` (600 txs)** | **71,079.5** | 25,712.1 | **2.76×** | **`0.14 / 0.48 / 0.90`** | `0.32 / 1.40 / 2.78` |
| 4 | **`eth_getLogs` (10-blk WBNB `Transfer`)** | **8,179.1** | 1,300.3 | **6.29×** | **`1.81 / 3.17 / 4.61`** | `11.56 / 17.19 / 30.83` |
| 5 | `eth_getBalance` (1,000 active addrs `@ latest`) | **137,466.5** | 125,712.9 | **1.09×** | `0.06 / 0.28 / 0.67` | `0.09 / 0.21 / 0.60` |
| 6 | `eth_call` `WBNB.balanceOf` (1,000 slots `@ latest`) | **138,501.2** | 110,929.8 | **1.25×** | `0.09 / 0.21 / 0.57` | `0.11 / 0.21 / 0.56` |
| 7 | **`eth_call` PancakeSwap V2 3-Hop Quote** | **123,764.0** | 83,917.3 | **1.47×** | **`0.10 / 0.22 / 0.57`** | `0.16 / 0.27 / 0.60` |
| 8 | `eth_getCAS20TokenInfo` (BEP-702 `CStock`) | **94,492.9** | 88,894.9 | **1.06×** | `0.08 / 0.46 / 0.73` | `0.14 / 0.29 / 0.65` |
| 9 | `eth_getCAS20TokenInfoBatch` (10 mixed addrs) | **69,448.4** | 57,448.4 | **1.21×** | `0.17 / 0.53 / 0.85` | `0.22 / 0.49 / 0.71` |
| 10 | `eth_call` BEP-702 `CAS20` precompile `balanceOf` | **144,584.9** | 112,568.4 | **1.28×** | `0.08 / 0.20 / 0.55` | `0.11 / 0.21 / 0.57` |

---

## 4. `0%` Key-Reuse Cold Random-Key Cache-Miss Torture Test

To verify that RocksDB **32 KiB Zstd compression** does not degrade uncached state lookups, every single request hashes `(salt, sequence_id)` with `SHA-256` to query a **unique address or storage slot never repeated once** (`0s` warmup, `190k–308k` unique keys per `3.5s` window):

| Cold Zero-Repeat Workload (`0%` Key Reuse) | Concurrency | `ethrex-bsc` (RocksDB 32 KiB Zstd) | `go-bsc` (Pebble PBSS) | Speedup |
| --- | :---: | --- | --- | :---: |
| Cold random `eth_getBalance` | `c = 16` | **55,348.8 QPS** (`0.23 / 0.52 / 0.87 ms`, `193,734` keys) | 54,238.6 QPS (`0.24 / 0.51 / 0.76 ms`, `189,846` keys) | **1.02×** |
| Cold random `eth_getBalance` | `c = 64` | **77,967.3 QPS** (`0.66 / 1.42 / 2.24 ms`, `272,927` keys) | 72,739.8 QPS (`0.69 / 1.63 / 2.65 ms`, `254,624` keys) | **1.07×** |
| Cold random `eth_call WBNB.balanceOf` | `c = 16` | **60,609.6 QPS** (`0.19 / 0.52 / 0.81 ms`, `212,148` slots) | 55,185.5 QPS (`0.19 / 0.54 / 0.93 ms`, `193,291` slots) | **1.10×** |
| Cold random `eth_call WBNB.balanceOf` | `c = 64` | **88,053.2 QPS** (`0.56 / 1.35 / 2.35 ms`, `308,263` slots) | 81,354.5 QPS (`0.59 / 1.52 / 2.63 ms`, `284,765` slots) | **1.08×** |
| Cold unique `0xca52..` `eth_getCAS20TokenInfoBatch` | `c = 16` | 63,836.0 QPS (`0.21 / 0.39 / 0.70 ms`) | **69,259.8 QPS** (`0.21 / 0.31 / 0.63 ms`) | `0.92×` |
| Cold unique `0xca52..` `eth_getCAS20TokenInfoBatch` | `c = 64` | **130,091.6 QPS** (`0.44 / 0.71 / 1.41 ms`) | 108,185.9 QPS (`0.49 / 1.01 / 1.97 ms`) | **1.20×** |

**Why Zstd Compression Remains Fast**:
- Zstd decompresses at **`1.5–2.0 GB/s` per core** (`~18 µs` for a 32 KiB RocksDB block).
- Shrinking the 870M-account / 8.92B-slot database to `~867–921 GiB` packs **`2.5×–3×` more upper MPT branch nodes** into Linux Page Cache + RocksDB Block Cache, cutting physical NVMe reads on the upper 4–5 trie levels while avoiding Go GC allocation pauses under high JSON-RPC concurrency.

---

## 5. Optimization Case Study: `eth_getCAS20TokenInfo` (`8.60×` Speedup)

In the initial benchmark pass ([`results/mainnet_2026-12-28.txt`](./results/mainnet_2026-12-28.txt) §1), `eth_getCAS20TokenInfo` was the sole workload trailing `go-bsc` (`31,827` vs `137,843` QPS at `c = 64`), even though `eth_call` to the exact same `CAS20` precompile hit `196,867` QPS. Four targeted hot-path changes resolved the bottleneck (`ethrex-bsc@0230c30`):

1. **Lock-free `"latest"` header resolution**: Switched `"latest"` / `"pending"` from 3 RocksDB lookups + RLP hashing to a single `ArcSwap` pointer load (`Store::try_get_latest_block_header()`).
2. **Single-snapshot `StateViewHost` + 16-slot stack dedup**: Replaced 18 per-slot `get_storage_at_root` calls with one pinned `StateView` backed by `ethrex-storage`'s 64-shard `HeadStateReads` cache.
3. **Zero-DOM `CustomRpcHandler::handle_raw_sync`**: Streamed `TokenInfo` directly into `RpcOutput::Raw(Bytes)`, eliminating intermediate `serde_json::Value` tree allocation and `Box::pin` future boxing.
4. **Snapshot-bound `Cas20InfoCache`**: Keyed by `(shared_state_id, header.timestamp, Address)` (`<= 1,024` entries, `< 512 KiB`), preserving exact reorg and ERC-8056 `effectiveAt` timestamp semantics.

| Workload | Concurrency | Before (`ethrex-bsc`) | **After (`ethrex-bsc`)** | Self-Speedup | `go-bsc` | **`ethrex / go-bsc`** |
| --- | :---: | ---: | ---: | :---: | ---: | :---: |
| `eth_getCAS20TokenInfo` (`CStock`) | `c = 16` | 28,494.5 QPS (`P50 0.55ms`) | **94,492.9 QPS** (`P50 0.08ms`) | **3.32×** | 88,894.9 QPS | **1.06×** |
| `eth_getCAS20TokenInfo` (`CStock`) | `c = 64` | 31,827.0 QPS (`P50 1.94ms`) | **273,660.6 QPS** (`P50 0.07ms`) | **8.60×** | 139,524.9 QPS | **1.96×** |

---

## 6. Multi-Day Live Mainnet Soak (`58+` Hours / `423,353` Live Blocks) & Hardware Footprint

Continuous tracking of live `450ms` BSC Mainnet blocks from `#141,961,270` to `#142,384,622` (`58+` cumulative hours since cold start, including a `24h 56m` uninterrupted run on `daa9d4b` across `199,306` blocks and two daily UTC 00:00 `StakeHub.updateValidatorSetV2` breathe blocks):

- **Consensus & Storage Integrity**: **`0` panics, `0` crashes, `0` EVM/stateRoot/storage errors, `0` 10-attempt header sync timeouts**; `100%` `blockHash`, `stateRoot`, and `receiptsRoot` parity verified against `go-bsc`.
- **Memory Stability (25h Uninterrupted)**: Process RSS held flat at **`15.91 GiB`** (vs `15.42 GiB` at 2.4h — zero memory leak; systemd cgroup `54.6 GiB / 88.0 GiB` including Linux Page Cache; `Swap: 0B`).
- **CPU Efficiency (25h Average)**: **`0.42` CPU core (`42.0%`)** (`10h 29m 14s` CPU time over `24h 56m` wall-clock, dipping to `~0.29` core during quiet periods — **`2.5×–3.6×` less CPU** than the co-located `go-bsc` FastNode at `1.05` cores).
- **Disk Footprint & Steady-State Growth**: `~867 GiB` right after `SnapSync` → `921 GiB` after `53h` of live tracking (`+19 GiB` over the latest `22.5h` once RocksDB L0→L6 Zstd compaction settled ≈ **`~20.3 GiB/day`**).

| Metric | **`ethrex-bsc` Full Node** *(Full MPT + `stateRoot`)* | **`go-bsc` Full Node** *(`--tries-verify-mode=local`)* | `go-bsc` FastNode *(`--tries-verify-mode=none`, no trie)* | `reth-bsc` Full Node *(`--minimal` MDBX)* | `go-bsc` Archive Node *(PBSS)* |
| --- | --- | --- | --- | --- | --- |
| **State Trie & `stateRoot` Verification** | **✅ Full 870M-acct / 8.92B-slot MPT** | ✅ Full PBSS Trie + Snapshot | ❌ No State Trie | ✅ Flat + Hashed + Trie tables | ✅ Full State + History |
| **Steady-State Process RSS** | **`~15.4–16.7 GiB`** | `~90–100 GiB` | `~14.4–14.8 GiB` | `mmap`-backed | `~90–120 GiB` |
| **Recommended Server RAM** | **`64 GiB`** *(128 GiB ideal)* | `128–256 GiB` | `64 GiB` | `128 GiB+` | `128–256 GiB` |
| **Steady-State `450ms` Sync CPU** | **`~0.29–0.42` core** | `1.5–3+` cores | `~1.05` cores | `~0.4–0.8` core | `1.5–3+` cores |
| **Disk Footprint** | **`~867 GiB` initial** *(`+20–32 GiB/day`)* | `~1.9+ TB` | `~586–595 GiB` | `~2.5–3.5+ TB` | `~13–15+ TB` |

---

## 7. Reproducing the Benchmarks

With `ethrex-bsc` and a reference `go-bsc` node synced to BSC Mainnet:

```bash
cd bench

# Run all 3 suites (prod + cold + cas20) at c=16 and c=64
go run . \
  -suite all \
  -ethrex http://127.0.0.1:18545 \
  -gobsc http://127.0.0.1:8545 \
  -c 16,64 \
  -dur 3.5

# Or run an individual suite: -suite prod | cold | cas20
go run . -suite cold -ethrex http://127.0.0.1:18545 -gobsc http://127.0.0.1:8545 -c 64 -dur 5.0
```
