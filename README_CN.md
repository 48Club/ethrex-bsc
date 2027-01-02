# ethrex-bsc

**[English](./README.md)** | **简体中文**

`ethrex-bsc` 是由 **[48Club](https://48.club)** 基于 [`ethrex`](https://github.com/lambdaclass/ethrex) 开发并长期维护的开源 Rust **BNB Smart Chain (BSC)** 执行层与 **Parlia PoSA + Plato BLS12-381 Fast Finality** 共识客户端。

参照 [`bnb-chain/reth`](https://github.com/bnb-chain/reth) + [`bnb-chain/reth-bsc`](https://github.com/bnb-chain/reth-bsc) 的双仓工程架构，**48Club 维护整套 BSC 版 `ethrex` 生态**，由以下两个仓库组成：

1. **[`48Club/ethrex`](https://github.com/48Club/ethrex)（`bsc` 分支）**：基于上游 [`lambdaclass/ethrex`](https://github.com/lambdaclass/ethrex) 的**极小侵入底座 Fork**（仅约 2.4k 行通用、未启用时零开销的扩展钩子：`ChainExtension`、`CustomPrecompiles` + `StatefulPrecompileHost`、`CustomRpcHandler` 含零 DOM `handle_raw_sync` 直出字节路径、`P2PChainHooks`、`bsc/1` & `bsc/2` RLPx 子协议帧偏移、`UpgradeStatus` `0x0b`、亚秒级 `SnapSync` pivot 计时，直接构建于上游最新的纯 Rust `EthrexDB` 存储引擎之上），便于持续原样跟进合并上游 `ethrex` 演进。
2. **[`48Club/ethrex-bsc`](https://github.com/48Club/ethrex-bsc)（本仓库）**：**48Club 自建的独立 BSC 客户端仓库**，完整承载 BSC 共识、全部硬分叉、系统合约、预编译合约、P2P 组网、`SnapSync` / `FullSync` 追块与全套 BSC JSON-RPC 实现。

---

## 核心特性

- **多网络与 EIP-2124 `ForkId` 逐字节对齐**：
  - 内置 **BSC 主网**（`--chain bsc`，`chainId = 56`，创世哈希 `0x0d21840a...`）、**Chapel 测试网**（`--chain chapel`，`chainId = 97`）、**Rialto QANet**（`--chain rialto`，`chainId = 714`）、一键单验证者 **本地开发网**（`--chain dev --mining.dev`）及自定义 `genesis.json`。
- **全量硬分叉支持（创世 → Jenner & Hooke，对齐 `bnb-chain/bsc v1.8.3` / `reth-bsc v1.0.1`）**：
  - 区块高度分叉：`Ramanujan`、`Niels`、`MirrorSync`、`Bruno`、`Euler`、`Nano`、`Moran`、`Gibbs`、`Planck`、`Luban`、`Plato`、`Hertz`、`HertzFix`。
  - 时间戳分叉：`Kepler`、`Feynman`、`FeynmanFix`、`Cancun`、`Haber`、`HaberFix`、`Bohr`、`Pascal` (Prague)、`Lorentz` (1.5s)、`Maxwell` (0.75s)、`Fermi` (0.45s)、`Mendel` (Osaka + BEP-657)、`Pasteur`、**`Jenner`（BEP-702 / BEP-703 / BEP-706）**、**`Hooke`（BEP-736 后量子签名验签，Chapel 测试网激活时间 `1797834600`）**。
- **Parlia PoSA 与 Plato BLS12-381 快速终局（Fast Finality）共识**：
  - 支持 Bohr 前后（BEP-402）`SealHash` 编码、亚秒级 `mixHash` 毫秒时间戳、与 Go `math/rand` 逐位一致的 `go_rng` 乱序退避洗牌、跨 Epoch 验证者与 `turn_length` 延迟生效、Bohr BEP-404 `recents` 重置、Maxwell BEP-524 终局裁剪、BLS 投票池与聚合证明校验，以及 Fast Finality + Total Difficulty 分叉选择规则。
- **BSC EVM、21 套硬分叉系统合约与全量预编译合约**：
  - 内嵌全部 21 次硬分叉系统合约字节码与 ABI（`0x1000..0x2007`）、`SYSTEM_ADDRESS` (`0xffff...fffe`) 零 BaseFee 手续费归集、`deposit` / `slash` / `distributeFinalityReward` / UTC0 呼吸块 `StakeHub.updateValidatorSetV2`、Nano 黑名单、Pasteur 禁止执行 Coinbase、BEP-657 `% 5` Blob 块规则、BEP-703 Payment Lane。
  - 完整实现 BSC 预编译合约：`0x64`（Tendermint 头）、`0x65`（IAVL 证明）、`0x66`（跨链 BLS）、`0x67`（CometBFT 轻客户端）、`0x68`（双签证据）、`0x69`（Tendermint secp256k1）、`0x70`（BEP-706 毫秒时间戳）、**`0x71`（Hooke BEP-736 `ML-DSA-65` 后量子验签，9,000 gas）**、**`0x72`（Hooke BEP-736 `SLH-DSA-SHA2-128s` 后量子验签，30,000 gas）**、Haber `0x100`（`P256VERIFY` 3,450 gas），以及 **Jenner BEP-702 `CAS20` 有状态预编译合约**（`0xca52...` 资产与稳定币、`0xca5f...` 工厂、`0x7020...01/02` 激活与策略注册表）。
- **P2P 协议栈、450ms `SnapSync` / `FullSync` 与扩展 RPC**：
  - 完整支持 `eth/68` + `UpgradeStatus` (`0x0b`) + `bsc/1` + `bsc/2`（`BscCapPacket`、`VotesPacket` 异步去重验签、`GetBlocksByRangePacket` 64 块范围拉取、`BlocksByRangePacket`），支持在 BEP-312 裁剪历史对等节点网络中**无需 `#0` 创世头直接双 Epoch 锚定冷启动 `SnapSync`**，Zstd 压缩下全主网初始状态落盘仅 **`~867 GiB`**。

---

## BSC 主网实盘性能压测（`ethrex-bsc` vs `go-bsc`）

> **完整压测归档与复现工具**：包含 `c = 16` 与 `c = 64` 双并发全量 `P50 / P90 / P99` 表格、`eth_getCAS20TokenInfo` 优化前后对比、`58+` 小时（`42.3 万+` 块）连续运行 Soak 监控、测试方法口径边界说明、原始终端记录（[`bench/results/mainnet_2026-12-28.txt`](./bench/results/mainnet_2026-12-28.txt)）及一键复现 Go 压测套件，已统一整理至 **[`bench/README_CN.md`](./bench/README_CN.md)**（[English](./bench/README.md)）。

在实机从 `0`（空数据目录）冷启动 `SnapSync` 完整同步至 Jenner 激活后的 BSC 主网最新高度（`#141,961,269+` → `#142,384,622+`），并在**同一台物理服务器**上使用原生 Go 1.27 HTTP/1.1 Keep-Alive 压测器经 `127.0.0.1` 回环口串行轮测（两客户端错开执行、互不争抢 CPU，累计 **500 万+ 次请求，0 报错**）：

- **测试硬件**：32 线程 x86_64 Linux，125 GiB 内存（`Swap: 0B`），本地 NVMe RAID0 SSD。
- **主网状态规模**：约 8.70 亿账户、89.2 亿存储槽、4,559 万合约字节码（`ethrex-bsc` 开启 RocksDB 32 KiB Zstd 压缩后占盘约 `867–906 GiB`，`MemoryMax=88G`）。

### 0. 从 `0` 冷启动追平 BSC 主网实测耗时（全程约 `5 小时 21 分钟`）

| 阶段 | 覆盖规模 | 实测墙钟耗时 | 实测吞吐指标 |
| --- | --- | :---: | --- |
| **1. `SnapSync` 状态下载 + 建树 + Trie Healing** | `0 → #141,961,269`（8.70 亿账户、89.2 亿存储槽、4,559 万合约 → `~867 GiB` Zstd RocksDB） | **`5 小时 19 分 37 秒`** (`19,177s`) | 账户校验峰值 **`~520 万/秒`**，存储槽持续落盘 **`46.4 万槽/秒`**（60 peers） |
| **2. `FullSync` Pivot 缺口追平至实时块尖** | 追平 `SnapSync` 期间新增的 `~709` 个区块并切入 `450ms` 实时流（`eth_syncing = false`） | **`< 2 分钟`** | **`8.5–16 blocks/s`**（约为 BSC `2.22 blocks/s` 实时出块速度的 `4×–7×`） |
| **总计（空盘 `0` → 追平 BSC 450ms 主网最新高度）** | 空盘冷启动至完整提供主网 JSON-RPC 服务 | **`~5 小时 21 分钟`** | 连续实时导入 `50,000+` 主网块 `0` 状态根错误 / `0` panic |

### 1. 生产真实业务 JSON-RPC 压测（`c = 64` 并发 Keep-Alive）

样本取自两节点共有的最近 160 个真实主网区块、600 笔真实交易、1,000 个活跃账户/存储槽、PancakeSwap V2 三跳询价（`WBNB → USDT → BTCB`）以及主网 BEP-702 `CAS20` 代币 `CStock` (`0xca5200000000000000000026fa5717eb5d5a7777`)：

| # | 压测场景 | `ethrex-bsc` (QPS) | `go-bsc` (QPS) | **吞吐比 (`ethrex / go-bsc`)** | `ethrex-bsc` P50 / P99 (ms) | `go-bsc` P50 / P99 (ms) |
| --- | --- | ---: | ---: | :---: | :---: | :---: |
| 1 | `eth_blockNumber` | **280,081** | 231,307 | **1.21×** | `0.05 / 1.56` | `0.10 / 1.52` |
| 2 | `eth_getBlockByNumber`（160 个主网块轮询） | **60,731** | 49,250 | **1.23×** | `0.97 / 3.67` | `0.91 / 5.13` |
| 3 | `eth_getTransactionReceipt`（600 笔真实收据） | **68,495** *(c=16: 71,080)* | 34,550 *(c=16: 25,712)* | **1.98×** *(c=16: **2.76×**)* | `0.79 / 3.77` | `1.84 / 6.21` |
| 4 | **`eth_getLogs`（10 块窗口扫描 WBNB `Transfer`）** | **9,160** | 1,429 | **6.41×** | **`5.68 / 28.67`** | `43.14 / 87.98` |
| 5 | `eth_getBalance`（1,000 个活跃地址 `@ latest`） | **257,628** | 176,757 | **1.46×** | `0.06 / 1.66` | `0.20 / 1.77` |
| 6 | `eth_call` `WBNB.balanceOf`（1,000 个槽 `@ latest`） | **187,044** | 148,095 | **1.26×** | `0.26 / 1.44` | `0.29 / 1.90` |
| 7 | **`eth_call` PancakeSwap V2 三跳询价 (`WBNB→USDT→BTCB`)** | **170,529** | 111,631 | **1.53×** | **`0.30 / 1.42`** | `0.45 / 2.06` |
| 8 | **`eth_getCAS20TokenInfo`（BEP-702 `CStock`）** | **273,661** | 139,525 | **1.96×** | **`0.07 / 1.50`** | `0.33 / 1.94` |
| 9 | **`eth_getCAS20TokenInfoBatch`（单次 10 地址混合批）** | **210,964** | 96,793 | **2.18×** | **`0.09 / 1.62`** | `0.50 / 2.36` |
| 10 | `eth_call` BEP-702 `CAS20` 预编译 `balanceOf` | **196,867** | 148,429 | **1.33×** | `0.26 / 1.33` | `0.29 / 1.88` |

### 2. 100% 零重复冷随机 Key 穿透压测（检验 RocksDB 32 KiB Zstd 解压性能 vs `go-bsc` Pebble PBSS）

每次请求使用全新 `SHA-256` 伪随机地址/槽位（零预热、单轮 27 万～45 万个 Key 绝不重复），强制穿透 8.70 亿账户 / 89.2 亿存储槽 MPT 并触发 RocksDB Zstd 实时解压：

| 100% 零重复冷 Key 穿透场景 | 并发 | `ethrex-bsc`（RocksDB + Zstd） | `go-bsc`（Pebble PBSS） | **吞吐比** |
| --- | :---: | --- | --- | :---: |
| 冷随机地址 `eth_getBalance`（27.3 万唯一 Key） | `c = 64` | **77,967 QPS** (`P50 0.66ms / P99 2.24ms`) | 72,740 QPS (`P50 0.69ms / P99 2.65ms`) | **1.07×** |
| 冷随机槽 `eth_call WBNB.balanceOf`（30.8 万唯一槽） | `c = 64` | **88,053 QPS** (`P50 0.56ms / P99 2.35ms`) | 81,355 QPS (`P50 0.59ms / P99 2.63ms`) | **1.08×** |
| 冷随机 `0xca52..` `eth_getCAS20TokenInfoBatch` | `c = 64` | **130,092 QPS** (`P50 0.44ms / P99 1.41ms`) | 108,186 QPS (`P50 0.49ms / P99 1.97ms`) | **1.20×** |

### 3. 稳态资源占用与服务器硬件门槛对比（`ethrex-bsc` vs `go-bsc`）

在连续跟踪 BSC 主网 `450ms` 实时出块 **13 小时+（累计实时导入 `13.8 万+` 个区块）** 的实测基础上，横向对比各类 BSC 主网节点的资源需求：

| 指标维度 | **`ethrex-bsc` Full Node** *（带完整 MPT 状态树）* | **`go-bsc` Full Node** *（`--tries-verify-mode=local`）* | `go-bsc` FastNode *（`--tries-verify-mode=none`，无 Trie）* | `reth-bsc` Full Node *（`--minimal` MDBX）* | `go-bsc` Archive Node *（PBSS 归档）* |
| --- | --- | --- | --- | --- | --- |
| **完整状态树与逐块 `stateRoot` 校验** | **✅ 完整 8.7 亿账户 / 89.2 亿槽 MPT** | ✅ 完整 PBSS Trie + Snapshot | ❌ 无状态树校验 | ✅ 平铺表 + Hashed + Trie 表 | ✅ 全量状态 + 历史状态索引 |
| **稳态进程常驻内存 (RSS)** | **`~16.7 GiB`** *（无 GC；空闲内存由内核 Page Cache 弹性缓存 SST）* | `~90–100 GiB` | `~14.4 GiB` | `mmap` 映射为主 | `~90–120 GiB` |
| **推荐服务器内存** | **`64 GiB` 即可流畅运行** *(128 GiB 更佳)* | `128–256 GiB` | `64 GiB` | `128 GiB+` | `128–256 GiB` |
| **稳态 `450ms` 实时追块 CPU** | **`~0.29` 核 (`28.6%`)** | `1.5–3+` 核 | `~1.05` 核 (`105%`) | `~0.4–0.8` 核 | `1.5–3+` 核 |
| **磁盘占用** | **`~867 GiB`** *（跑 17h 后约 `894 GiB`，单盘 `2 TB` NVMe 够用）* | `~1.9+ TB` 起 *（需 `3–4 TB` NVMe）* | `~586 GiB` | `~2.5–3.5+ TB` | `~13–15+ TB` |

- **显著降低全节点硬件门槛**：一台常规 **`8–16 核 / 64 GiB 内存 / 单块 2 TB NVMe`** 服务器即可稳定运行带完整 `stateRoot` 校验的 `ethrex-bsc` BSC 主网全节点（稳态仅占 **`~16.7 GiB` RSS** 与 **不到 `0.3` 个 CPU 核**，甚至比同机**关闭状态树校验**的 `go-bsc` FastNode `1.05` 核还要省 **`3.6×` CPU**）。*（注：首次 `5 小时 21 分钟` `SnapSync` 建树与 Healing 阶段会并发吃满多核 CPU，并按系统内存或 `MemoryMax` 自动缩放缓存。）*

> **区块执行吞吐与选型说明**：在 Jenner 后的 BSC 主网重块（每 450ms 约 100–160 笔交易、20–36 Mgas）上，`ethrex-bsc` `FullSync` 执行落盘速度约为 **`10–16 blocks/s`**（约为 BSC 实时出块速率的 `4.5×–7×`）。对于极致微秒级 MEV 模拟与封块场景，[`bnb-chain/reth-bsc`](https://github.com/bnb-chain/reth-bsc)（`revm` + MDBX `mmap` 平铺表）仍是更高吞吐的选择；而 `ethrex-bsc` 提供了低资源门槛、完全异构的纯 Rust `LEVM` 客户端多样性、极简代码库以及优异的 `eth_getLogs` / 收据 / RPC 服务性能。

---

## 使用指引

### 1. 环境与硬件建议

- **操作系统**：Linux (`x86_64` / `aarch64`) 或 macOS（开发 / 测试网 / 本地 Devnet）。
- **BSC 主网推荐配置**：
  - **CPU**：`8–16+` 核（推荐 16 核以上以加速首次 `5.3 小时` `SnapSync` 并发建树；追平后稳态 `450ms` 实时追块仅占 `~0.29` 核）；
  - **内存**：**`64 GiB` 以上即可流畅运行**（稳态进程常驻内存 RSS 仅 `~16.7 GiB`，显著低于 `go-bsc` Full Node 所需的 `128–256 GiB`；高并发 RPC 场景推荐 `128 GiB` 以便系统 Page Cache 缓存更多压缩 SST 块；生产环境建议关闭 Swap）；
  - **磁盘**：本地高速 **NVMe SSD，容量 `>= 1.5–2 TB`**（`SnapSync` 完成后初始 Zstd 状态库约 `867 GiB`，单块 `2 TB` NVMe 即可容纳）。
- **编译依赖**：
  - Rust **`nightly`** 工具链（仓库内 `rust-toolchain.toml` 会自动选择 `nightly`）；
  - 系统库：`clang`、`pkg-config`、`libssl-dev`（Ubuntu/Debian：`apt-get install -y build-essential clang libclang-dev pkg-config libssl-dev`；纯 Rust `EthrexDB` 无需编译 C++ RocksDB）。

### 2. 获取源码与编译

`Cargo.toml` 已直接指向 [`48Club/ethrex`](https://github.com/48Club/ethrex)（`bsc` 分支）Git 依赖，只需克隆本仓库即可一键编译：

```bash
git clone https://github.com/48Club/ethrex-bsc.git
cd ethrex-bsc

# 编译开启 jemalloc 的生产级 Release 二进制
cargo +nightly build --release --features jemalloc --bin ethrex-bsc

# 查看版本
./target/release/ethrex-bsc --version
```

*（如需同时修改底座联调，可将 `https://github.com/48Club/ethrex.git` `-b bsc` 克隆到 `../ethrex`，并取消 `Cargo.toml` 底部 `[patch."https://github.com/48Club/ethrex.git"]` 注释。）*

运行全量单元测试与多验证者 PoSA + BLS Fast Finality 端到端测试：

```bash
cargo +nightly test
```

### 3. 启动并同步 BSC 主网（从 0 冷启动 `SnapSync` → 450ms 实时追块）

面对空数据目录，`--syncmode snap` 会自动从对等节点建立双 Epoch Parlia 快照锚点，下载并治愈全网状态树，完成后自动平滑切换至 `FullSync` 与 450ms 实时区块导入（重启后亦自动识别已同步状态直入 `FullSync`）：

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

查询同步状态与最新块高：

```bash
curl -s http://127.0.0.1:8545 -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"eth_syncing","params":[]}'

curl -s http://127.0.0.1:8545 -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"eth_blockNumber","params":[]}'
```

### 4. 同步 BSC Chapel 测试网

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

### 5. 一键启动本地单验证者 PoSA 开发网（Devnet）

无需联网，立即在内存中启动激活全部最新硬分叉（含 Jenner BEP-702 `CAS20` 与 Hooke BEP-736 后量子预编译）的本地 BSC 链并自动按轮出块：

```bash
./target/release/ethrex-bsc --chain dev --mining.dev --memory --http.port 8545
```

### 6. 生产环境 `systemd` 服务示例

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

## 常用命令行参数与子命令

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--chain` (`--network`) | `bsc` | `bsc`（主网）、`chapel`（测试网）、`rialto`、`dev`（本地开发链）或自定义 `genesis.json` 路径 |
| `--datadir` | 系统数据目录 | 纯 Rust `EthrexDB` 数据库与 `node.key` 存储目录 |
| `--memory` | `false` | 使用纯内存临时数据库（用于单测或本地 Devnet） |
| `--syncmode` | `full` | 初次同步主网/测试网推荐 `snap`（同步完成后自动切 `full`） |
| `--http.addr` / `--http.port` | `127.0.0.1:8545` | HTTP JSON-RPC 监听地址与端口 |
| `--ws.enabled` / `--ws.addr` / `--ws.port` | `false` / `127.0.0.1:8546` | WebSocket JSON-RPC 开关与监听地址 |
| `--authrpc.addr` / `--authrpc.port` | `127.0.0.1:8551` | Engine AuthRPC 监听端点（`--authrpc.jwtsecret` 指定 JWT 密钥文件） |
| `--p2p.addr` / `--p2p.port` | `0.0.0.0:30311` | RLPx TCP 监听地址与端口（`--no-p2p` 禁用 P2P） |
| `--discovery.port` | `30311` | UDP `discv4` 节点发现端口 |
| `--target.peers` | `50` | 目标连接对等节点数 |
| `--bootnodes` | 按链内置 | 逗号分隔的 `enode://...` 种子列表（启动时同时执行 TCP RLPx 主动直连） |
| `--mining` (`--mine`) | `false` | 开启 Parlia PoSA 验证者出块（配合 `--mining.keystore` / `--mining.password` / `--mining.private-key` / `--mining.etherbase`） |
| `--bls.key` / `--bls.key-file` | 无 | 32 字节 BLS12-381 Fast Finality 验证者投票密钥 |
| `--evn.enabled` | `false` | 开启 BSC EVN 增强验证者网络规则（`--evn.disable-tx-broadcast`、`--evn.whitelist-nodeids`） |
| `--log.level` | `info` | 日志级别（`error`、`warn`、`info`、`debug`、`trace`） |

**子命令**：
- `ethrex-bsc init [--genesis path/to/genesis.json]`：用创世文件初始化数据库后退出；
- `ethrex-bsc import <chain.rlp>` / `ethrex-bsc export <out.rlp> [--from 0] [--to N]`：导入或导出 RLP 区块流；
- `ethrex-bsc removedb`：清理对应链的数据目录。

---

## 存储与运维注意事项

- **纯 Rust `EthrexDB` + `chain_history/` 存储引擎（同步上游 `lambdaclass/ethrex#8114`）**：`ethrex-bsc` 已紧跟上游切换至零 C++ 依赖的纯 Rust 存储架构（`EngineType::EthrexDbPureRust`：内联 Merkle 状态库 `ethrexdb.dat` + 合约代码库 `ethrexdb.code` + CRC32C 校验分段链历史库 `chain_history/seg-*.dat` & `idx-*.sst`），彻底消除了 C++ `RocksDB` 编译依赖与多层 LSM Compaction 写放大。
- **从旧版 RocksDB 升级提示**：旧版 RocksDB 数据目录与 `EthrexDB` 磁盘格式不兼容（启动时会自动识别并拒绝混用）。从旧版升级时请使用全新的空 `--datadir`（可保留原 `node.key`）并执行 `--syncmode snap` 重新同步。
- **历史区块数据增长提示**：`SnapSync` 默认不回填锚点前的旧块体，但追平之后实时导入区块的 `bodies`、`receipts_v2` 与 `transaction_locations` 会随主网出块按约 **`~13–14 GiB/天`**（每 100 万块约 `72 GiB`）线性累积。长期运行主网节点请预留 `>= 1.5–2 TB` NVMe 空间并关注磁盘水位。

---

## 开源许可与致谢

本项目采用 **[MIT](./LICENSE-MIT)** 或 **[Apache-2.0](./LICENSE-APACHE)** 双重开源许可。

由 **[48Club](https://48.club)** 开发与维护，底座基于 [`lambdaclass/ethrex`](https://github.com/lambdaclass/ethrex)，并致谢 [`bnb-chain/bsc`](https://github.com/bnb-chain/bsc) 与 [`bnb-chain/reth-bsc`](https://github.com/bnb-chain/reth-bsc) 的协议规范与参考测试向量。
