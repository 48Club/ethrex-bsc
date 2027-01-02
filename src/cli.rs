//! `ethrex-bsc` command-line interface (`clap`) modeled after `ethrex` and `reth-bsc`.
#![allow(clippy::large_unopt_stack_frames)]

use std::{
    collections::{BTreeMap, HashSet},
    fs,
    io::{Read, Write},
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    str::FromStr,
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use clap::{Parser, Subcommand, ValueEnum};
use ethereum_types::{Address, H256, U256};
use ethrex_common::types::Block;
use ethrex_p2p::{sync::SyncMode, types::Node};
use ethrex_rlp::{decode::RLPDecode, encode::RLPEncode};
use ethrex_rpc::RpcNamespace;

use crate::{
    chainspec::{BscChainSpec, parser::chain_value_parser},
    consensus::parlia::BlsSigner,
    node::{
        BscNodeConfig, BscNodeHandle,
        miner::MinerSigner,
        network::DEFAULT_BSC_P2P_PORT,
    },
    rpc::gpo::{
        BscGpoConfig, DEFAULT_BSC_MIN_GAS_PRICE_WEI, DEFAULT_GPO_BLOCKS,
        DEFAULT_GPO_IGNORE_PRICE_WEI, DEFAULT_GPO_MAX_PRICE_WEI, DEFAULT_GPO_ORACLE_THRESHOLD,
        DEFAULT_GPO_PERCENTILE,
    },
    shared::EvnConfig,
};

#[derive(Debug, Clone, Copy, ValueEnum, Default)]
pub enum CliSyncMode {
    #[default]
    Full,
    Snap,
}

impl From<CliSyncMode> for SyncMode {
    fn from(v: CliSyncMode) -> Self {
        match v {
            CliSyncMode::Full => SyncMode::Full,
            CliSyncMode::Snap => SyncMode::Snap,
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "ethrex-bsc",
    about = "BNB Smart Chain (BSC) execution and Parlia PoSA consensus client built on ethrex",
    version = concat!(env!("CARGO_PKG_VERSION"), " (", env!("ETHREX_BSC_GIT_SHA"), ")")
)]
pub struct Cli {
    #[command(flatten)]
    pub opts: NodeOpts,

    #[command(subcommand)]
    pub command: Option<Subcommands>,
}

#[derive(Parser, Debug, Clone)]
pub struct NodeOpts {
    /// Network name (`bsc`/`mainnet`, `chapel`/`testnet`/`bsc-testnet`, `rialto`/`qanet`, `dev`/`local`)
    /// or path to a `genesis.json` file.
    #[arg(long = "chain", alias = "network", default_value = "bsc", global = true)]
    pub chain: String,

    /// Data directory for chain database and node keys.
    #[arg(long = "datadir", global = true)]
    pub datadir: Option<PathBuf>,

    /// Run with an ephemeral in-memory database instead of persistent RocksDB storage.
    #[arg(long = "memory", default_value_t = false, global = true)]
    pub memory: bool,

    /// Synchronization mode (`full` or `snap`).
    #[arg(long = "syncmode", value_enum, default_value_t = CliSyncMode::Full)]
    pub syncmode: CliSyncMode,

    /// HTTP JSON-RPC listen address.
    #[arg(long = "http.addr", default_value = "127.0.0.1")]
    pub http_addr: IpAddr,

    /// HTTP JSON-RPC listen port.
    #[arg(long = "http.port", default_value_t = 8545)]
    pub http_port: u16,

    /// Comma-separated JSON-RPC APIs offered over the HTTP-RPC interface
    /// (`eth`, `net`, `web3`, `txpool`, `debug`, `admin`, `parlia`, `miner`).
    #[arg(long = "http.api", default_value = "eth,net,web3", value_delimiter = ',')]
    pub http_api: Vec<String>,

    /// Comma-separated `Origin` list from which cross-domain HTTP-RPC requests are accepted
    /// (e.g. `*` or `https://bscscan.com`).
    #[arg(long = "http.corsdomain", value_delimiter = ',')]
    pub http_corsdomain: Vec<String>,

    /// Enable WebSocket JSON-RPC server.
    #[arg(long = "ws.enabled", alias = "ws", default_value_t = false)]
    pub ws_enabled: bool,

    /// WebSocket JSON-RPC listen address.
    #[arg(long = "ws.addr", default_value = "127.0.0.1")]
    pub ws_addr: IpAddr,

    /// WebSocket JSON-RPC listen port.
    #[arg(long = "ws.port", default_value_t = 8546)]
    pub ws_port: u16,

    /// Comma-separated JSON-RPC APIs offered over the WebSocket-RPC interface.
    #[arg(long = "ws.api", default_value = "eth,net,web3", value_delimiter = ',')]
    pub ws_api: Vec<String>,

    /// Comma-separated `Origin` list from which WebSocket JSON-RPC requests are accepted
    /// (e.g. `*` or `https://bscscan.com`). When empty, only omitted `Origin` or localhost is allowed.
    #[arg(long = "ws.origins", value_delimiter = ',')]
    pub ws_origins: Vec<String>,

    /// Global gas cap for `eth_call`, `eth_estimateGas`, `eth_createAccessList`, and `eth_simulateV1`
    /// (`0` = no cap; matches `go-bsc` `RPCGasCap = 50_000_000`).
    #[arg(long = "rpc.gascap", default_value_t = 50_000_000)]
    pub rpc_gascap: u64,

    /// Timeout for EVM calls/traces (`5s` or integer seconds; matches `go-bsc` `RPCEVMTimeout = 5s`).
    #[arg(long = "rpc.evmtimeout", default_value = "5s")]
    pub rpc_evmtimeout: String,

    /// Global transaction fee cap (in BNB) for `eth_sendRawTransaction` (`0` = no cap; matches
    /// `go-bsc` `RPCTxFeeCap = 1` BNB).
    #[arg(long = "rpc.txfeecap", default_value_t = 1.0)]
    pub rpc_txfeecap: f64,

    /// Allow unprotected (pre-EIP-155) transactions to be submitted via `eth_sendRawTransaction`.
    #[arg(long = "rpc.allow-unprotected-txs", default_value_t = false)]
    pub rpc_allow_unprotected_txs: bool,

    /// Default timeout for `eth_sendRawTransactionSync` (EIP-7966; matches `go-bsc` `5s`).
    #[arg(long = "rpc.txsync.defaulttimeout", default_value = "5s")]
    pub rpc_txsync_defaulttimeout: String,

    /// Maximum allowed timeout for `eth_sendRawTransactionSync` (EIP-7966; matches `go-bsc` `10s`).
    #[arg(long = "rpc.txsync.maxtimeout", default_value = "10s")]
    pub rpc_txsync_maxtimeout: String,

    /// Enable persistent per-block account diff indexing for `eth_getDiffAccounts` and
    /// `eth_getDiffAccountsWithScope`, retaining the latest `BLOCKS` blocks (default `86400`
    /// when passed as bare `--diffblock`; disabled by default when omitted or `0`).
    #[arg(
        long = "diffblock",
        value_name = "BLOCKS",
        num_args = 0..=1,
        default_missing_value = "86400",
        value_parser = parse_diffblock_arg,
    )]
    pub diffblock: Option<u64>,

    /// Maximum block range (`toBlock - fromBlock`) allowed in `eth_getLogs` / filter queries
    /// (`0` = no limit; matches `go-bsc` `RangeLimit = 5000`).
    #[arg(long = "rpc.max-blocks-per-filter", default_value_t = 5_000)]
    pub rpc_max_blocks_per_filter: u64,

    /// Maximum number of log entries returned by a single `eth_getLogs` response (`0` = no limit).
    #[arg(long = "rpc.max-logs-per-response", default_value_t = 20_000)]
    pub rpc_max_logs_per_response: u64,

    /// Minimum transaction priority-fee/gas-price floor (in wei) enforced by the mempool
    /// (matches `go-bsc` `--txpool.pricelimit`, default `1` wei).
    #[arg(long = "txpool.pricelimit", default_value_t = 1)]
    pub txpool_pricelimit: u64,

    /// Number of recent blocks sampled by the GasPrice Oracle (`FullNodeGPO.Blocks = 20`).
    #[arg(long = "gpo.blocks", default_value_t = DEFAULT_GPO_BLOCKS)]
    pub gpo_blocks: usize,

    /// Suggested gas price percentile of sampled transactions (`FullNodeGPO.Percentile = 60`).
    #[arg(long = "gpo.percentile", default_value_t = DEFAULT_GPO_PERCENTILE)]
    pub gpo_percentile: usize,

    /// Maximum gas price (in wei) recommended by the GasPrice Oracle (`FullNodeGPO.MaxPrice = 100 Gwei`).
    #[arg(long = "gpo.maxprice", default_value_t = DEFAULT_GPO_MAX_PRICE_WEI)]
    pub gpo_maxprice: u64,

    /// Minimum transaction tip (in wei) sampled by the GasPrice Oracle (`FullNodeGPO.IgnorePrice = 4 wei`).
    #[arg(long = "gpo.ignoreprice", default_value_t = DEFAULT_GPO_IGNORE_PRICE_WEI)]
    pub gpo_ignoreprice: u64,

    /// Minimum sampled transaction count required before overriding `defaultPrice` (`FullNodeGPO.OracleThreshold = 1000`).
    #[arg(long = "gpo.threshold", default_value_t = DEFAULT_GPO_ORACLE_THRESHOLD)]
    pub gpo_threshold: usize,

    /// Engine AuthRPC listen address.
    #[arg(long = "authrpc.addr", default_value = "127.0.0.1")]
    pub authrpc_addr: IpAddr,

    /// Engine AuthRPC listen port.
    #[arg(long = "authrpc.port", default_value_t = 8551)]
    pub authrpc_port: u16,

    /// Optional path to a 32-byte hex JWT secret file for AuthRPC.
    #[arg(long = "authrpc.jwtsecret")]
    pub authrpc_jwtsecret: Option<PathBuf>,

    /// Enable RLPx P2P networking and discovery (`eth/68` + `bsc/1` + `bsc/2`).
    #[arg(long = "p2p.enabled", default_value_t = true)]
    pub p2p_enabled: bool,

    /// Disable RLPx P2P networking (convenience flag for local / offline runs).
    #[arg(long = "no-p2p", default_value_t = false)]
    pub no_p2p: bool,

    /// RLPx P2P bind address.
    #[arg(long = "p2p.addr", default_value = "0.0.0.0")]
    pub p2p_addr: IpAddr,

    /// RLPx P2P TCP listen port (`30311` default on BSC).
    #[arg(long = "p2p.port", default_value_t = DEFAULT_BSC_P2P_PORT)]
    pub p2p_port: u16,

    /// UDP discovery listen port (`30311` default on BSC).
    #[arg(long = "discovery.port", default_value_t = DEFAULT_BSC_P2P_PORT)]
    pub discovery_port: u16,

    /// Target connected peer count.
    #[arg(long = "target.peers", default_value_t = 50)]
    pub target_peers: usize,

    /// Comma-separated `enode://...` bootnode overrides.
    #[arg(long = "bootnodes", value_delimiter = ',')]
    pub bootnodes: Vec<Node>,

    /// Enable local Parlia PoSA validator block production.
    #[arg(long = "mining", alias = "mine", default_value_t = false)]
    pub mining: bool,

    /// Use the built-in deterministic devnet validator signer (`0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266`)
    /// and a single-validator dev chainspec when `--chain dev` is selected.
    #[arg(long = "mining.dev", alias = "dev", default_value_t = false)]
    pub mining_dev: bool,

    /// Validator coinbase / etherbase address.
    #[arg(long = "mining.etherbase")]
    pub mining_etherbase: Option<String>,

    /// Hex-encoded secp256k1 validator private key for Parlia header & system-tx signing.
    #[arg(long = "mining.private-key", env = "BSC_MINER_PRIVATE_KEY")]
    pub mining_private_key: Option<String>,

    /// Path to Web3 JSON keystore for the Parlia validator key.
    #[arg(long = "mining.keystore")]
    pub mining_keystore: Option<PathBuf>,

    /// Password (or path to password file) for `--mining.keystore`.
    #[arg(long = "mining.password", env = "BSC_MINER_PASSWORD")]
    pub mining_password: Option<String>,

    /// Vanity prefix (`<= 32` bytes) placed at the start of `header.extraData`.
    #[arg(long = "mining.extra-data", default_value = "ethrex-bsc")]
    pub mining_extra_data: String,

    /// Minimum transaction gas price (in wei) accepted by the local PoSA miner.
    #[arg(long = "mining.gas-price", default_value_t = 50_000_000)]
    pub mining_gas_price: u64,

    /// Target block gas limit steered towards by the local PoSA miner (`0` keeps parent `gas_limit`).
    #[arg(long = "mining.gas-limit", default_value_t = 0)]
    pub mining_gas_limit: u64,

    /// Hex-encoded 32-byte BLS12-381 Fast Finality secret key for casting validator votes.
    #[arg(long = "bls.key", env = "BSC_BLS_PRIVATE_KEY")]
    pub bls_key: Option<String>,

    /// Path to a hex-encoded 32-byte BLS12-381 Fast Finality secret key file.
    #[arg(long = "bls.key-file")]
    pub bls_key_file: Option<PathBuf>,

    /// Enable Enhanced Validator Network (EVN) peer rules.
    #[arg(long = "evn.enabled", default_value_t = false)]
    pub evn_enabled: bool,

    /// Request `disable_peer_tx_broadcast = true` in `UpgradeStatus` (`0x0b`) for non-whitelisted peers.
    #[arg(long = "evn.disable-tx-broadcast", default_value_t = false)]
    pub evn_disable_tx_broadcast: bool,

    /// Comma-separated 32-byte hex peer node IDs whitelisted for EVN transaction broadcast.
    #[arg(long = "evn.whitelist-nodeids", value_delimiter = ',')]
    pub evn_whitelist_nodeids: Vec<String>,

    /// Tracing log filter level (`info`, `debug`, `warn`, `error`, `trace`).
    #[arg(long = "log.level", default_value = "info", global = true)]
    pub log_level: String,
}

#[derive(Subcommand, Debug)]
pub enum Subcommands {
    /// Start the `ethrex-bsc` node (default command when no subcommand is given).
    Node,
    /// Initialize the chain database from a BSC genesis specification and exit.
    Init {
        /// Optional explicit path to a `genesis.json` file (overrides `--chain`).
        #[arg(long = "genesis")]
        genesis: Option<PathBuf>,
    },
    /// Import RLP-encoded BSC blocks from a chain file into the database.
    Import {
        /// Path to an RLP stream of BSC blocks.
        path: PathBuf,
    },
    /// Export canonical RLP-encoded BSC blocks `[from..=to]` to a file.
    Export {
        /// Destination file path.
        path: PathBuf,
        #[arg(long, default_value_t = 0)]
        from: u64,
        #[arg(long)]
        to: Option<u64>,
    },
    /// Remove the chain database directory (`datadir`).
    Removedb,
}

impl NodeOpts {
    pub fn default_datadir(&self) -> PathBuf {
        if let Some(dir) = &self.datadir {
            return dir.clone();
        }
        let base = directories::ProjectDirs::from("org", "bnbchain", "ethrex-bsc")
            .map(|d| d.data_dir().to_path_buf())
            .unwrap_or_else(|| PathBuf::from(".ethrex-bsc"));
        let sub = match self.chain.as_str() {
            "bsc" | "mainnet" | "bsc-mainnet" => "mainnet",
            "chapel" | "testnet" | "bsc-testnet" => "chapel",
            "rialto" | "qanet" | "bsc-qanet" => "rialto",
            "dev" | "local" => "dev",
            _ => "custom",
        };
        base.join(sub)
    }

    pub fn resolve_miner_signer(&self) -> eyre::Result<Option<MinerSigner>> {
        if let Some(hex_pk) = &self.mining_private_key {
            return Ok(Some(MinerSigner::from_hex(hex_pk)?));
        }
        if let Some(ks_path) = &self.mining_keystore {
            let pw_arg = self.mining_password.clone().unwrap_or_default();
            let password = if PathBuf::from(&pw_arg).is_file() {
                fs::read_to_string(&pw_arg)?.trim_end().to_string()
            } else {
                pw_arg
            };
            return Ok(Some(MinerSigner::from_keystore(ks_path, &password)?));
        }
        if self.mining_dev || self.chain == "dev" {
            return Ok(Some(MinerSigner::dev_signer()));
        }
        Ok(None)
    }

    pub fn resolve_bls_signer(&self) -> eyre::Result<Option<Arc<BlsSigner>>> {
        if let Some(hex_bls) = &self.bls_key {
            return Ok(Some(Arc::new(BlsSigner::from_hex(hex_bls)?)));
        }
        if let Some(path) = &self.bls_key_file {
            return Ok(Some(Arc::new(BlsSigner::from_file(path)?)));
        }
        Ok(None)
    }

    pub fn resolve_chain_spec(&self, signer: Option<&MinerSigner>) -> eyre::Result<Arc<BscChainSpec>> {
        if self.chain == "dev" {
            let validator = signer
                .map(|s| s.address())
                .unwrap_or_else(|| MinerSigner::dev_signer().address());
            let mut funded = BTreeMap::new();
            funded.insert(
                validator,
                U256::from_dec_str("1000000000000000000000000").unwrap(), // 1,000,000 BNB
            );
            return Ok(Arc::new(BscChainSpec::local_devnet(
                714,
                &[validator],
                funded,
                1,
                200,
            )));
        }
        chain_value_parser(&self.chain)
    }

    pub fn to_node_config(&self) -> eyre::Result<BscNodeConfig> {
        let miner_signer = self.resolve_miner_signer()?;
        let bls_signer = self.resolve_bls_signer()?;
        let chain_spec = self.resolve_chain_spec(miner_signer.as_ref())?;
        let datadir = self.default_datadir();
        let in_memory = self.memory || self.mining_dev;

        let etherbase = match &self.mining_etherbase {
            Some(s) => Some(
                Address::from_str(s.trim_start_matches("0x"))
                    .map_err(|e| eyre::eyre!("invalid --mining.etherbase {s}: {e}"))?,
            ),
            None => miner_signer.as_ref().map(|s| s.address()),
        };

        let jwt_secret =
            load_or_create_jwt_secret(self.authrpc_jwtsecret.as_deref(), &datadir, in_memory)?;

        let mut whitelist = Vec::new();
        for id_str in &self.evn_whitelist_nodeids {
            let trimmed = id_str.trim().trim_start_matches("0x");
            if !trimmed.is_empty() {
                whitelist.push(
                    H256::from_str(trimmed)
                        .map_err(|e| eyre::eyre!("invalid EVN node ID {id_str}: {e}"))?,
                );
            }
        }
        let evn = Arc::new(EvnConfig::new(
            self.evn_enabled,
            self.evn_disable_tx_broadcast,
            whitelist,
        ));

        let p2p_enabled = self.p2p_enabled && !self.no_p2p && !self.mining_dev;
        let mining_enabled = self.mining || self.mining_dev;
        let target_gas_limit = if self.mining_gas_limit == 0 {
            chain_spec.genesis.gas_limit
        } else {
            self.mining_gas_limit
        };
        let http_api = parse_rpc_namespaces(&self.http_api, "--http.api")?;
        let ws_api = parse_rpc_namespaces(&self.ws_api, "--ws.api")?;
        let rpc_evm_timeout = parse_duration_arg(&self.rpc_evmtimeout, "--rpc.evmtimeout")?;
        let rpc_tx_sync_default_timeout = parse_duration_arg(
            &self.rpc_txsync_defaulttimeout,
            "--rpc.txsync.defaulttimeout",
        )?;
        let rpc_tx_sync_max_timeout =
            parse_duration_arg(&self.rpc_txsync_maxtimeout, "--rpc.txsync.maxtimeout")?;
        let diff_block_retention = self.diffblock.filter(|&n| n > 0);
        let rpc_tx_fee_cap_wei = bnb_float_to_wei_opt(self.rpc_txfeecap)?;
        let gpo_default_price = if self.mining_gas_price == 0 {
            U256::from(DEFAULT_BSC_MIN_GAS_PRICE_WEI)
        } else {
            U256::from(self.mining_gas_price)
        };
        let gpo = BscGpoConfig {
            blocks: self.gpo_blocks,
            percentile: self.gpo_percentile,
            max_price: U256::from(self.gpo_maxprice),
            ignore_price: U256::from(self.gpo_ignoreprice),
            oracle_threshold: self.gpo_threshold,
            default_price: gpo_default_price,
        }
        .sanitized();
        // Matches `go-bsc` `DefaultConfig.HTTPCors` (empty allowlist by default, denying all
        // browser cross-origin requests unless `--http.corsdomain` is explicitly configured).
        let http_cors_domains = Some(
            self.http_corsdomain
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
        );
        let ws_origins = Some(
            self.ws_origins
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
        );

        Ok(BscNodeConfig {
            chain_spec,
            datadir,
            in_memory,
            syncmode: self.syncmode.into(),
            http_addr: SocketAddr::new(self.http_addr, self.http_port),
            http_api,
            http_cors_domains,
            ws_addr: self
                .ws_enabled
                .then(|| SocketAddr::new(self.ws_addr, self.ws_port)),
            ws_api,
            ws_origins,
            authrpc_addr: SocketAddr::new(self.authrpc_addr, self.authrpc_port),
            jwt_secret,
            rpc_gas_cap: self.rpc_gascap,
            rpc_evm_timeout,
            rpc_tx_sync_default_timeout,
            rpc_tx_sync_max_timeout,
            diff_block_retention,
            rpc_tx_fee_cap_wei,
            rpc_allow_unprotected_txs: self.rpc_allow_unprotected_txs,
            rpc_max_blocks_per_filter: self.rpc_max_blocks_per_filter,
            rpc_max_logs_per_response: self.rpc_max_logs_per_response,
            txpool_price_limit: self.txpool_pricelimit,
            gpo,
            p2p_enabled,
            p2p_addr: self.p2p_addr,
            p2p_port: self.p2p_port,
            discovery_port: self.discovery_port,
            target_peers: self.target_peers,
            bootnodes: self.bootnodes.clone(),
            discv4_enabled: true,
            discv5_enabled: false,
            mining_enabled,
            etherbase,
            miner_signer,
            extra_data: Bytes::from(self.mining_extra_data.clone().into_bytes()),
            min_gas_price: U256::from(self.mining_gas_price),
            target_gas_limit,
            bls_signer,
            evn,
        })
    }
}

pub fn parse_rpc_namespaces(
    items: &[String],
    flag_name: &str,
) -> eyre::Result<HashSet<RpcNamespace>> {
    let mut set = HashSet::new();
    for raw in items {
        let lower = raw.trim().to_ascii_lowercase();
        if lower.is_empty() || lower == "rpc" {
            // `rpc` (`rpc_modules`) is built-in and always enabled on HTTP/WS endpoints.
            continue;
        }
        let ns = RpcNamespace::from_prefix(&lower).ok_or_else(|| {
            eyre::eyre!(
                "unknown RPC namespace '{raw}' in {flag_name} (valid: eth, net, web3, txpool, debug, admin, parlia, miner, rpc)"
            )
        })?;
        if ns == RpcNamespace::Engine {
            return Err(eyre::eyre!(
                "the 'engine' namespace cannot be served on public {flag_name}; use AuthRPC (--authrpc.port)"
            ));
        }
        set.insert(ns);
    }
    Ok(set)
}

fn parse_diffblock_arg(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("true") {
        return Ok(crate::evm::DEFAULT_DIFF_BLOCK_RETENTION);
    }
    if trimmed.eq_ignore_ascii_case("false") {
        return Ok(0);
    }
    let val = trimmed
        .parse::<u64>()
        .map_err(|e| format!("invalid --diffblock value '{raw}': expected block count, true, or false ({e})"))?;
    if val > 2_000_000 {
        return Err(format!(
            "invalid --diffblock value '{raw}': exceeds max retention of 2000000 blocks"
        ));
    }
    Ok(val)
}

fn parse_duration_arg(raw: &str, flag_name: &str) -> eyre::Result<Duration> {
    let trimmed = raw.trim();
    if let Some(ms_str) = trimmed.strip_suffix("ms") {
        let ms: u64 = ms_str
            .trim()
            .parse()
            .map_err(|e| eyre::eyre!("invalid duration '{raw}' in {flag_name}: {e}"))?;
        return Ok(Duration::from_millis(ms));
    }
    if let Some(sec_str) = trimmed.strip_suffix('s') {
        let secs: u64 = sec_str
            .trim()
            .parse()
            .map_err(|e| eyre::eyre!("invalid duration '{raw}' in {flag_name}: {e}"))?;
        return Ok(Duration::from_secs(secs));
    }
    let secs: u64 = trimmed
        .parse()
        .map_err(|e| eyre::eyre!("invalid duration '{raw}' in {flag_name}: {e}"))?;
    Ok(Duration::from_secs(secs))
}

fn bnb_float_to_wei_opt(cap_bnb: f64) -> eyre::Result<Option<U256>> {
    if !cap_bnb.is_finite() || cap_bnb < 0.0 {
        return Err(eyre::eyre!(
            "invalid --rpc.txfeecap {cap_bnb}: must be finite and >= 0"
        ));
    }
    if cap_bnb == 0.0 {
        return Ok(None);
    }
    let wei_f = cap_bnb * 1e18_f64;
    if wei_f >= (u128::MAX as f64) {
        return Ok(Some(U256::MAX));
    }
    Ok(Some(U256::from((wei_f.round() as u128).max(1))))
}

/// Loads or generates a cryptographically random 32-byte Engine API JWT secret (`0600` on Unix).
pub fn load_or_create_jwt_secret(
    jwt_path_opt: Option<&std::path::Path>,
    datadir: &std::path::Path,
    in_memory: bool,
) -> eyre::Result<Bytes> {
    use rand::RngCore;
    if in_memory && jwt_path_opt.is_none() {
        let mut key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut key);
        return Ok(Bytes::from(key.to_vec()));
    }
    let path = jwt_path_opt
        .map(PathBuf::from)
        .unwrap_or_else(|| datadir.join("jwt.hex"));
    if path.exists() {
        let txt = fs::read_to_string(&path)?;
        let stripped = txt
            .trim()
            .strip_prefix("0x")
            .or_else(|| txt.trim().strip_prefix("0X"))
            .unwrap_or_else(|| txt.trim());
        let raw = hex::decode(stripped)
            .map_err(|e| eyre::eyre!("invalid hex JWT secret at {}: {e}", path.display()))?;
        eyre::ensure!(
            raw.len() == 32,
            "JWT secret at {} must be exactly 32 bytes (64 hex chars), got {} bytes",
            path.display(),
            raw.len()
        );
        return Ok(Bytes::from(raw));
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut key = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key);
    let hex_str = hex::encode(key);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        file.write_all(hex_str.as_bytes())?;
        file.write_all(b"\n")?;
    }
    #[cfg(not(unix))]
    {
        fs::write(&path, format!("{hex_str}\n"))?;
    }
    tracing::info!(path = %path.display(), "Generated random Engine API JWT secret");
    Ok(Bytes::from(key.to_vec()))
}

/// Reads the next single RLP-encoded frame from a `BufReader` without buffering the whole file.
fn read_next_rlp_frame<R: Read>(reader: &mut R) -> eyre::Result<Option<Vec<u8>>> {
    const MAX_IMPORT_FRAME_BYTES: usize = 32 * 1024 * 1024;
    let mut first = [0u8; 1];
    match reader.read(&mut first)? {
        0 => return Ok(None),
        1 => {}
        _ => unreachable!(),
    }
    let b0 = first[0];
    let (prefix, payload_len) = if b0 < 0x80 {
        (vec![b0], 0usize)
    } else if b0 <= 0xb7 {
        (vec![b0], (b0 - 0x80) as usize)
    } else if b0 <= 0xbf {
        let len_of_len = (b0 - 0xb7) as usize;
        let mut len_buf = vec![0u8; len_of_len];
        reader.read_exact(&mut len_buf)?;
        let mut plen = 0usize;
        for byte in &len_buf {
            plen = plen.checked_shl(8).ok_or_else(|| eyre::eyre!("RLP length overflow"))? | (*byte as usize);
        }
        let mut p = Vec::with_capacity(1 + len_of_len);
        p.push(b0);
        p.extend_from_slice(&len_buf);
        (p, plen)
    } else if b0 <= 0xf7 {
        (vec![b0], (b0 - 0xc0) as usize)
    } else {
        let len_of_len = (b0 - 0xf7) as usize;
        let mut len_buf = vec![0u8; len_of_len];
        reader.read_exact(&mut len_buf)?;
        let mut plen = 0usize;
        for byte in &len_buf {
            plen = plen.checked_shl(8).ok_or_else(|| eyre::eyre!("RLP length overflow"))? | (*byte as usize);
        }
        let mut p = Vec::with_capacity(1 + len_of_len);
        p.push(b0);
        p.extend_from_slice(&len_buf);
        (p, plen)
    };
    let total = prefix
        .len()
        .checked_add(payload_len)
        .ok_or_else(|| eyre::eyre!("RLP frame size overflow"))?;
    eyre::ensure!(
        total <= MAX_IMPORT_FRAME_BYTES,
        "RLP block frame size {total} exceeds limit {MAX_IMPORT_FRAME_BYTES}"
    );
    let mut frame = vec![0u8; total];
    frame[..prefix.len()].copy_from_slice(&prefix);
    reader.read_exact(&mut frame[prefix.len()..])?;
    Ok(Some(frame))
}

/// Executes the parsed [`Cli`] command.
pub async fn run_cli(cli: Cli) -> eyre::Result<()> {
    match cli.command.unwrap_or(Subcommands::Node) {
        Subcommands::Node => {
            let cfg = cli.opts.to_node_config()?;
            let mut node = BscNodeHandle::init_core(&cfg).await?;
            node.start_services(&cfg).await?;
            tracing::info!(
                "[ethrex_bsc] started chain_id={} genesis={:?} http={:?} p2p_enabled={} mining={}",
                cfg.chain_spec.chain_id,
                cfg.chain_spec.genesis_hash(),
                node.http_local_addr,
                cfg.p2p_enabled,
                cfg.mining_enabled,
            );
            #[cfg(unix)]
            {
                use tokio::signal::unix::{SignalKind, signal};
                let mut sigterm = signal(SignalKind::terminate())?;
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {
                        tracing::info!("[ethrex_bsc] received SIGINT, shutting down gracefully...");
                    }
                    _ = sigterm.recv() => {
                        tracing::info!("[ethrex_bsc] received SIGTERM, shutting down gracefully...");
                    }
                }
            }
            #[cfg(not(unix))]
            {
                tokio::signal::ctrl_c().await?;
                tracing::info!("[ethrex_bsc] received Ctrl-C, shutting down gracefully...");
            }
            node.shutdown().await;
            Ok(())
        }
        Subcommands::Init { genesis } => {
            let mut opts = cli.opts;
            if let Some(g_path) = genesis {
                opts.chain = g_path.to_string_lossy().into_owned();
            }
            let cfg = opts.to_node_config()?;
            let node = BscNodeHandle::init_core(&cfg).await?;
            tracing::info!(
                "[ethrex_bsc] initialized database at {} (chain_id={}, genesis={:?})",
                cfg.datadir.display(),
                cfg.chain_spec.chain_id,
                cfg.chain_spec.genesis_hash(),
            );
            node.shutdown().await;
            Ok(())
        }
        Subcommands::Import { path } => {
            let mut cfg = cli.opts.to_node_config()?;
            cfg.p2p_enabled = false;
            cfg.mining_enabled = false;
            let node = BscNodeHandle::init_core(&cfg).await?;

            let file = fs::File::open(&path)?;
            let mut reader = std::io::BufReader::new(file);
            let mut count = 0u64;
            while let Some(frame) = read_next_rlp_frame(&mut reader)? {
                let blk = Block::decode(&frame)
                    .map_err(|e| eyre::eyre!("failed to RLP-decode block after {count} blocks: {e}"))?;
                node.importer.import_block(blk, None).await?;
                count += 1;
            }
            tracing::info!("[ethrex_bsc] imported {count} blocks from {}", path.display());
            node.shutdown().await;
            Ok(())
        }
        Subcommands::Export { path, from, to } => {
            let mut cfg = cli.opts.to_node_config()?;
            cfg.p2p_enabled = false;
            cfg.mining_enabled = false;
            let node = BscNodeHandle::init_core(&cfg).await?;

            let head = node.ctx.store.get_latest_block_number()?;
            let end = to.unwrap_or(head).min(head);
            let mut file = fs::File::create(&path)?;
            let mut exported = 0u64;
            for num in from..=end {
                if let Some(hdr) = node.ctx.store.get_block_header(num)?
                    && let Some(blk) = node.ctx.store.get_block_by_hash(hdr.hash()).await?
                {
                    let mut buf = Vec::new();
                    blk.encode(&mut buf);
                    file.write_all(&buf)?;
                    exported += 1;
                }
            }
            file.flush()?;
            tracing::info!(
                "[ethrex_bsc] exported {exported} blocks (#{from}..=#{end}) to {}",
                path.display()
            );
            node.shutdown().await;
            Ok(())
        }
        Subcommands::Removedb => {
            let dir = cli.opts.default_datadir();
            if dir.exists() {
                fs::remove_dir_all(&dir)?;
                tracing::info!("[ethrex_bsc] removed datadir {}", dir.display());
            } else {
                tracing::info!("[ethrex_bsc] datadir {} does not exist", dir.display());
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diffblock_and_txsync_cli_flags_parse_properly() {
        let default_cli = Cli::parse_from(["ethrex-bsc", "--chain", "dev"]);
        assert_eq!(default_cli.opts.diffblock, None);
        let default_cfg = default_cli.opts.to_node_config().unwrap();
        assert_eq!(default_cfg.diff_block_retention, None);
        assert_eq!(default_cfg.rpc_tx_sync_default_timeout, Duration::from_secs(5));
        assert_eq!(default_cfg.rpc_tx_sync_max_timeout, Duration::from_secs(10));

        let bare_cli = Cli::parse_from(["ethrex-bsc", "--chain", "dev", "--diffblock"]);
        assert_eq!(bare_cli.opts.diffblock, Some(86_400));
        assert_eq!(bare_cli.opts.to_node_config().unwrap().diff_block_retention, Some(86_400));

        let custom_cli = Cli::parse_from([
            "ethrex-bsc",
            "--chain",
            "dev",
            "--diffblock",
            "2048",
            "--rpc.txsync.defaulttimeout",
            "3s",
            "--rpc.txsync.maxtimeout",
            "12s",
        ]);
        let custom_cfg = custom_cli.opts.to_node_config().unwrap();
        assert_eq!(custom_cfg.diff_block_retention, Some(2_048));
        assert_eq!(custom_cfg.rpc_tx_sync_default_timeout, Duration::from_secs(3));
        assert_eq!(custom_cfg.rpc_tx_sync_max_timeout, Duration::from_secs(12));

        let zero_cli = Cli::parse_from(["ethrex-bsc", "--chain", "dev", "--diffblock", "0"]);
        assert_eq!(zero_cli.opts.to_node_config().unwrap().diff_block_retention, None);

        let false_cli = Cli::parse_from(["ethrex-bsc", "--chain", "dev", "--diffblock=false"]);
        assert_eq!(false_cli.opts.to_node_config().unwrap().diff_block_retention, None);

        let true_cli = Cli::parse_from(["ethrex-bsc", "--chain", "dev", "--diffblock=true"]);
        assert_eq!(true_cli.opts.to_node_config().unwrap().diff_block_retention, Some(86_400));
    }

    #[test]
    fn jwt_secret_generates_random_32_bytes_with_0600_and_rejects_bad_length() {
        let dir = tempfile::tempdir().unwrap();
        let s1 = load_or_create_jwt_secret(None, dir.path(), false).unwrap();
        assert_eq!(s1.len(), 32);
        assert_ne!(s1.as_ref(), &[0u8; 32]);
        assert_ne!(s1.as_ref(), &[0x48u8; 32]);

        let jwt_path = dir.path().join("jwt.hex");
        assert!(jwt_path.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&jwt_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Reloading returns the exact same secret.
        let s2 = load_or_create_jwt_secret(None, dir.path(), false).unwrap();
        assert_eq!(s1, s2);

        // Wrong byte length is rejected.
        let bad = dir.path().join("bad.hex");
        fs::write(&bad, "deadbeef\n").unwrap();
        assert!(load_or_create_jwt_secret(Some(&bad), dir.path(), false).is_err());

        // In-memory mode generates distinct random secrets per call.
        let m1 = load_or_create_jwt_secret(None, dir.path(), true).unwrap();
        let m2 = load_or_create_jwt_secret(None, dir.path(), true).unwrap();
        assert_eq!(m1.len(), 32);
        assert_ne!(m1, m2);
    }
}
