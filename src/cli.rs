//! `ethrex-bsc` command-line interface (`clap`) modeled after `ethrex` and `reth-bsc`.

use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    str::FromStr,
    sync::Arc,
};

use bytes::Bytes;
use clap::{Parser, Subcommand, ValueEnum};
use ethereum_types::{Address, H256, U256};
use ethrex_common::types::Block;
use ethrex_p2p::{sync::SyncMode, types::Node};
use ethrex_rlp::{decode::RLPDecode, encode::RLPEncode};

use crate::{
    chainspec::{BscChainSpec, parser::chain_value_parser},
    consensus::parlia::BlsSigner,
    node::{
        BscNodeConfig, BscNodeHandle,
        miner::MinerSigner,
        network::DEFAULT_BSC_P2P_PORT,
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

    /// Comma-separated list of JSON-RPC API namespaces exposed over HTTP.
    #[arg(long = "http.api", default_value = "eth,net,web3", value_delimiter = ',')]
    pub http_api: Vec<String>,

    /// Comma-separated list of virtual hostnames from which to accept HTTP requests.
    #[arg(long = "http.vhosts", default_value = "localhost", value_delimiter = ',')]
    pub http_vhosts: Vec<String>,

    /// Comma-separated list of domains from which to accept cross-origin requests.
    #[arg(long = "http.corsdomain", value_delimiter = ',')]
    pub http_cors_domains: Vec<String>,

    /// HTTP path prefix on which JSON-RPC is served (empty means `/`).
    #[arg(long = "http.rpcprefix", default_value = "")]
    pub http_prefix: String,

    /// Enable WebSocket JSON-RPC server.
    #[arg(long = "ws.enabled", alias = "ws", default_value_t = false)]
    pub ws_enabled: bool,

    /// WebSocket JSON-RPC listen address.
    #[arg(long = "ws.addr", default_value = "127.0.0.1")]
    pub ws_addr: IpAddr,

    /// WebSocket JSON-RPC listen port.
    #[arg(long = "ws.port", default_value_t = 8546)]
    pub ws_port: u16,

    /// Comma-separated list of JSON-RPC API namespaces exposed over WebSocket.
    #[arg(long = "ws.api", default_value = "eth,net,web3", value_delimiter = ',')]
    pub ws_api: Vec<String>,

    /// Comma-separated list of Origins from which to accept WebSocket requests.
    #[arg(long = "ws.origins", value_delimiter = ',')]
    pub ws_origins: Vec<String>,

    /// WebSocket path prefix on which JSON-RPC is served (empty means `/`).
    #[arg(long = "ws.rpcprefix", default_value = "")]
    pub ws_prefix: String,

    /// Timeout in seconds for RPC EVM calls (`--rpc.evmtimeout`).
    #[arg(long = "rpc.evmtimeout", default_value_t = 5)]
    pub rpc_evm_timeout: u64,

    /// Maximum transaction fee (in BNB) allowed over RPC (`0` disables cap).
    #[arg(long = "rpc.txfeecap", default_value_t = 1.0)]
    pub rpc_tx_fee_cap: f64,

    /// Allow unprotected (non-EIP-155) transactions to be submitted via RPC.
    #[arg(long = "rpc.allow-unprotected-txs", default_value_t = false)]
    pub rpc_allow_unprotected_txs: bool,

    /// Sets a cap on gas that can be used in `eth_call`/`eth_estimateGas` (`0` = unlimited).
    #[arg(long = "rpc.gascap", default_value_t = 50_000_000)]
    pub rpc_gas_cap: u64,

    /// Maximum block range for `eth_getLogs` and filter queries (`0` = unlimited).
    #[arg(long = "rpc.rangelimit", default_value_t = 5_000)]
    pub rpc_range_limit: u64,

    /// Maximum number of logs returned by log queries (`0` = unlimited).
    #[arg(long = "rpc.logquerylimit", default_value_t = 0)]
    pub rpc_log_query_limit: usize,

    /// Maximum number of requests in a single JSON-RPC batch.
    #[arg(long = "rpc.batch-request-limit", default_value_t = 1_000)]
    pub batch_request_limit: usize,

    /// Default timeout for `eth_sendRawTransactionSync` (e.g. `5s`, `500ms`, or seconds).
    #[arg(long = "rpc.txsync.defaulttimeout", default_value = "5s")]
    pub rpc_tx_sync_default_timeout: String,

    /// Maximum timeout for `eth_sendRawTransactionSync` (e.g. `10s`, `2000ms`, or seconds).
    #[arg(long = "rpc.txsync.maxtimeout", default_value = "10s")]
    pub rpc_tx_sync_max_timeout: String,

    /// Enable `eth_getDiffAccounts` and `eth_getDiffAccountsWithScope` (default `false`).
    #[arg(long = "diffblock", default_value_t = false)]
    pub diff_block: bool,

    /// Maximum total bytes of responses in a single JSON-RPC batch.
    #[arg(long = "rpc.batch-response-max-size", default_value_t = 25_000_000)]
    pub batch_response_max_size: usize,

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

    /// Custom node identity string appended to `web3_clientVersion`.
    #[arg(long = "identity", default_value = "")]
    pub identity: String,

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

        let jwt_secret = match &self.authrpc_jwtsecret {
            Some(path) => {
                let txt = fs::read_to_string(path)?;
                let raw = hex::decode(txt.trim().trim_start_matches("0x"))?;
                Bytes::from(raw)
            }
            None => Bytes::from_static(&[0x48; 32]),
        };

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

        let parse_namespaces = |items: &[String], flag: &str| -> eyre::Result<std::collections::HashSet<ethrex_rpc::RpcNamespace>> {
            let mut out = std::collections::HashSet::new();
            for raw in items {
                let name = raw.trim();
                if name.is_empty() {
                    continue;
                }
                let ns = ethrex_rpc::RpcNamespace::from_prefix(name)
                    .ok_or_else(|| eyre::eyre!("unknown namespace '{name}' in {flag}"))?;
                if ns == ethrex_rpc::RpcNamespace::Engine {
                    eyre::bail!("namespace 'engine' is not allowed on {flag}; use --authrpc.port");
                }
                out.insert(ns);
            }
            Ok(out)
        };
        let http_api = parse_namespaces(&self.http_api, "--http.api")?;
        let ws_api = parse_namespaces(&self.ws_api, "--ws.api")?;

        Ok(BscNodeConfig {
            chain_spec,
            datadir,
            in_memory,
            syncmode: self.syncmode.into(),
            http_addr: SocketAddr::new(self.http_addr, self.http_port),
            ws_addr: self
                .ws_enabled
                .then(|| SocketAddr::new(self.ws_addr, self.ws_port)),
            authrpc_addr: SocketAddr::new(self.authrpc_addr, self.authrpc_port),
            jwt_secret,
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
            http_api,
            ws_api,
            http_vhosts: self.http_vhosts.clone(),
            http_cors_domains: self.http_cors_domains.clone(),
            ws_origins: self.ws_origins.clone(),
            http_prefix: self.http_prefix.clone(),
            ws_prefix: self.ws_prefix.clone(),
            rpc_evm_timeout: std::time::Duration::from_secs(self.rpc_evm_timeout),
            rpc_tx_fee_cap: self.rpc_tx_fee_cap,
            rpc_allow_unprotected_txs: self.rpc_allow_unprotected_txs,
            rpc_gas_cap: self.rpc_gas_cap,
            rpc_range_limit: self.rpc_range_limit,
            rpc_log_query_limit: self.rpc_log_query_limit,
            batch_request_limit: self.batch_request_limit,
            batch_response_max_size: self.batch_response_max_size,
            rpc_tx_sync_default_timeout: parse_duration_arg(
                &self.rpc_tx_sync_default_timeout,
                "--rpc.txsync.defaulttimeout",
            )?,
            rpc_tx_sync_max_timeout: parse_duration_arg(
                &self.rpc_tx_sync_max_timeout,
                "--rpc.txsync.maxtimeout",
            )?,
            diff_block: self.diff_block,
            identity: self.identity.clone(),
        })
    }
}

fn parse_duration_arg(raw: &str, flag: &str) -> eyre::Result<std::time::Duration> {
    let s = raw.trim();
    if let Some(ms) = s.strip_suffix("ms") {
        let v: u64 = ms
            .trim()
            .parse()
            .map_err(|e| eyre::eyre!("invalid duration '{raw}' for {flag}: {e}"))?;
        return Ok(std::time::Duration::from_millis(v));
    }
    if let Some(secs) = s.strip_suffix('s') {
        let v: u64 = secs
            .trim()
            .parse()
            .map_err(|e| eyre::eyre!("invalid duration '{raw}' for {flag}: {e}"))?;
        return Ok(std::time::Duration::from_secs(v));
    }
    let secs: u64 = s
        .parse()
        .map_err(|e| eyre::eyre!("invalid duration '{raw}' for {flag}: {e}"))?;
    Ok(std::time::Duration::from_secs(secs))
}

/// Executes the parsed [`Cli`] command.
pub async fn run_cli(cli: Cli) -> eyre::Result<()> {
    match cli.command.unwrap_or(Subcommands::Node) {
        Subcommands::Node => {
            let cfg = cli.opts.to_node_config()?;
            let mut node = BscNodeHandle::init_core(&cfg).await?;
            node.start_services(&cfg).await?;
            tracing::info!(
                "[ethrex_bsc] started chain_id={} genesis={:?} http={:?} ws={:?} p2p_enabled={} mining={}",
                cfg.chain_spec.chain_id,
                cfg.chain_spec.genesis_hash(),
                node.http_local_addr,
                node.ws_local_addr,
                cfg.p2p_enabled,
                cfg.mining_enabled,
            );
            tokio::signal::ctrl_c().await?;
            tracing::info!("[ethrex_bsc] received Ctrl-C, shutting down gracefully...");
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

            let mut raw = Vec::new();
            fs::File::open(&path)?.read_to_end(&mut raw)?;
            let mut slice: &[u8] = &raw;
            let mut count = 0u64;
            while !slice.is_empty() {
                let (blk, rest) = Block::decode_unfinished(slice)
                    .map_err(|e| eyre::eyre!("failed to RLP-decode block after {count} blocks: {e}"))?;
                slice = rest;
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
