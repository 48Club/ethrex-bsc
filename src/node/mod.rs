//! Top-level BNB Smart Chain node builder & runtime orchestrator (`BscNodeConfig`, `BscNodeHandle`),
//! wiring `Store`, `BscChainSpec`, `BscBlockExecutor`, `Blockchain`, `BscP2PHooks`, `SyncManager`,
//! `BscRpcHandler`, and `BscMiner`.

pub mod miner;
pub mod network;

use std::{
    collections::HashSet,
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use bytes::Bytes;
use ethereum_types::{Address, H256, U256};
use ethrex_blockchain::{Blockchain, BlockchainOptions, BlockchainType};
use ethrex_p2p::{
    DiscoveryConfig,
    network::P2PContext,
    peer_handler::PeerHandler,
    peer_table::PeerTableServer,
    rlpx::initiator::{RLPxInitiator, RlpxInitiatorProtocol},
    sync::{BackfillConfig, HistoryChain, SyncMode},
    sync_manager::SyncManager,
    types::{LocalNode, NetworkConfig, Node, NodeRecord, SharedLocalNode},
    utils::public_key_from_signing_key,
};
use ethrex_rpc::{
    ClientVersion, DEFAULT_BATCH_RESPONSE_MAX_SIZE, DEFAULT_HTTP_BODY_LIMIT,
    DEFAULT_HTTP_WRITE_TIMEOUT, DEFAULT_RPC_EVM_TIMEOUT, DEFAULT_RPC_GAS_CAP,
    DEFAULT_RPC_TX_FEE_CAP, DEFAULT_RPC_TX_SYNC_MAX_TIMEOUT, DEFAULT_RPC_TX_SYNC_TIMEOUT,
    LogQueryLimits, PublicRpcSecurityConfig, RpcNamespace, WS_MAX_MESSAGE_SIZE, WebSocketConfig,
    bind_api_with_security,
};
use ethrex_storage::{EngineType, Store};
use rand::rngs::OsRng;
use secp256k1::SecretKey;
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use crate::{
    chainspec::BscChainSpec,
    consensus::parlia::{
        BlsSigner, DbSnapshotProvider, HeaderVerifier, Parlia, SnapshotProvider, VotePool,
    },
    evm::{BscBlockExecutor, BscChainExtension},
    rpc::BscRpcHandler,
    shared::{BscNodeContext, EvnConfig, MiningControl},
};

use self::{
    miner::{BscMiner, MinerSigner},
    network::{
        BscP2PHooks, DEFAULT_BSC_P2P_PORT,
        block_import::BscBlockImporter,
        evn::{BscPeerRegistry, is_local_or_private_ip as evn_is_local_or_private_ip},
    },
};

/// Configuration for launching a full `ethrex-bsc` node.
#[derive(Debug, Clone)]
pub struct BscNodeConfig {
    pub chain_spec: Arc<BscChainSpec>,
    pub datadir: PathBuf,
    pub in_memory: bool,
    pub syncmode: SyncMode,
    pub http_addr: SocketAddr,
    pub ws_addr: Option<SocketAddr>,
    pub authrpc_addr: SocketAddr,
    pub jwt_secret: Bytes,
    pub p2p_enabled: bool,
    pub p2p_addr: IpAddr,
    pub p2p_port: u16,
    pub discovery_port: u16,
    pub target_peers: usize,
    pub bootnodes: Vec<Node>,
    pub discv4_enabled: bool,
    pub discv5_enabled: bool,
    pub mining_enabled: bool,
    pub etherbase: Option<Address>,
    pub miner_signer: Option<MinerSigner>,
    pub extra_data: Bytes,
    pub min_gas_price: U256,
    pub target_gas_limit: u64,
    pub bls_signer: Option<Arc<BlsSigner>>,
    pub evn: Arc<EvnConfig>,
    pub http_api: HashSet<RpcNamespace>,
    pub ws_api: HashSet<RpcNamespace>,
    pub http_vhosts: Vec<String>,
    pub http_cors_domains: Vec<String>,
    pub ws_origins: Vec<String>,
    pub http_prefix: String,
    pub ws_prefix: String,
    pub rpc_evm_timeout: Duration,
    pub rpc_tx_fee_cap: f64,
    pub rpc_allow_unprotected_txs: bool,
    pub rpc_gas_cap: u64,
    pub rpc_range_limit: u64,
    pub rpc_log_query_limit: usize,
    pub batch_request_limit: usize,
    pub batch_response_max_size: usize,
    pub rpc_tx_sync_default_timeout: Duration,
    pub rpc_tx_sync_max_timeout: Duration,
    pub diff_block: bool,
    pub identity: String,
}

pub fn default_public_rpc_namespaces() -> HashSet<RpcNamespace> {
    [RpcNamespace::Eth, RpcNamespace::Net, RpcNamespace::Web3]
        .into_iter()
        .collect()
}

impl BscNodeConfig {
    /// Default configuration for an in-memory test/devnet node bound to ephemeral loopback ports.
    pub fn in_memory_dev(chain_spec: Arc<BscChainSpec>, signer: Option<MinerSigner>) -> Self {
        let etherbase = signer.as_ref().map(|s| s.address());
        let gas_limit = chain_spec.genesis.gas_limit;
        let default_ns = default_public_rpc_namespaces();
        Self {
            chain_spec,
            datadir: PathBuf::new(),
            in_memory: true,
            syncmode: SyncMode::Full,
            http_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            ws_addr: None,
            authrpc_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            jwt_secret: Bytes::from_static(&[0x42; 32]),
            p2p_enabled: false,
            p2p_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            p2p_port: DEFAULT_BSC_P2P_PORT,
            discovery_port: DEFAULT_BSC_P2P_PORT,
            target_peers: 50,
            bootnodes: Vec::new(),
            discv4_enabled: true,
            discv5_enabled: false,
            mining_enabled: signer.is_some(),
            etherbase,
            miner_signer: signer,
            extra_data: Bytes::from_static(b"ethrex-bsc"),
            min_gas_price: U256::zero(),
            target_gas_limit: gas_limit,
            bls_signer: None,
            evn: Arc::new(EvnConfig::default()),
            http_api: default_ns.clone(),
            ws_api: default_ns,
            http_vhosts: vec!["localhost".to_string()],
            http_cors_domains: Vec::new(),
            ws_origins: Vec::new(),
            http_prefix: String::new(),
            ws_prefix: String::new(),
            rpc_evm_timeout: DEFAULT_RPC_EVM_TIMEOUT,
            rpc_tx_fee_cap: DEFAULT_RPC_TX_FEE_CAP,
            rpc_allow_unprotected_txs: false,
            rpc_gas_cap: DEFAULT_RPC_GAS_CAP,
            rpc_range_limit: 5_000,
            rpc_log_query_limit: 0,
            batch_request_limit: 1_000,
            batch_response_max_size: DEFAULT_BATCH_RESPONSE_MAX_SIZE,
            rpc_tx_sync_default_timeout: DEFAULT_RPC_TX_SYNC_TIMEOUT,
            rpc_tx_sync_max_timeout: DEFAULT_RPC_TX_SYNC_MAX_TIMEOUT,
            diff_block: false,
            identity: String::new(),
        }
    }
}

/// Handle to a running or initialized `ethrex-bsc` node instance.
pub struct BscNodeHandle {
    pub ctx: BscNodeContext,
    pub peers: Arc<BscPeerRegistry>,
    pub importer: BscBlockImporter,
    pub miner: Option<BscMiner>,
    pub http_local_addr: Option<SocketAddr>,
    pub ws_local_addr: Option<SocketAddr>,
    pub authrpc_local_addr: Option<SocketAddr>,
    pub cancel_token: CancellationToken,
    pub tracker: TaskTracker,
}

impl BscNodeHandle {
    /// Initializes storage, Parlia snapshot provider, `BscBlockExecutor`, `Blockchain`, and
    /// `BscBlockImporter` without binding TCP ports (ideal for fast unit/E2E block-import tests
    /// as well as full node startup).
    pub async fn init_core(cfg: &BscNodeConfig) -> eyre::Result<Self> {
        let engine_type = if cfg.in_memory {
            EngineType::InMemory
        } else {
            #[cfg(feature = "rocksdb")]
            {
                EngineType::RocksDB
            }
            #[cfg(not(feature = "rocksdb"))]
            {
                EngineType::InMemory
            }
        };

        if !cfg.in_memory {
            fs::create_dir_all(&cfg.datadir)?;
        }
        let datadir_str = if cfg.in_memory {
            ""
        } else {
            cfg.datadir
                .to_str()
                .ok_or_else(|| eyre::eyre!("non-UTF8 datadir path"))?
        };

        #[cfg(feature = "rocksdb")]
        if !cfg.in_memory {
            ethrex_storage::set_rocksdb_state_zstd_compression(true);
            // Disable secondary 8.9B-slot FlatKeyValue table duplication by default on BSC so a
            // full Mainnet node stays under ~900 GiB (can be opted into via ETHREX_FLATKEYVALUE=1).
            ethrex_storage::set_flatkeyvalue_disabled(true);
        }

        let mut store = Store::new(datadir_str, engine_type)?;
        cfg.chain_spec.init_store(&mut store).await?;

        let snapshot_provider =
            Arc::new(DbSnapshotProvider::new(store.clone(), cfg.chain_spec.clone(), 2048));
        // Sync Store safe/finalized pointers at startup so `safe`/`finalized` tags resolve immediately.
        if let Ok(latest_num) = store.get_latest_block_number()
            && let Ok(Some(head_hdr)) = store.get_block_header(latest_num)
        {
            let head_hash = head_hdr.hash();
            let snap = snapshot_provider.snapshot(head_hash).ok().flatten();
            let safe_hash = snap
                .as_ref()
                .filter(|s| !s.vote_data.target_hash.is_zero())
                .map(|s| s.vote_data.target_hash)
                .unwrap_or_else(|| cfg.chain_spec.genesis_hash());
            let finalized_hash = snap
                .as_ref()
                .filter(|s| !s.vote_data.source_hash.is_zero())
                .map(|s| s.vote_data.source_hash)
                .unwrap_or_else(|| cfg.chain_spec.genesis_hash());
            if store
                .get_finalized_block_number()
                .await
                .ok()
                .flatten()
                .is_none()
            {
                let _ = ethrex_blockchain::fork_choice::apply_fork_choice(
                    &store,
                    head_hash,
                    safe_hash,
                    finalized_hash,
                    None,
                )
                .await;
            }
        }

        let header_verifier = Arc::new(HeaderVerifier::new(Parlia::new(cfg.chain_spec.clone())));
        let executor = Arc::new(BscBlockExecutor::new(
            cfg.chain_spec.clone(),
            header_verifier.clone(),
            snapshot_provider.clone(),
            store.clone(),
        ));
        let chain_ext = Arc::new(BscChainExtension::new(executor.clone()));

        let bc_opts = BlockchainOptions {
            chain_extension: Some(chain_ext),
            r#type: BlockchainType::L1,
            max_blobs_per_block: Some(6),
            ..BlockchainOptions::default()
        };
        let blockchain = Arc::new(Blockchain::new(store.clone(), bc_opts));

        let etherbase = cfg
            .etherbase
            .or_else(|| cfg.miner_signer.as_ref().map(|s| s.address()));
        let mining = Arc::new(MiningControl::new(
            cfg.mining_enabled,
            etherbase,
            cfg.extra_data.clone(),
            cfg.min_gas_price,
            cfg.target_gas_limit,
        ));
        let vote_pool = Arc::new(VotePool::new());

        let mut ctx = BscNodeContext::new(
            cfg.chain_spec.clone(),
            store,
            blockchain,
            snapshot_provider,
            header_verifier,
            executor,
            vote_pool,
            cfg.bls_signer.clone(),
            mining,
            cfg.evn.clone(),
        );
        ctx.diff_block = cfg.diff_block;

        let cancel_token = CancellationToken::new();
        let tracker = TaskTracker::new();
        let peers = Arc::new(BscPeerRegistry::new());
        let importer = BscBlockImporter::spawn(ctx.clone(), peers.clone(), cancel_token.clone());
        let miner = cfg
            .miner_signer
            .clone()
            .map(|signer| BscMiner::new(ctx.clone(), signer, importer.clone()));

        Ok(Self {
            ctx,
            peers,
            importer,
            miner,
            http_local_addr: None,
            ws_local_addr: None,
            authrpc_local_addr: None,
            cancel_token,
            tracker,
        })
    }

    /// Starts JSON-RPC (HTTP + optional WS + AuthRPC), optional RLPx P2P (`eth/68` + `bsc/1` + `bsc/2`),
    /// and optional background PoSA mining loop.
    pub async fn start_services(&mut self, cfg: &BscNodeConfig) -> eyre::Result<()> {
        {
            use crate::consensus::parlia::snapshot::block_interval_ms;
            use crate::hardforks::BscHardforks;
            let now_ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let spec = &self.ctx.chain_spec;
            let est_num = match self.ctx.store.get_latest_block_number().unwrap_or(0) {
                0 => u64::MAX / 2,
                n => n,
            };
            let interval_ms = block_interval_ms(
                spec.is_lorentz_active_at_timestamp(est_num, now_ts),
                spec.is_maxwell_active_at_timestamp(est_num, now_ts),
                spec.is_fermi_active_at_timestamp(est_num, now_ts),
            );
            ethrex_p2p::snap::constants::set_snap_block_time_ms(interval_ms);
        }

        let p2p_signer = load_or_create_node_key(&cfg.datadir, cfg.in_memory)?;
        let pubkey = public_key_from_signing_key(&p2p_signer);
        let announce_ip = if cfg.p2p_addr.is_unspecified() {
            local_ip_address::local_ip().unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
        } else {
            cfg.p2p_addr
        };
        let local_node = Node::new(announce_ip, cfg.discovery_port, cfg.p2p_port, pubkey);
        let seq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            .max(1);
        let record = NodeRecord::from_node(&local_node, seq, &p2p_signer)
            .map_err(|e| eyre::eyre!("failed to sign local ENR record: {e:?}"))?;
        let shared_local_node = SharedLocalNode::new(LocalNode {
            node: local_node.clone(),
            record,
        });

        let network_config = NetworkConfig {
            bind_addr: cfg.p2p_addr,
            tcp_port: cfg.p2p_port,
            udp_port: cfg.discovery_port,
        };
        let client_ver_str = format!(
            "ethrex-bsc/v{}-{}/{}",
            env!("CARGO_PKG_VERSION"),
            env!("ETHREX_BSC_GIT_SHA"),
            std::env::consts::ARCH,
        );

        let peer_table = PeerTableServer::spawn(
            local_node.node_id(),
            cfg.target_peers,
            self.ctx.store.clone(),
        );
        let p2p_context = P2PContext::new(
            local_node,
            network_config,
            self.tracker.clone(),
            p2p_signer,
            peer_table.clone(),
            self.ctx.store.clone(),
            self.ctx.blockchain.clone(),
            client_ver_str,
            None,
            1_000,
            2_000.0,
        )?;

        let hooks = Arc::new(BscP2PHooks::new(
            self.ctx.clone(),
            self.peers.clone(),
            self.importer.clone(),
        ));
        *p2p_context.chain_hooks.write().unwrap() = Some(hooks);

        let initiator = RLPxInitiator::spawn(p2p_context.clone());
        let bootnode_initiator = initiator.clone();
        let peer_handler = PeerHandler::new(peer_table.clone(), initiator);

        let backfill_config = BackfillConfig {
            mode: HistoryChain::Off,
            tx_index_horizon: 0,
        };
        let latest_block_on_disk = self.ctx.store.get_latest_block_number().unwrap_or(0);
        let has_snap_checkpoint = self
            .ctx
            .store
            .get_header_download_checkpoint()
            .await
            .ok()
            .flatten()
            .is_some();
        let effective_syncmode = if cfg.syncmode == ethrex_p2p::sync::SyncMode::Snap
            && latest_block_on_disk > 0
            && !has_snap_checkpoint
            && !self.ctx.store.is_snap_sync_active()
        {
            tracing::info!(
                "[bsc_node] database already synced at block={latest_block_on_disk}; auto-switching SyncManager from snap to full"
            );
            ethrex_p2p::sync::SyncMode::Full
        } else {
            cfg.syncmode.clone()
        };
        let syncer = SyncManager::new(
            peer_handler.clone(),
            &effective_syncmode,
            self.cancel_token.clone(),
            self.ctx.blockchain.clone(),
            self.ctx.store.clone(),
            cfg.datadir.clone(),
            backfill_config,
            self.tracker.clone(),
        )
        .await;

        let ws_mgr = cfg
            .ws_addr
            .map(|_| ethrex_rpc::SubscriptionManager::spawn(self.ctx.store.clone()));
        let ws_cfg = cfg.ws_addr.zip(ws_mgr.clone()).map(|(addr, subscription_manager)| {
            WebSocketConfig {
                addr,
                subscription_manager,
            }
        });

        let allowed_namespaces = cfg.http_api.clone();
        let security = PublicRpcSecurityConfig {
            http_vhosts: cfg.http_vhosts.clone(),
            http_cors_domains: cfg.http_cors_domains.clone(),
            ws_origins: cfg.ws_origins.clone(),
            http_prefix: cfg.http_prefix.clone(),
            ws_prefix: cfg.ws_prefix.clone(),
            http_body_limit: DEFAULT_HTTP_BODY_LIMIT,
            ws_message_size_limit: WS_MAX_MESSAGE_SIZE,
            batch_request_limit: cfg.batch_request_limit,
            batch_response_max_size: cfg.batch_response_max_size,
            http_write_timeout: DEFAULT_HTTP_WRITE_TIMEOUT,
            strict_http_validation: true,
            ws_allowed_namespaces: Some(cfg.ws_api.clone()),
            rpc_evm_timeout: cfg.rpc_evm_timeout,
            rpc_tx_fee_cap: cfg.rpc_tx_fee_cap,
            rpc_allow_unprotected_txs: cfg.rpc_allow_unprotected_txs,
            rpc_tx_sync_default_timeout: cfg.rpc_tx_sync_default_timeout,
            rpc_tx_sync_max_timeout: cfg.rpc_tx_sync_max_timeout,
            rpc_log_query_limit: cfg.rpc_log_query_limit,
        };
        let log_query_limits = LogQueryLimits::new(
            cfg.rpc_range_limit,
            ethrex_rpc::DEFAULT_MAX_LOGS_PER_RESPONSE,
            ethrex_rpc::DEFAULT_MAX_LOG_QUERY_WORK,
            ethrex_rpc::DEFAULT_LOG_QUERY_WORK_BUDGET,
        );

        let client_name = if cfg.identity.trim().is_empty() {
            "ethrex-bsc".to_string()
        } else {
            format!("ethrex-bsc/{}", cfg.identity.trim())
        };
        let client_version = ClientVersion::new(
            client_name,
            env!("CARGO_PKG_VERSION").to_string(),
            "bsc".to_string(),
            env!("ETHREX_BSC_GIT_SHA").to_string(),
            format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS),
            env!("ETHREX_BSC_RUSTC_VERSION").to_string(),
        );

        let rpc_handler = Arc::new(BscRpcHandler::new(self.ctx.clone()));
        let bound_rpc = bind_api_with_security(
            self.cancel_token.clone(),
            cfg.http_addr,
            ws_cfg,
            cfg.authrpc_addr,
            self.ctx.store.clone(),
            self.ctx.blockchain.clone(),
            cfg.jwt_secret.clone(),
            shared_local_node.clone(),
            syncer,
            peer_handler.clone(),
            client_version,
            None,
            cfg.target_gas_limit,
            cfg.rpc_gas_cap,
            String::from_utf8_lossy(&cfg.extra_data).into_owned(),
            allowed_namespaces,
            log_query_limits,
            128 * 1024 * 1024,
            Default::default(),
            None,
            Some(rpc_handler),
            security,
        )
        .await?;

        if let Some(shared_syncer) = bound_rpc.syncmanager() {
            self.importer
                .attach_p2p_sync(shared_syncer, peer_handler);
        }

        let http_local_addr = bound_rpc.http_local_addr()?;
        self.http_local_addr = Some(http_local_addr);
        self.ws_local_addr = if cfg.ws_addr == Some(cfg.http_addr) {
            Some(http_local_addr)
        } else {
            bound_rpc.ws_local_addr().transpose()?
        };
        self.authrpc_local_addr = Some(bound_rpc.authrpc_local_addr()?);

        if let Some(sub_mgr) = ws_mgr {
            use ethrex_rpc::SubscriptionManagerProtocol as _;
            // Forward canonical heads from BscEventBus (P2P import + local miner) and
            // SyncManager store notifications.
            let mut heads_rx = self.ctx.events.new_heads.subscribe();
            let mut finalized_rx = self.ctx.events.finalized_headers.subscribe();
            let mut receipts_rx = self.ctx.events.block_receipts.subscribe();
            let mut votes_rx = self.ctx.vote_pool.subscribe_new_votes();
            let mut sync_rx = self.ctx.store.sync_status_changes();
            let store_for_ws = self.ctx.store.clone();
            let cancel = self.cancel_token.clone();
            self.tracker.spawn(async move {
                let mut last_head = store_for_ws
                    .get_latest_block_number()
                    .ok()
                    .and_then(|n| store_for_ws.get_block_header(n).ok().flatten())
                    .map(|h| h.hash());
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        Ok(header) = heads_rx.recv() => {
                            let h = header.hash();
                            if last_head != Some(h) {
                                last_head = Some(h);
                                let _ = sub_mgr.new_head(header);
                            }
                        }
                        Ok(fin_header) = finalized_rx.recv() => {
                            let _ = sub_mgr.new_finalized_header(fin_header);
                        }
                        Ok(receipts) = receipts_rx.recv() => {
                            let _ = sub_mgr.new_block_receipts(receipts);
                        }
                        Ok(vote) = votes_rx.recv() => {
                            let _ = sub_mgr.new_vote(vote.to_go_bsc_json().to_string());
                        }
                        Ok(()) = sync_rx.changed() => {
                            if let Ok(n) = store_for_ws.get_latest_block_number()
                                && let Ok(Some(header)) = store_for_ws.get_block_header(n)
                            {
                                let h = header.hash();
                                if last_head != Some(h) {
                                    last_head = Some(h);
                                    let _ = sub_mgr.new_head(header);
                                }
                            }
                        }
                    }
                }
            });
        }

        self.tracker.spawn(async move {
            let _ = bound_rpc.serve().await;
        });

        if cfg.p2p_enabled {
            let mut bootnodes = cfg.bootnodes.clone();
            if bootnodes.is_empty() {
                bootnodes = cfg.chain_spec.bootnodes();
            }
            let direct_seeds = bootnodes.clone();
            let disc_cfg = DiscoveryConfig {
                discv4_enabled: cfg.discv4_enabled,
                discv5_enabled: cfg.discv5_enabled,
                nat_extip_set: false,
            };
            ethrex_p2p::start_network(p2p_context, bootnodes, disc_cfg, shared_local_node).await?;

            // Proactively dial configured bootnodes over TCP RLPx immediately at startup, keep
            // loopback / private-LAN static peers permanently connected, and replenish public
            // bootnodes whenever peer count drops below half of `target_peers`.
            if !direct_seeds.is_empty() {
                for seed in &direct_seeds {
                    let _ = bootnode_initiator.initiate(seed.clone());
                }
                let peers_reg = self.peers.clone();
                let dialer = bootnode_initiator;
                let cancel = self.cancel_token.clone();
                let replenish_threshold = (cfg.target_peers / 2).max(20);
                self.tracker.spawn(async move {
                    let mut ticker = tokio::time::interval(std::time::Duration::from_secs(10));
                    ticker.tick().await;
                    loop {
                        tokio::select! {
                            _ = cancel.cancelled() => break,
                            _ = ticker.tick() => {
                                let low_peers = peers_reg.peer_count() < replenish_threshold;
                                for seed in &direct_seeds {
                                    let is_local_or_lan = evn_is_local_or_private_ip(seed.ip);
                                    if (is_local_or_lan || low_peers)
                                        && !peers_reg.is_peer_connected(&seed.node_id())
                                    {
                                        tracing::debug!(
                                            "[bsc_p2p] redialing seed node_id={:?} ip={} local_or_lan={is_local_or_lan}",
                                            seed.node_id(),
                                            seed.ip
                                        );
                                        let _ = dialer.initiate(seed.clone());
                                    }
                                }
                            }
                        }
                    }
                });
            }
        }

        if cfg.mining_enabled
            && let Some(miner) = &self.miner
        {
            miner.clone().spawn(self.cancel_token.clone());
        }

        Ok(())
    }

    pub async fn shutdown(self) {
        self.cancel_token.cancel();
        self.tracker.close();
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            self.tracker.wait(),
        )
        .await;
    }
}

fn load_or_create_node_key(datadir: &Path, in_memory: bool) -> eyre::Result<SecretKey> {
    if in_memory {
        return Ok(SecretKey::new(&mut OsRng));
    }
    let key_path = datadir.join("node.key");
    if key_path.exists() {
        let raw = fs::read(&key_path)?;
        return SecretKey::from_slice(&raw)
            .map_err(|e| eyre::eyre!("invalid node.key at {}: {e}", key_path.display()));
    }
    let sk = SecretKey::new(&mut OsRng);
    fs::write(&key_path, sk.secret_bytes())?;
    Ok(sk)
}

#[allow(dead_code)]
fn _assert_h256_import() -> H256 {
    H256::zero()
}

#[cfg(all(test, feature = "rocksdb"))]
mod tests {
    use super::*;

    #[test]
    fn test_rocksdb_zstd_state_compression_opens_cleanly() {
        let dir = tempfile::tempdir().expect("tempdir");
        ethrex_storage::set_rocksdb_state_zstd_compression(true);
        let _store = Store::new(dir.path().to_str().unwrap(), EngineType::RocksDB)
            .expect("RocksDB must link and open with Zstd state compression");
        let opts_file = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .find(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("OPTIONS-"))
            })
            .expect("OPTIONS file");
        let content = std::fs::read_to_string(opts_file).unwrap();
        assert!(
            content.contains("compression=kZSTD"),
            "expected compression=kZSTD in OPTIONS"
        );
    }
}
