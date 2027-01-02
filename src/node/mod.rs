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
    ClientVersion, DEFAULT_HTTP_API, DEFAULT_LOG_QUERY_WORK_BUDGET, DEFAULT_MAX_LOG_QUERY_WORK,
    LogQueryLimits, RpcNamespace, SubscriptionManagerProtocol, WebSocketConfig,
    bind_api_with_custom_handler,
};
use ethrex_storage::{EngineType, Store};
use rand::rngs::OsRng;
use secp256k1::SecretKey;
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use crate::{
    chainspec::BscChainSpec,
    consensus::parlia::{BlsSigner, DbSnapshotProvider, HeaderVerifier, Parlia, VotePool},
    evm::{BscBlockExecutor, BscChainExtension, executor::DEFAULT_RPC_TX_FEE_CAP_WEI},
    rpc::{BscRpcHandler, gpo::BscGpoConfig},
    shared::{BscNodeContext, EvnConfig, HeadNotifierSlot, MiningControl},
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
    pub http_api: HashSet<RpcNamespace>,
    pub http_cors_domains: Option<Vec<String>>,
    pub ws_addr: Option<SocketAddr>,
    pub ws_api: HashSet<RpcNamespace>,
    pub ws_origins: Option<Vec<String>>,
    pub authrpc_addr: SocketAddr,
    pub jwt_secret: Bytes,
    pub rpc_gas_cap: u64,
    pub rpc_evm_timeout: Duration,
    pub rpc_tx_sync_default_timeout: Duration,
    pub rpc_tx_sync_max_timeout: Duration,
    pub diff_block_retention: Option<u64>,
    pub rpc_tx_fee_cap_wei: Option<U256>,
    pub rpc_allow_unprotected_txs: bool,
    pub rpc_max_blocks_per_filter: u64,
    pub rpc_max_logs_per_response: u64,
    pub txpool_price_limit: u64,
    pub gpo: BscGpoConfig,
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
}

impl BscNodeConfig {
    /// Safe public-facing RPC namespace set (`eth`, `net`, `web3`), matching `go-bsc` defaults.
    pub fn default_public_rpc_api() -> HashSet<RpcNamespace> {
        DEFAULT_HTTP_API.iter().copied().collect()
    }

    /// Default configuration for an in-memory test/devnet node bound to ephemeral loopback ports.
    pub fn in_memory_dev(chain_spec: Arc<BscChainSpec>, signer: Option<MinerSigner>) -> Self {
        let etherbase = signer.as_ref().map(|s| s.address());
        let gas_limit = chain_spec.genesis.gas_limit;
        let dev_api: HashSet<RpcNamespace> = [
            RpcNamespace::Eth,
            RpcNamespace::Net,
            RpcNamespace::Web3,
            RpcNamespace::Mempool,
            RpcNamespace::Admin,
            RpcNamespace::Debug,
            RpcNamespace::Parlia,
            RpcNamespace::Miner,
        ]
        .into_iter()
        .collect();
        Self {
            chain_spec,
            datadir: PathBuf::new(),
            in_memory: true,
            syncmode: SyncMode::Full,
            http_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            http_api: dev_api.clone(),
            http_cors_domains: Some(Vec::new()),
            ws_addr: None,
            ws_api: dev_api,
            ws_origins: Some(Vec::new()),
            authrpc_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            jwt_secret: {
                use rand::RngCore;
                let mut key = [0u8; 32];
                rand::rngs::OsRng.fill_bytes(&mut key);
                Bytes::from(key.to_vec())
            },
            rpc_gas_cap: 50_000_000,
            rpc_evm_timeout: Duration::from_secs(5),
            rpc_tx_sync_default_timeout: Duration::from_secs(5),
            rpc_tx_sync_max_timeout: Duration::from_secs(10),
            diff_block_retention: None,
            rpc_tx_fee_cap_wei: Some(U256::from(DEFAULT_RPC_TX_FEE_CAP_WEI)),
            rpc_allow_unprotected_txs: false,
            rpc_max_blocks_per_filter: 5_000,
            rpc_max_logs_per_response: 20_000,
            txpool_price_limit: 0,
            gpo: BscGpoConfig::default(),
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
    pub p2p_context: Option<P2PContext>,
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
        let header_verifier = Arc::new(HeaderVerifier::new(Parlia::new(cfg.chain_spec.clone())));
        let cancel_token = CancellationToken::new();
        let tracker = TaskTracker::new();
        let diff_manager = match cfg.diff_block_retention.filter(|&n| n > 0) {
            Some(retention) => {
                tracing::info!(
                    "[bsc_node] --diffblock enabled: retaining per-block account diff index for {retention} blocks"
                );
                crate::evm::BscDiffManager::spawn_tracked(
                    store.clone(),
                    retention,
                    cancel_token.clone(),
                    &tracker,
                )
            }
            None => crate::evm::BscDiffManager::disabled(),
        };
        let executor = Arc::new(BscBlockExecutor::with_diff_manager(
            cfg.chain_spec.clone(),
            header_verifier.clone(),
            snapshot_provider.clone(),
            store.clone(),
            diff_manager,
        ));
        let head_notifier = HeadNotifierSlot::default();
        let vote_pool = Arc::new(VotePool::new());
        let events = Arc::new(crate::shared::BscEventHub::new());
        let init_head_num = store.get_latest_block_number().unwrap_or(0);
        let init_head_hash = store
            .get_canonical_block_hash_sync(init_head_num)
            .ok()
            .flatten()
            .unwrap_or_else(|| cfg.chain_spec.genesis_hash());
        let init_finalized = store
            .get_finalized_block_number_sync()
            .ok()
            .flatten()
            .unwrap_or(0);
        events.seed_initial_head(init_head_hash, init_finalized);
        vote_pool.set_vote_notifier(events.vote_sender());

        let chain_ext = Arc::new(
            BscChainExtension::with_rpc_policy_and_notifier(
                executor.clone(),
                cfg.rpc_tx_fee_cap_wei,
                cfg.rpc_allow_unprotected_txs,
                head_notifier.clone(),
            )
            .with_event_hub(events.clone(), vote_pool.clone()),
        );

        let bc_opts = BlockchainOptions {
            chain_extension: Some(chain_ext),
            r#type: BlockchainType::L1,
            max_blobs_per_block: Some(6),
            min_tip_wei: cfg.txpool_price_limit,
            ..BlockchainOptions::default()
        };
        let blockchain = Arc::new(Blockchain::new(store.clone(), bc_opts));

        let etherbase = cfg
            .etherbase
            .or_else(|| cfg.miner_signer.as_ref().map(|s| s.address()))
            .unwrap_or_default();
        let mining = Arc::new(MiningControl::new(
            cfg.mining_enabled,
            etherbase,
            cfg.extra_data.clone(),
            cfg.min_gas_price,
            cfg.target_gas_limit,
        ));

        let mut ctx = BscNodeContext::new_with_head_notifier(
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
            head_notifier,
        );
        ctx.events = events;
        ctx.vote_pool.set_vote_notifier(ctx.events.vote_sender());

        let peers = Arc::new(BscPeerRegistry::new());
        let importer =
            BscBlockImporter::spawn_tracked(ctx.clone(), peers.clone(), cancel_token.clone(), &tracker);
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
            p2p_context: None,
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
        let peer_handler = PeerHandler::new(peer_table.clone(), initiator)
            .with_shared_chain_hooks(p2p_context.chain_hooks.clone());
        self.p2p_context = cfg.p2p_enabled.then(|| p2p_context.clone());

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
        let already_synced_db = latest_block_on_disk > 0
            && !has_snap_checkpoint
            && !self.ctx.store.is_snap_sync_active();
        let effective_syncmode =
            if cfg.syncmode == ethrex_p2p::sync::SyncMode::Snap && already_synced_db {
                tracing::info!(
                    "[bsc_node] database already synced at block={latest_block_on_disk}; auto-switching SyncManager from snap to full"
                );
                ethrex_p2p::sync::SyncMode::Full
            } else {
                cfg.syncmode.clone()
            };
        if already_synced_db
            && !self
                .ctx
                .store
                .is_snap_recovery_in_progress()
                .unwrap_or(false)
        {
            let _ = self.ctx.store.recover_interrupted_deep_reorg();
            if let Ok(latest_hdr) = self.ctx.store.try_get_latest_block_header()
                && !self
                    .ctx
                    .store
                    .can_extend_block_state(&latest_hdr)
                    .unwrap_or(true)
            {
                let mut anc_num = latest_block_on_disk;
                for _ in 0..256 {
                    if anc_num == 0 {
                        break;
                    }
                    anc_num -= 1;
                    if let Ok(Some(anc_hdr)) = self.ctx.store.get_block_header(anc_num)
                        && self
                            .ctx
                            .store
                            .can_extend_block_state(&anc_hdr)
                            .unwrap_or(false)
                    {
                        let store_clone = self.ctx.store.clone();
                        let bc_clone = self.ctx.blockchain.clone();
                        let diff_clone = self.ctx.diff_manager.clone();
                        let start = anc_num + 1;
                        let end = latest_block_on_disk;
                        tracing::info!(
                            "[bsc_node] replaying local blocks {start}..={end} to restore extendable head state"
                        );
                        let _ = tokio::task::spawn_blocking(move || {
                            diff_clone.set_paused(true);
                            for n in start..=end {
                                match store_clone.get_block_header(n) {
                                    Ok(Some(hdr)) => match store_clone.get_block_body_by_hash_sync(hdr.hash()) {
                                        Ok(Some(body)) => {
                                            if let Err(err) = bc_clone.add_block_pipeline(
                                                ethrex_common::types::Block::new(hdr, body),
                                                None,
                                            ) {
                                                tracing::warn!(
                                                    block = n,
                                                    "[bsc_node] startup head-state replay failed: {err}"
                                                );
                                                break;
                                            }
                                        }
                                        Ok(None) => {
                                            tracing::warn!(
                                                block = n,
                                                "[bsc_node] startup head-state replay missing body"
                                            );
                                            break;
                                        }
                                        Err(err) => {
                                            tracing::warn!(
                                                block = n,
                                                "[bsc_node] startup head-state replay body read error: {err}"
                                            );
                                            break;
                                        }
                                    },
                                    Ok(None) => {
                                        tracing::warn!(
                                            block = n,
                                            "[bsc_node] startup head-state replay missing header"
                                        );
                                        break;
                                    }
                                    Err(err) => {
                                        tracing::warn!(
                                            block = n,
                                            "[bsc_node] startup head-state replay header read error: {err}"
                                        );
                                        break;
                                    }
                                }
                            }
                            diff_clone.set_paused(false);
                        })
                        .await;
                        break;
                    }
                }
            }
        }
        let head_extendable = self
            .ctx
            .store
            .try_get_latest_block_header()
            .ok()
            .is_some_and(|h| self.ctx.store.can_extend_block_state(&h).unwrap_or(false));
        if !cfg.p2p_enabled || (already_synced_db && head_extendable) {
            self.ctx.blockchain.set_synced();
        }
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

        let ws_cfg = cfg.ws_addr.map(|addr| {
            let sub_mgr = ethrex_rpc::SubscriptionManager::spawn_with_extension(
                self.ctx.store.clone(),
                self.ctx.blockchain.options.chain_extension.clone(),
            );
            let notify_mgr = sub_mgr.clone();
            let (init_ver, init_hdr) = self.ctx.store.canonical_head_snapshot();
            let init_hash = if init_ver > 0 || latest_block_on_disk > 0 {
                Some(init_hdr.hash())
            } else {
                Some(self.ctx.chain_spec.genesis_hash())
            };
            self.ctx.set_head_notifier_with_initial(
                Arc::new(move |hdr| {
                    let _ = notify_mgr.new_head(hdr);
                }),
                init_ver,
                init_hash,
            );
            WebSocketConfig {
                addr,
                subscription_manager: sub_mgr,
            }
        });

        let allowed_namespaces = cfg.http_api.clone();

        let client_version = ClientVersion::new(
            "ethrex-bsc".to_string(),
            env!("CARGO_PKG_VERSION").to_string(),
            "bsc".to_string(),
            env!("ETHREX_BSC_GIT_SHA").to_string(),
            format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS),
            "nightly".to_string(),
        );

        let log_query_limits = LogQueryLimits::new(
            cfg.rpc_max_blocks_per_filter,
            cfg.rpc_max_logs_per_response,
            DEFAULT_MAX_LOG_QUERY_WORK,
            DEFAULT_LOG_QUERY_WORK_BUDGET,
        );

        let rpc_handler = Arc::new(
            BscRpcHandler::with_options(
                self.ctx.clone(),
                cfg.gpo.clone(),
                Some(cfg.ws_api.clone()),
                cfg.http_cors_domains.clone(),
                cfg.rpc_evm_timeout,
            )
            .with_ws_origins(cfg.ws_origins.clone())
            .with_tx_sync_timeouts(
                cfg.rpc_tx_sync_default_timeout,
                cfg.rpc_tx_sync_max_timeout,
            ),
        );
        let bound_rpc = bind_api_with_custom_handler(
            self.cancel_token.clone(),
            cfg.http_addr,
            ws_cfg,
            cfg.authrpc_addr,
            self.ctx.store.clone(),
            self.ctx.blockchain.clone(),
            cfg.jwt_secret.clone(),
            shared_local_node.clone(),
            syncer,
            cfg.p2p_enabled.then_some(peer_handler.clone()),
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
        )
        .await?;

        if let Some(shared_syncer) = bound_rpc.syncmanager() {
            self.importer
                .attach_p2p_sync(shared_syncer, peer_handler);
        }

        let http_bound_addr = bound_rpc.http_local_addr()?;
        self.http_local_addr = Some(http_bound_addr);
        self.ws_local_addr = bound_rpc
            .ws_local_addr()?
            .or_else(|| (cfg.ws_addr == Some(cfg.http_addr)).then_some(http_bound_addr));
        self.authrpc_local_addr = Some(bound_rpc.authrpc_local_addr()?);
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
            let m = miner.clone();
            let cancel = self.cancel_token.clone();
            self.tracker.spawn(async move {
                m.spawn_async(cancel).await;
            });
        }

        Ok(())
    }

    pub async fn shutdown(self) {
        if let Some(p2p_ctx) = &self.p2p_context {
            let _ = p2p_ctx.stop_discovery(std::time::Duration::from_secs(3)).await;
            let _ = p2p_ctx
                .shutdown_snap_serving(std::time::Duration::from_secs(5))
                .await;
        }
        self.cancel_token.cancel();
        self.tracker.close();
        let drained = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            self.tracker.wait(),
        )
        .await
        .is_ok();
        // Drain 100% of committed diff records after block import/sync tasks have exited.
        self.ctx.diff_manager.shutdown().await;
        if drained {
            let _ = self.ctx.store.shutdown().await;
        } else {
            tracing::warn!("[bsc_node] background tasks did not exit within 10s; skipping store.shutdown() to avoid concurrent RocksDB close");
        }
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
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&key_path)?;
        f.write_all(&sk.secret_bytes())?;
    }
    #[cfg(not(unix))]
    {
        fs::write(&key_path, sk.secret_bytes())?;
    }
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
