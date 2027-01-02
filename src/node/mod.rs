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
    time::{SystemTime, UNIX_EPOCH},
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
    ClientVersion, LogQueryLimits, RpcNamespace, WebSocketConfig, bind_api_with_custom_handler,
};
use ethrex_storage::{DB_COMMIT_THRESHOLD, EngineType, Store, V2StartupReconcileOutcome};
use rand::rngs::OsRng;
use secp256k1::SecretKey;
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use crate::{
    chainspec::BscChainSpec,
    consensus::parlia::{BlsSigner, DbSnapshotProvider, HeaderVerifier, Parlia, VotePool},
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
}

impl BscNodeConfig {
    /// Default configuration for an in-memory test/devnet node bound to ephemeral loopback ports.
    pub fn in_memory_dev(chain_spec: Arc<BscChainSpec>, signer: Option<MinerSigner>) -> Self {
        let etherbase = signer.as_ref().map(|s| s.address());
        let gas_limit = chain_spec.genesis.gas_limit;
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
    pub authrpc_local_addr: Option<SocketAddr>,
    pub cancel_token: CancellationToken,
    pub tracker: TaskTracker,
}

impl BscNodeHandle {
    /// Initializes storage, Parlia snapshot provider, `BscBlockExecutor`, `Blockchain`, and
    /// `BscBlockImporter` without binding TCP ports (ideal for fast unit/E2E block-import tests
    /// as well as full node startup).
    pub async fn init_core(cfg: &BscNodeConfig) -> eyre::Result<Self> {
        let _ = ethrex_common::fd_limit::raise_fd_limit();

        let engine_type = if cfg.in_memory {
            EngineType::InMemory
        } else {
            #[cfg(feature = "ethrexdb")]
            {
                EngineType::EthrexDbPureRust
            }
            #[cfg(not(feature = "ethrexdb"))]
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

        let mut store = Store::new(datadir_str, engine_type)?;
        cfg.chain_spec.init_store(&mut store).await?;

        let snapshot_provider =
            Arc::new(DbSnapshotProvider::new(store.clone(), cfg.chain_spec.clone(), 2048));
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
        let blockchain = Blockchain::new(store.clone(), bc_opts);
        blockchain.preinitialize_merkle_pool();
        let blockchain = Arc::new(blockchain);

        if !cfg.in_memory {
            regenerate_head_state_on_startup(&store, &blockchain).await?;
        }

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
        let vote_pool = Arc::new(VotePool::new());

        let ctx = BscNodeContext::new(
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

        let ws_cfg = cfg.ws_addr.map(|addr| WebSocketConfig {
            addr,
            subscription_manager: ethrex_rpc::SubscriptionManager::spawn(self.ctx.store.clone()),
        });

        let allowed_namespaces: HashSet<RpcNamespace> = [
            RpcNamespace::Eth,
            RpcNamespace::Net,
            RpcNamespace::Web3,
            RpcNamespace::Mempool,
            RpcNamespace::Admin,
            RpcNamespace::Debug,
        ]
        .into_iter()
        .collect();

        let client_version = ClientVersion::new(
            "ethrex-bsc".to_string(),
            env!("CARGO_PKG_VERSION").to_string(),
            "bsc".to_string(),
            env!("ETHREX_BSC_GIT_SHA").to_string(),
            format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS),
            "nightly".to_string(),
        );

        let rpc_handler = Arc::new(BscRpcHandler::new(self.ctx.clone()));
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
            peer_handler.clone(),
            client_version,
            None,
            cfg.target_gas_limit,
            50_000_000,
            String::from_utf8_lossy(&cfg.extra_data).into_owned(),
            allowed_namespaces,
            LogQueryLimits::default(),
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

        self.http_local_addr = Some(bound_rpc.http_local_addr()?);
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
            miner.clone().spawn(self.cancel_token.clone());
        }

        Ok(())
    }

    pub async fn shutdown(self) {
        self.cancel_token.cancel();
        self.tracker.close();
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            self.tracker.wait(),
        )
        .await;
        let _ = self.ctx.store.shutdown().await;
    }
}

/// Reconciles `EthrexDB` durable state with `chain_history/` on startup and locally replays any
/// canonical blocks within the unsealed rollback window so the node wakes up immediately ready
/// to extend the canonical head (ported from upstream `ethrex` `regenerate_head_state`).
async fn regenerate_head_state_on_startup(
    store: &Store,
    blockchain: &Arc<Blockchain>,
) -> eyre::Result<()> {
    if store.is_snap_recovery_in_progress()? {
        tracing::warn!(
            "[bsc_node] interrupted Snap state recovery detected; deferring state regeneration to SnapSync"
        );
        return Ok(());
    }

    if store.is_inline_merkle_v2() {
        let t0 = std::time::Instant::now();
        match store.reconcile_v2_head_on_startup(false)? {
            V2StartupReconcileOutcome::InSync {
                block_number,
                block_hash,
            } => {
                tracing::info!(
                    "[bsc_node] EthrexDB startup head in sync at block={block_number} hash={block_hash:?} ({}ms)",
                    t0.elapsed().as_millis()
                );
                return Ok(());
            }
            V2StartupReconcileOutcome::Rewound {
                from_latest,
                to_number,
                to_hash,
            } => {
                tracing::warn!(
                    "[bsc_node] EthrexDB startup rewound chain_history from={from_latest} to={to_number} hash={to_hash:?}"
                );
                return Ok(());
            }
            V2StartupReconcileOutcome::ReplayableLag {
                durable_number,
                rocks_latest,
            } => {
                tracing::info!(
                    "[bsc_node] EthrexDB durable_head={durable_number} lags canonical_head={rocks_latest}; replaying {} blocks locally",
                    rocks_latest.saturating_sub(durable_number)
                );
            }
            V2StartupReconcileOutcome::NotApplicable => {}
        }
    }

    let head_block_number = store.get_latest_block_number()?;
    if head_block_number == 0 {
        return Ok(());
    }
    let Some(mut cur_hdr) = store.get_block_header(head_block_number)? else {
        return Ok(());
    };
    while !store.has_block_state(&cur_hdr)? {
        if cur_hdr.number == 0 {
            return Err(eyre::eyre!(
                "unknown genesis state in DB; run `ethrex-bsc removedb` and resync"
            ));
        }
        let parent_num = cur_hdr.number - 1;
        cur_hdr = store
            .get_block_header(parent_num)?
            .ok_or_else(|| eyre::eyre!("missing parent header #{parent_num} during state replay"))?;
    }

    let last_state_number = cur_hdr.number;
    if last_state_number == head_block_number {
        return Ok(());
    }

    let v2_max_unsealed = if store.is_inline_merkle_v2() {
        store
            .inline_merkle_v2_rollback_window()
            .saturating_sub(1)
            .max(1)
    } else {
        usize::MAX
    };

    for i in (last_state_number + 1)..=head_block_number {
        if store.is_inline_merkle_v2() && store.inline_merkle_v2_unsealed_depth() >= v2_max_unsealed
        {
            let prev_num = i.saturating_sub(1);
            let keep_unsealed = store
                .inline_merkle_v2_fcu_checkpoint_lag()
                .min(v2_max_unsealed.saturating_sub(1) as u64);
            let floor = store.inline_merkle_v2_rollback_floor().unwrap_or(0);
            let candidate_num = prev_num.saturating_sub(keep_unsealed);
            let ckpt_num = if candidate_num > floor {
                candidate_num
            } else {
                prev_num
            };
            let ckpt_hash = store
                .get_canonical_block_hash_sync(ckpt_num)?
                .ok_or_else(|| eyre::eyre!("missing canonical hash for #{ckpt_num}"))?;
            store.checkpoint_inline_merkle_v2_through(ckpt_hash)?;
        }

        let mut block = store
            .get_block_by_number(i)
            .await?
            .ok_or_else(|| eyre::eyre!("missing canonical block #{i} during startup replay"))?;
        ethrex_common::types::normalize_legacy_withdrawals(&block.header, &mut block.body);

        let bc = blockchain.clone();
        let res = tokio::task::spawn_blocking(move || {
            bc.add_block_pipeline_bounded(block, None, DB_COMMIT_THRESHOLD)
        })
        .await
        .map_err(|e| eyre::eyre!("startup replay join error at #{i}: {e}"))?;

        if let Err(err) = res {
            if store.is_inline_merkle_v2() {
                tracing::warn!(
                    "[bsc_node] EthrexDB startup replay failed at block={i} ({err}); rewinding to durable checkpoint"
                );
                store.reconcile_v2_head_on_startup(true)?;
                store.check_writes_determinate()?;
                return Ok(());
            }
            return Err(err.into());
        }
    }

    tracing::info!(
        "[bsc_node] regenerated head state from #{last_state_number} to #{head_block_number}"
    );
    Ok(())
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

#[cfg(all(test, feature = "ethrexdb"))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_ethrexdb_pure_rust_opens_and_persists_cleanly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let spec = crate::chainspec::bsc::bsc_mainnet();
        {
            let mut store = Store::new(dir.path(), EngineType::EthrexDbPureRust)
                .expect("EthrexDbPureRust must open cleanly");
            spec.init_store(&mut store)
                .await
                .expect("BSC Mainnet genesis must initialize in EthrexDbPureRust");
            assert_eq!(store.get_latest_block_number().unwrap(), 0);
        }
        assert!(
            dir.path().join(ethrex_storage::CHAIN_HISTORY_SUBDIR).is_dir(),
            "expected pure-Rust chain_history/ directory"
        );
        let reopened = Store::new(dir.path(), EngineType::EthrexDbPureRust)
            .expect("EthrexDbPureRust must reopen cleanly");
        assert_eq!(reopened.get_latest_block_number().unwrap(), 0);
    }
}
