//! Shared runtime state (`BscNodeContext`, `MiningControl`, `EvnConfig`) wired across BSC P2P,
//! block import, JSON-RPC handlers, and the PoSA miner.

use std::{
    collections::HashSet,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use bytes::Bytes;
use ethereum_types::{Address, H256, U256};
use ethrex_blockchain::Blockchain;
use ethrex_common::types::BlockHeader;
use ethrex_storage::Store;
use parking_lot::RwLock;

use crate::{
    chainspec::BscChainSpec,
    consensus::parlia::{BlsSigner, DbSnapshotProvider, HeaderVerifier, Parlia, VotePool},
    evm::BscBlockExecutor,
};

/// Live mutable configuration for the local PoSA miner, controllable via CLI flags and `miner_*` RPCs.
#[derive(Debug)]
pub struct MiningControl {
    enabled: AtomicBool,
    etherbase: RwLock<Option<Address>>,
    extra_data: RwLock<Bytes>,
    min_gas_price: RwLock<U256>,
    target_gas_limit: RwLock<u64>,
}

impl MiningControl {
    pub fn new(
        enabled: bool,
        etherbase: Option<Address>,
        extra_data: Bytes,
        min_gas_price: U256,
        target_gas_limit: u64,
    ) -> Self {
        Self {
            enabled: AtomicBool::new(enabled),
            etherbase: RwLock::new(etherbase),
            extra_data: RwLock::new(extra_data),
            min_gas_price: RwLock::new(min_gas_price),
            target_gas_limit: RwLock::new(target_gas_limit),
        }
    }

    pub fn is_mining(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    pub fn set_mining(&self, active: bool) {
        self.enabled.store(active, Ordering::Relaxed);
    }

    pub fn etherbase(&self) -> Option<Address> {
        *self.etherbase.read()
    }

    pub fn set_etherbase(&self, addr: Address) {
        *self.etherbase.write() = Some(addr);
    }

    pub fn extra_data(&self) -> Bytes {
        self.extra_data.read().clone()
    }

    pub fn set_extra_data(&self, extra: Bytes) {
        *self.extra_data.write() = extra;
    }

    pub fn min_gas_price(&self) -> U256 {
        *self.min_gas_price.read()
    }

    pub fn set_min_gas_price(&self, price: U256) {
        *self.min_gas_price.write() = price;
    }

    pub fn target_gas_limit(&self) -> u64 {
        *self.target_gas_limit.read()
    }

    pub fn set_target_gas_limit(&self, limit: u64) {
        *self.target_gas_limit.write() = limit;
    }
}

/// Enhanced Validator Network (EVN) configuration controlling `UpgradeStatus` (`0x0b`) and
/// selective peer transaction broadcast.
#[derive(Debug)]
pub struct EvnConfig {
    pub enabled: bool,
    pub disable_peer_tx_broadcast: bool,
    whitelist_node_ids: RwLock<HashSet<H256>>,
}

impl Default for EvnConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            disable_peer_tx_broadcast: false,
            whitelist_node_ids: RwLock::new(HashSet::new()),
        }
    }
}

impl EvnConfig {
    pub fn new(
        enabled: bool,
        disable_peer_tx_broadcast: bool,
        whitelist: impl IntoIterator<Item = H256>,
    ) -> Self {
        Self {
            enabled,
            disable_peer_tx_broadcast,
            whitelist_node_ids: RwLock::new(whitelist.into_iter().collect()),
        }
    }

    pub fn is_whitelisted(&self, peer_id: &H256) -> bool {
        self.whitelist_node_ids.read().contains(peer_id)
    }

    pub fn add_whitelisted_peer(&self, peer_id: H256) {
        self.whitelist_node_ids.write().insert(peer_id);
    }

    pub fn whitelisted_count(&self) -> usize {
        self.whitelist_node_ids.read().len()
    }
}

/// Lightweight broadcast event bus wiring canonical head updates, newly finalized headers,
/// and block receipts from `BscBlockImporter` to WebSocket `SubscriptionManager` and RPC filters.
#[derive(Debug, Clone)]
pub struct BscEventBus {
    pub new_heads: tokio::sync::broadcast::Sender<BlockHeader>,
    pub finalized_headers: tokio::sync::broadcast::Sender<BlockHeader>,
    pub block_receipts: tokio::sync::broadcast::Sender<Vec<(H256, String)>>,
    last_finalized_hash: Arc<RwLock<Option<H256>>>,
}

impl Default for BscEventBus {
    fn default() -> Self {
        let (new_heads, _) = tokio::sync::broadcast::channel(512);
        let (finalized_headers, _) = tokio::sync::broadcast::channel(256);
        let (block_receipts, _) = tokio::sync::broadcast::channel(256);
        Self {
            new_heads,
            finalized_headers,
            block_receipts,
            last_finalized_hash: Arc::new(RwLock::new(None)),
        }
    }
}

impl BscEventBus {
    pub fn emit_head(&self, header: BlockHeader) {
        let _ = self.new_heads.send(header);
    }

    pub fn emit_finalized_if_changed(&self, header: BlockHeader) {
        let hash = header.hash();
        let mut last = self.last_finalized_hash.write();
        if *last == Some(hash) {
            return;
        }
        *last = Some(hash);
        drop(last);
        let _ = self.finalized_headers.send(header);
    }

    pub fn emit_block_receipts(&self, receipts: Vec<(H256, String)>) {
        if !receipts.is_empty() {
            let _ = self.block_receipts.send(receipts);
        }
    }
}

/// Central shared context for a running `ethrex-bsc` node instance.
#[derive(Debug, Clone)]
pub struct BscNodeContext {
    pub chain_spec: Arc<BscChainSpec>,
    pub store: Store,
    pub blockchain: Arc<Blockchain>,
    pub parlia: Parlia,
    pub snapshot_provider: Arc<DbSnapshotProvider>,
    pub header_verifier: Arc<HeaderVerifier>,
    pub executor: Arc<BscBlockExecutor>,
    pub vote_pool: Arc<VotePool>,
    pub bls_signer: Option<Arc<BlsSigner>>,
    pub mining: Arc<MiningControl>,
    pub evn: Arc<EvnConfig>,
    pub events: BscEventBus,
    pub diff_block: bool,
    pub diff_accounts_cache: Arc<parking_lot::Mutex<lru::LruCache<H256, Arc<Vec<Address>>>>>,
    /// Global async mutex serializing fork-choice updates (`apply_fork_choice`) across P2P import and local miner.
    pub forkchoice_lock: Arc<tokio::sync::Mutex<()>>,
}

impl BscNodeContext {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        chain_spec: Arc<BscChainSpec>,
        store: Store,
        blockchain: Arc<Blockchain>,
        snapshot_provider: Arc<DbSnapshotProvider>,
        header_verifier: Arc<HeaderVerifier>,
        executor: Arc<BscBlockExecutor>,
        vote_pool: Arc<VotePool>,
        bls_signer: Option<Arc<BlsSigner>>,
        mining: Arc<MiningControl>,
        evn: Arc<EvnConfig>,
    ) -> Self {
        let parlia = Parlia::new(chain_spec.clone());
        Self {
            chain_spec,
            store,
            blockchain,
            parlia,
            snapshot_provider,
            header_verifier,
            executor,
            vote_pool,
            bls_signer,
            mining,
            evn,
            events: BscEventBus::default(),
            diff_block: false,
            diff_accounts_cache: Arc::new(parking_lot::Mutex::new(lru::LruCache::new(
                std::num::NonZeroUsize::new(512).unwrap(),
            ))),
            forkchoice_lock: Arc::new(tokio::sync::Mutex::new(())),
        }
    }
}
