//! Shared runtime state (`BscNodeContext`, `MiningControl`, `EvnConfig`) wired across BSC P2P,
//! block import, JSON-RPC handlers, and the PoSA miner.

use std::{
    collections::HashSet,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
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

/// Callback notified whenever a new canonical head header is committed (used to feed WebSocket
/// `eth_subscribe("newHeads" / "logs")`).
pub type HeadNotifier = Arc<dyn Fn(BlockHeader) + Send + Sync>;

/// Live mutable configuration for the local PoSA miner, controllable via CLI flags and `miner_*` RPCs.
#[derive(Debug)]
pub struct MiningControl {
    enabled: AtomicBool,
    etherbase: RwLock<Address>,
    extra_data: RwLock<Bytes>,
    min_gas_price: RwLock<U256>,
    target_gas_limit: RwLock<u64>,
}

impl MiningControl {
    pub fn new(
        enabled: bool,
        etherbase: Address,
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

    pub fn etherbase(&self) -> Address {
        *self.etherbase.read()
    }

    pub fn set_etherbase(&self, addr: Address) {
        *self.etherbase.write() = addr;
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

#[derive(Default)]
struct HeadNotifierState {
    callback: Option<HeadNotifier>,
    last_version: u64,
    last_notified_hash: Option<H256>,
}

#[derive(Clone, Default)]
pub struct HeadNotifierSlot(Arc<RwLock<HeadNotifierState>>);

impl HeadNotifierSlot {
    pub fn set(&self, notifier: HeadNotifier) {
        self.0.write().callback = Some(notifier);
    }

    /// Registers `notifier` and seeds `(initial_version, initial_hash)` from the current
    /// canonical head so pre-existing startup/genesis blocks are not re-emitted as spurious
    /// `newHeads` notifications when an idle or failed sync cycle finishes.
    pub fn set_with_initial_head(
        &self,
        notifier: HeadNotifier,
        initial_version: u64,
        initial_hash: Option<H256>,
    ) {
        let mut guard = self.0.write();
        guard.callback = Some(notifier);
        if initial_version > guard.last_version {
            guard.last_version = initial_version;
        }
        if guard.last_notified_hash.is_none() {
            guard.last_notified_hash = initial_hash;
        }
    }

    /// Invokes the registered head notifier for a monotonically versioned canonical head
    /// snapshot (`version > 0`), discarding out-of-order (`version <= last_version`) or
    /// duplicate (`header.hash() == last_notified_hash`) notifications.
    pub fn notify_versioned(&self, version: u64, header: BlockHeader) {
        if self.0.read().callback.is_none() {
            return;
        }
        let hash = header.hash();
        let cb = {
            let mut guard = self.0.write();
            let Some(cb) = guard.callback.clone() else {
                return;
            };
            if version > 0 {
                if version <= guard.last_version {
                    return;
                }
                guard.last_version = version;
            }
            if guard.last_notified_hash == Some(hash) {
                return;
            }
            guard.last_notified_hash = Some(hash);
            cb
        };
        cb(header);
    }

    pub fn notify(&self, header: BlockHeader) {
        self.notify_versioned(0, header);
    }
}

impl std::fmt::Debug for HeadNotifierSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("HeadNotifierSlot")
            .field(&self.0.read().callback.is_some())
            .finish()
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
    /// Global async mutex serializing fork-choice updates (`apply_fork_choice`) across P2P import and local miner.
    pub forkchoice_lock: Arc<tokio::sync::Mutex<()>>,
    /// Highest verified Parlia block height seen from connected peers (used for accurate `eth_syncing`).
    pub highest_known_peer_block: Arc<AtomicU64>,
    head_notifier: HeadNotifierSlot,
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
        Self::new_with_head_notifier(
            chain_spec,
            store,
            blockchain,
            snapshot_provider,
            header_verifier,
            executor,
            vote_pool,
            bls_signer,
            mining,
            evn,
            HeadNotifierSlot::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_head_notifier(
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
        head_notifier: HeadNotifierSlot,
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
            forkchoice_lock: Arc::new(tokio::sync::Mutex::new(())),
            highest_known_peer_block: Arc::new(AtomicU64::new(0)),
            head_notifier,
        }
    }

    pub fn set_head_notifier(&self, notifier: HeadNotifier) {
        self.head_notifier.set(notifier);
    }

    pub fn set_head_notifier_with_initial(
        &self,
        notifier: HeadNotifier,
        initial_version: u64,
        initial_hash: Option<H256>,
    ) {
        self.head_notifier
            .set_with_initial_head(notifier, initial_version, initial_hash);
    }

    pub fn notify_new_head(&self, header: BlockHeader) {
        self.head_notifier.notify(header);
    }

    pub fn notify_new_head_versioned(&self, version: u64, header: BlockHeader) {
        self.head_notifier.notify_versioned(version, header);
    }

    pub fn note_highest_peer_block(&self, height: u64) {
        self.highest_known_peer_block
            .fetch_max(height, Ordering::Relaxed);
    }

    pub fn highest_peer_block(&self) -> u64 {
        self.highest_known_peer_block.load(Ordering::Relaxed)
    }
}
