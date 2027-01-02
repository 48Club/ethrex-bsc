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
    consensus::parlia::{
        BlsSigner, DbSnapshotProvider, HeaderVerifier, Parlia, VoteEnvelope, VotePool,
    },
    evm::{BscBlockExecutor, BscDiffManager},
    rpc::blob_sidecars::BscBlobSidecarStore,
};

/// Notification emitted when a canonical block is committed and has active receipt subscribers.
#[derive(Debug, Clone)]
pub struct CanonicalBlockReceiptsEvent {
    pub block_number: u64,
    pub block_hash: H256,
    pub tx_hashes: Vec<H256>,
}

/// Broadcast hub powering BSC polling filters, WebSocket subscriptions, and EIP-7966 sync-send.
#[derive(Debug)]
pub struct BscEventHub {
    vote_tx: tokio::sync::broadcast::Sender<VoteEnvelope>,
    finalized_header_tx: tokio::sync::broadcast::Sender<BlockHeader>,
    block_receipts_tx: tokio::sync::broadcast::Sender<Arc<CanonicalBlockReceiptsEvent>>,
    last_finalized_number: AtomicU64,
    last_receipt_head: parking_lot::Mutex<Option<H256>>,
}

impl Default for BscEventHub {
    fn default() -> Self {
        Self::new()
    }
}

impl BscEventHub {
    pub fn new() -> Self {
        let (vote_tx, _) = tokio::sync::broadcast::channel(512);
        let (finalized_header_tx, _) = tokio::sync::broadcast::channel(128);
        let (block_receipts_tx, _) = tokio::sync::broadcast::channel(128);
        Self {
            vote_tx,
            finalized_header_tx,
            block_receipts_tx,
            last_finalized_number: AtomicU64::new(0),
            last_receipt_head: parking_lot::Mutex::new(None),
        }
    }

    /// Seeds initial canonical head and finalized height at startup so restarting a node does not
    /// re-emit historical finalized headers or receipts.
    pub fn seed_initial_head(&self, head_hash: H256, finalized_number: u64) {
        self.seed_finalized_number(finalized_number);
        *self.last_receipt_head.lock() = Some(head_hash);
    }

    pub fn vote_sender(&self) -> tokio::sync::broadcast::Sender<VoteEnvelope> {
        self.vote_tx.clone()
    }

    pub fn subscribe_votes(&self) -> tokio::sync::broadcast::Receiver<VoteEnvelope> {
        self.vote_tx.subscribe()
    }

    pub fn subscribe_finalized_headers(&self) -> tokio::sync::broadcast::Receiver<BlockHeader> {
        self.finalized_header_tx.subscribe()
    }

    pub fn subscribe_block_receipts(
        &self,
    ) -> tokio::sync::broadcast::Receiver<Arc<CanonicalBlockReceiptsEvent>> {
        self.block_receipts_tx.subscribe()
    }

    pub fn seed_finalized_number(&self, number: u64) {
        self.last_finalized_number
            .fetch_max(number, Ordering::Relaxed);
    }

    pub fn notify_finalized_header_if_advanced(&self, header: BlockHeader) {
        let prev = self
            .last_finalized_number
            .fetch_max(header.number, Ordering::AcqRel);
        if header.number > prev && self.finalized_header_tx.receiver_count() > 0 {
            let _ = self.finalized_header_tx.send(header);
        }
    }

    pub fn has_receipt_subscribers(&self) -> bool {
        self.block_receipts_tx.receiver_count() > 0
    }

    pub fn notify_block_receipts(&self, ev: CanonicalBlockReceiptsEvent) {
        if self.block_receipts_tx.receiver_count() > 0 {
            let _ = self.block_receipts_tx.send(Arc::new(ev));
        }
    }

    /// Serializes `on_canonical_head_committed` so concurrent callers cannot rewind
    /// `last_receipt_head` or emit duplicate receipt/finalized events.
    pub fn on_canonical_head_committed(
        &self,
        store: &Store,
        snapshot_provider: &dyn crate::consensus::parlia::SnapshotProvider,
        vote_pool: &VotePool,
        new_head: &BlockHeader,
    ) {
        let mut guard = self.last_receipt_head.lock();
        let canonical_head = store
            .try_get_latest_block_header()
            .ok()
            .filter(|h| h.number >= new_head.number)
            .unwrap_or_else(|| Arc::new(new_head.clone()));
        let head_hash = canonical_head.hash();
        vote_pool.on_new_head(canonical_head.number, 256);

        if let Some(snap) = snapshot_provider.snapshot(head_hash).ok().flatten() {
            let fin_hash = snap.vote_data.source_hash;
            if !fin_hash.is_zero()
                && let Ok(Some(fin_hdr)) = store.get_block_header_by_hash(fin_hash)
            {
                self.notify_finalized_header_if_advanced(fin_hdr);
            }
        }

        if *guard == Some(head_hash) {
            return;
        }
        let prev_head = *guard;
        *guard = Some(head_hash);

        if !self.has_receipt_subscribers() {
            return;
        }

        let mut chain_desc: Vec<(u64, H256)> = Vec::new();
        let mut cursor = head_hash;
        for _ in 0..1_024 {
            if Some(cursor) == prev_head {
                break;
            }
            let Ok(Some(hdr)) = store.get_block_header_by_hash(cursor) else {
                break;
            };
            chain_desc.push((hdr.number, cursor));
            if hdr.number == 0 {
                break;
            }
            cursor = hdr.parent_hash;
        }
        drop(guard);
        for (blk_num, blk_hash) in chain_desc.into_iter().rev() {
            if let Ok(Some(body)) = store.get_block_body_by_hash_sync(blk_hash) {
                let tx_hashes = body
                    .transactions
                    .iter()
                    .map(|tx| tx.hash(&ethrex_crypto::NativeCrypto))
                    .collect();
                self.notify_block_receipts(CanonicalBlockReceiptsEvent {
                    block_number: blk_num,
                    block_hash: blk_hash,
                    tx_hashes,
                });
            }
        }
    }
}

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
    /// Opt-in (`--diffblock`) per-block account diff index manager (disabled by default).
    pub diff_manager: BscDiffManager,
    /// Bounded LRU + `Store` cache for BSC EIP-4844 blob sidecars.
    pub blob_sidecars: BscBlobSidecarStore,
    /// Broadcast hub for `newVotes`, `newFinalizedHeaders`, `transactionReceipts`, and sync-send.
    pub events: Arc<BscEventHub>,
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
        Self::new_with_events(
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
            head_notifier,
            Arc::new(BscEventHub::new()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_events(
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
        events: Arc<BscEventHub>,
    ) -> Self {
        let parlia = Parlia::new(chain_spec.clone());
        vote_pool.set_vote_notifier(events.vote_sender());
        let diff_manager = executor.diff_manager().clone();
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
            diff_manager,
            blob_sidecars: BscBlobSidecarStore::new(),
            events,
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

    pub fn reset_highest_peer_block(&self, height: u64) {
        self.highest_known_peer_block
            .store(height, Ordering::Relaxed);
    }

    pub fn highest_peer_block(&self) -> u64 {
        self.highest_known_peer_block.load(Ordering::Relaxed)
    }

    /// Computes the effective fast-finalized `(number, hash)` mirroring `go-bsc`
    /// `parlia.go:2310-2325`: starts from `snap.vote_data.source` and advances by 1 block to
    /// `snap.vote_data.target` when `target_number == head.number - 1` and `vote_pool` holds
    /// `>= ceil(2/3 * validators.len())` valid votes for `head.hash()`.
    pub fn effective_fast_finalized_block(&self) -> Option<(u64, H256)> {
        use crate::consensus::parlia::SnapshotProvider;
        let head = self.store.try_get_latest_block_header().ok()?;
        let head_hash = head.hash();
        let snap = self.snapshot_provider.snapshot(head_hash).ok().flatten()?;
        Some(self.effective_fast_finalized_block_with_head(&head, head_hash, &snap))
    }

    pub fn effective_fast_finalized_block_with_head(
        &self,
        head: &BlockHeader,
        head_hash: H256,
        snap: &crate::consensus::parlia::Snapshot,
    ) -> (u64, H256) {
        let mut fin_num = snap.vote_data.source_number;
        let mut fin_hash = snap.vote_data.source_hash;
        if head.number > 0
            && snap.vote_data.target_number == head.number - 1
            && snap.vote_data.target_hash == head.parent_hash
            && !snap.validators.is_empty()
        {
            let threshold = (snap.validators.len() * 2).div_ceil(3);
            let votes = self.vote_pool.fetch_votes(head.number, head_hash);
            let distinct: std::collections::HashSet<_> = votes
                .into_iter()
                .filter_map(|v| {
                    snap.validators_map
                        .iter()
                        .find(|(_, info)| info.vote_addr == v.vote_address)
                        .map(|(addr, _)| *addr)
                })
                .collect();
            if distinct.len() >= threshold {
                fin_num = snap.vote_data.target_number;
                fin_hash = snap.vote_data.target_hash;
            }
        }
        (fin_num, fin_hash)
    }
}
