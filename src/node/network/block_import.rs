//! Beacon-less BSC block import, `bsc/2` missing-ancestor synchronization, Parlia + Fast Finality
//! fork-choice evaluation, local BLS vote casting, and peer block propagation.

use std::{
    sync::{
        Arc, Mutex as StdMutex, RwLock as StdRwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use ethereum_types::{H256, U256};
use ethrex_blockchain::{error::ChainError, fork_choice::apply_fork_choice_for_blockchain};
use ethrex_common::types::{Block, BlockHeader};
use ethrex_crypto::NativeCrypto;
use ethrex_p2p::{
    peer_handler::{BlockRequestOrder, HeaderFetchOutcome, PeerHandler},
    sync_manager::SyncManager,
};
use ethrex_storage::Store;
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio_util::sync::CancellationToken;

use crate::{
    consensus::parlia::{BscForkChoiceRule, HeaderForForkchoice, SnapshotProvider, VoteData},
    hardforks::BscHardforks,
    shared::BscNodeContext,
};

use super::{bsc_protocol::MAX_REQUEST_RANGE_BLOCKS_COUNT, evn::BscPeerRegistry};

const IMPORT_QUEUE_CAP: usize = 512;
const RANGE_REQUEST_TIMEOUT: Duration = Duration::from_secs(4);
/// Maximum missing-block gap caught up directly via interactive `bsc/2` `GetBlocksByRange`
/// (`1_024` blocks ≈ 7.5 min of Fermi 450ms blocks) before falling back to `SyncManager`.
const MAX_INTERACTIVE_BSC_RANGE_GAP: u64 = 1_024;
/// Minimum interval between `SyncManager::sync_to_fcu_head` retargets during `SnapSync` (6s keeps
/// `fcu_head` fresh for 50-second BSC Fermi pivot windows) vs `FullSync` (45s prevents interrupting
/// an active multi-hundred-block `FullSync` header/body batch download).
const SNAP_SYNC_RETARGET_MIN_INTERVAL: Duration = Duration::from_secs(6);
const FULL_SYNC_RETARGET_MIN_INTERVAL: Duration = Duration::from_secs(45);
/// Number of blocks below live tip used as the `SyncManager` target during `SnapSync` (~1.8s on
/// Fermi) so 100% of random peers already hold the target header while maximizing usable pivot life.
const SNAP_TARGET_SETTLE_LAG_BLOCKS: usize = 4;

#[derive(Debug)]
pub enum ImportEvent {
    PeerBlock {
        peer_id: H256,
        block: Box<Block>,
        sidecars: Vec<crate::rpc::blob_sidecars::BscBlobSidecar>,
    },
    PeerHashes {
        peer_id: H256,
        hashes: Vec<(H256, u64)>,
    },
}

/// Outcome of importing a single block into [`BscBlockImporter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockImportStatus {
    /// Block became the new canonical head.
    ImportedCanonical { number: u64, hash: H256 },
    /// Block is valid and stored on a side fork (did not beat current canonical head).
    ImportedSideFork { number: u64, hash: H256 },
    /// Block was already present in local storage.
    AlreadyKnown { number: u64, hash: H256 },
}

/// Optional P2P `SyncManager` + `PeerHandler` handle wired once P2P services start.
#[derive(Clone)]
struct P2PSyncHandle {
    syncer: Arc<SyncManager>,
    peer_handler: PeerHandler,
}

/// Autonomous beacon-less BSC block importer & fork-choice coordinator.
#[derive(Clone)]
pub struct BscBlockImporter {
    ctx: BscNodeContext,
    peers: Arc<BscPeerRegistry>,
    tx: mpsc::Sender<ImportEvent>,
    p2p_sync: Arc<StdRwLock<Option<P2PSyncHandle>>>,
    deep_sync_lock: Arc<AsyncMutex<()>>,
    last_sync_retarget: Arc<StdMutex<Option<Instant>>>,
    highest_fcu_target_height: Arc<AtomicU64>,
}

impl std::fmt::Debug for BscBlockImporter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BscBlockImporter").finish_non_exhaustive()
    }
}

impl BscBlockImporter {
    /// Creates a [`BscBlockImporter`] and spawns its background P2P import worker until `cancel` fires.
    pub fn spawn(
        ctx: BscNodeContext,
        peers: Arc<BscPeerRegistry>,
        cancel: CancellationToken,
    ) -> Self {
        let (tx, rx) = mpsc::channel(IMPORT_QUEUE_CAP);
        let importer = Self {
            ctx,
            peers,
            tx,
            p2p_sync: Arc::new(StdRwLock::new(None)),
            deep_sync_lock: Arc::new(AsyncMutex::new(())),
            last_sync_retarget: Arc::new(StdMutex::new(None)),
            highest_fcu_target_height: Arc::new(AtomicU64::new(0)),
        };
        let worker_clone = importer.clone();
        tokio::spawn(async move {
            worker_clone.run_worker(rx, cancel).await;
        });
        importer
    }

    /// Like [`Self::spawn`], registering the background worker task in `tracker` for graceful shutdown.
    pub fn spawn_tracked(
        ctx: BscNodeContext,
        peers: Arc<BscPeerRegistry>,
        cancel: CancellationToken,
        tracker: &tokio_util::task::TaskTracker,
    ) -> Self {
        let (tx, rx) = mpsc::channel(IMPORT_QUEUE_CAP);
        let importer = Self {
            ctx,
            peers,
            tx,
            p2p_sync: Arc::new(StdRwLock::new(None)),
            deep_sync_lock: Arc::new(AsyncMutex::new(())),
            last_sync_retarget: Arc::new(StdMutex::new(None)),
            highest_fcu_target_height: Arc::new(AtomicU64::new(0)),
        };
        let worker_clone = importer.clone();
        tracker.spawn(async move {
            worker_clone.run_worker(rx, cancel).await;
        });
        importer
    }

    /// Attaches `ethrex_p2p`'s [`SyncManager`] and [`PeerHandler`] so beacon-less BSC nodes
    /// autonomously drive initial SnapSync / deep FullSync catch-up from connected peers.
    pub fn attach_p2p_sync(&self, syncer: Arc<SyncManager>, peer_handler: PeerHandler) {
        *self.p2p_sync.write().unwrap() = Some(P2PSyncHandle {
            syncer,
            peer_handler,
        });
    }

    fn is_snap_pending(&self) -> bool {
        if self.ctx.store.is_snap_sync_active() {
            return true;
        }
        self.p2p_sync
            .read()
            .unwrap()
            .as_ref()
            .is_some_and(|h| h.syncer.is_snap_enabled())
    }

    fn is_syncer_active(&self) -> bool {
        self.p2p_sync
            .read()
            .unwrap()
            .as_ref()
            .is_some_and(|h| h.syncer.is_active())
    }

    /// Returns `true` right after a RocksDB restart when `canonical_head` on disk lies ahead of the
    /// persisted `state_head` (`128`-block in-memory diff window), requiring one `SyncManager`
    /// `FullSync` pass to rebuild the extendable head state before interactive single-block imports.
    fn needs_head_state_recovery(&self) -> bool {
        let Ok(hdr) = self.ctx.store.try_get_latest_block_header() else {
            return false;
        };
        !self.ctx.store.can_extend_block_state(&hdr).unwrap_or(true)
    }

    /// Triggered when an `eth/68` peer completes handshake and reports `(best_hash, total_difficulty)`.
    pub fn on_peer_status(&self, peer_id: H256, best_hash: H256, total_difficulty: U256) {
        if best_hash.is_zero() || best_hash == self.ctx.chain_spec.genesis_hash() {
            return;
        }
        let local_num = self.ctx.store.get_latest_block_number().unwrap_or(0);
        let local_td = self
            .ctx
            .store
            .get_block_header(local_num)
            .ok()
            .flatten()
            .and_then(|h| {
                self.ctx
                    .store
                    .get_block_total_difficulty(h.hash())
                    .ok()
                    .flatten()
            })
            .unwrap_or_else(U256::one);

        if total_difficulty <= local_td {
            return;
        }
        if self
            .ctx
            .store
            .get_block_header_by_hash(best_hash)
            .ok()
            .flatten()
            .is_some()
        {
            return;
        }

        let this = self.clone();
        tokio::spawn(async move {
            if local_num == 0 || this.is_snap_pending() || this.needs_head_state_recovery() {
                if let Err(err) = this
                    .trigger_deep_sync(peer_id, best_hash, Some(total_difficulty))
                    .await
                {
                    tracing::warn!("[bsc_sync] peer={peer_id:?} deep sync trigger failed: {err}");
                }
                return;
            }

            // Probe the peer's advertised `best_hash` header first so a forked/stalled peer that
            // cannot serve its own status head never hijacks `SyncManager` into header retry loops.
            let Some(tip_hdr) = this
                .probe_valid_sync_target_header(peer_id, best_hash)
                .await
            else {
                return;
            };
            let cur_local = this.ctx.store.get_latest_block_number().unwrap_or(0);
            if tip_hdr.number <= cur_local {
                return;
            }
            if tip_hdr.number.saturating_sub(cur_local) <= MAX_INTERACTIVE_BSC_RANGE_GAP {
                let _ = this
                    .sync_and_import_target(peer_id, tip_hdr.number, best_hash)
                    .await;
            } else if let Err(err) = this
                .trigger_deep_sync(peer_id, best_hash, Some(total_difficulty))
                .await
            {
                tracing::warn!("[bsc_sync] peer={peer_id:?} deep sync trigger failed: {err}");
            }
        });
    }

    /// Verifies that `target_hash` is actually served by `peer_id` (or a connected peer), lies
    /// ahead of our local canonical head, carries Parlia extra-data (`>= 97` bytes), and does not
    /// have a far-future timestamp. Prevents phantom/forked `NewBlockHashes` announcements from
    /// dragging `SyncManager` into 25-second header-fetch timeouts.
    fn is_plausible_parlia_sync_header(
        &self,
        hdr: &BlockHeader,
        local_num: u64,
        max_allowed_ts: u64,
    ) -> bool {
        if hdr.number <= local_num || hdr.timestamp > max_allowed_ts {
            return false;
        }
        // Valid BSC Parlia headers always carry >= 32B vanity + 65B seal = 97 bytes of extra_data,
        // nonce == 0, empty ommers hash, difficulty in {1 (noturn), 2 (inturn)}, and a valid
        // ECDSA seal recovering `hdr.coinbase`.
        if hdr.nonce != 0
            || hdr.ommers_hash != crate::chainspec::EMPTY_OMMERS_HASH
            || hdr.extra_data.len() < 97
            || (hdr.difficulty != U256::from(1u64) && hdr.difficulty != U256::from(2u64))
        {
            return false;
        }
        if self
            .ctx
            .header_verifier
            .parlia()
            .recover_proposer(hdr)
            .ok()
            != Some(hdr.coinbase)
        {
            return false;
        }
        let (base_num, base_ts, base_hash) = if local_num > 0
            && let Some(base_hdr) = self.ctx.store.get_block_header(local_num).ok().flatten()
        {
            (base_hdr.number, base_hdr.timestamp, Some(base_hdr.hash()))
        } else {
            (0, self.ctx.chain_spec.genesis.timestamp, None)
        };
        if hdr.timestamp < base_ts {
            return false;
        }
        if let Some(bh) = base_hash
            && let Some(snap) = self.ctx.snapshot_provider.snapshot(bh).ok().flatten()
            && hdr.number.saturating_sub(base_num) < snap.epoch_num
            && !snap.validators.contains(&hdr.coinbase)
        {
            return false;
        }
        let max_delta_blocks = hdr
            .timestamp
            .saturating_sub(base_ts)
            .saturating_mul(3)
            .saturating_add(4_096);
        hdr.number.saturating_sub(base_num) <= max_delta_blocks
    }

    async fn probe_valid_sync_target_header(
        &self,
        peer_id: H256,
        target_hash: H256,
    ) -> Option<BlockHeader> {
        let hdrs = self
            .peers
            .request_headers_from_peer(
                Some(peer_id),
                target_hash,
                1,
                true,
                Duration::from_millis(1_500),
            )
            .await?;
        let hdr = hdrs.into_iter().next()?;
        let local_num = self.ctx.store.get_latest_block_number().unwrap_or(0);
        let max_allowed_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            .saturating_add(15);
        if !self.is_plausible_parlia_sync_header(&hdr, local_num, max_allowed_ts) {
            return None;
        }
        Some(hdr)
    }

    /// Coordinates `ethrex_p2p::SyncManager` (`SnapSync` or deep `FullSync`) on beacon-less BSC.
    ///
    /// On pruned-history BSC Mainnet/Testnet peers (`--history.blocks=2304000`, BEP-312), ancient
    /// headers back to `#0` are not served over `GetBlockHeaders`. Therefore, on a cold `SnapSync`
    /// database (`latest_block_number == 0`), we first walk backward `~4,500` headers from
    /// `target_hash` to establish a verified 2-epoch Parlia checkpoint anchor `E_anchor`
    /// (`E_anchor % 1000 == 0`) before handing `target_hash` to `SyncManager::sync_to_fcu_head`.
    async fn trigger_deep_sync(
        &self,
        peer_id: H256,
        target_hash: H256,
        hint_td: Option<U256>,
    ) -> eyre::Result<()> {
        let Some(mut handle) = self.p2p_sync.read().unwrap().clone() else {
            return Ok(());
        };
        let Ok(_guard) = self.deep_sync_lock.try_lock() else {
            // Another peer status / block trigger is already bootstrapping or retargeting sync.
            return Ok(());
        };

        let local_num = self.ctx.store.get_latest_block_number().unwrap_or(0);
        let snap_pending = handle.syncer.is_snap_enabled() || self.ctx.store.is_snap_sync_active();
        let syncer_active = handle.syncer.is_active();
        let mut effective_target = target_hash;
        let mut effective_height: u64 = 0;
        let max_allowed_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            .saturating_add(15);

        if snap_pending
            && local_num == 0
            && self
                .ctx
                .store
                .get_header_download_checkpoint()
                .await?
                .is_none()
        {
            tracing::info!(
                "[bsc_sync] bootstrapping Parlia 2-epoch SnapSync anchor from peer={peer_id:?} target={target_hash:?}"
            );
            let mut collected_desc: Vec<BlockHeader> = Vec::with_capacity(5_200);
            let mut cursor = target_hash;
            let mut batches = 0usize;

            while collected_desc.len() < 4_800 && batches < 16 {
                batches += 1;
                let direct_chunk = self
                    .peers
                    .request_headers_from_peer(
                        Some(peer_id),
                        cursor,
                        1_024,
                        true,
                        RANGE_REQUEST_TIMEOUT,
                    )
                    .await;
                let chunk_opt = match direct_chunk {
                    Some(c) if !c.is_empty() => Some(c),
                    _ => match handle
                        .peer_handler
                        .request_block_headers_from_hash(cursor, BlockRequestOrder::NewToOld)
                        .await
                    {
                        Ok(HeaderFetchOutcome::Headers(c)) if !c.is_empty() => Some(c),
                        _ => None,
                    },
                };

                if let Some(chunk) = chunk_opt {
                    let oldest = chunk.last().unwrap();
                    let next_num = oldest.number;
                    let next_parent = oldest.parent_hash;
                    collected_desc.extend(chunk);
                    if next_num == 0 {
                        break;
                    }
                    cursor = next_parent;
                } else {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }

            let mut anchored = false;
            if let Some(tip_hdr) = collected_desc.first() {
                let is_maxwell = self
                    .ctx
                    .chain_spec
                    .is_maxwell_active_at_timestamp(tip_hdr.number, tip_hdr.timestamp);
                let is_lorentz = self
                    .ctx
                    .chain_spec
                    .is_lorentz_active_at_timestamp(tip_hdr.number, tip_hdr.timestamp);
                let epoch = if self.ctx.chain_spec.parlia.epoch != 200 {
                    self.ctx.chain_spec.parlia.epoch
                } else if is_maxwell {
                    1_000
                } else if is_lorentz {
                    500
                } else {
                    200
                };

                // Pick an epoch checkpoint `e_anchor` at least `epoch` blocks below `tip` that ALSO
                // has `>= 2 * epoch` older headers below it in `collected_desc` (`e_base` + `e_prev2`)
                // so `DbSnapshotProvider` can immediately reconstruct `Snapshot(e_anchor)`.
                if tip_hdr.number > epoch * 3
                    && let Some(anchor_idx) = collected_desc.iter().position(|h| {
                        h.number > 0
                            && h.number.is_multiple_of(epoch)
                            && tip_hdr.number.saturating_sub(h.number) >= epoch
                            && collected_desc.last().is_some_and(|oldest| {
                                h.number.saturating_sub(oldest.number) >= epoch * 2
                            })
                    })
                {
                    let anchor_hdr = collected_desc[anchor_idx].clone();
                    let anchor_hash = anchor_hdr.hash();
                    let settled_hdr = collected_desc
                        .get(SNAP_TARGET_SETTLE_LAG_BLOCKS)
                        .unwrap_or(tip_hdr);
                    if !self.is_plausible_parlia_sync_header(settled_hdr, 0, max_allowed_ts)
                        || !self.is_plausible_parlia_sync_header(&anchor_hdr, 0, max_allowed_ts)
                    {
                        tracing::warn!(
                            "[bsc_sync] rejecting implausible cold SnapSync anchor/settled headers from peer={peer_id:?} anchor=#{} settled=#{}",
                            anchor_hdr.number,
                            settled_hdr.number
                        );
                        return Ok(());
                    }
                    // Persist `[oldest ..= e_anchor]` headers in ascending order.
                    let mut seed_headers: Vec<BlockHeader> = collected_desc[anchor_idx..].to_vec();
                    seed_headers.reverse();
                    let seed_canonical: Vec<(u64, H256)> =
                        seed_headers.iter().map(|h| (h.number, h.hash())).collect();
                    self.ctx.store.add_block_headers(seed_headers).await?;

                    // Verify Parlia 2-epoch snapshot bootstrap succeeds at `anchor_hash`!
                    let snap = self
                        .ctx
                        .snapshot_provider
                        .snapshot(anchor_hash)?
                        .ok_or_else(|| {
                            eyre::eyre!(
                                "failed to bootstrap Parlia snapshot at anchor #{}",
                                anchor_hdr.number
                            )
                        })?;

                    let (anchor_safe, anchor_finalized) =
                        self.ctx.blockchain.options.chain_extension.as_ref().map_or(
                            (None, None),
                            |ext| {
                                ext.sync_safe_and_finalized_numbers(
                                    anchor_hash,
                                    &seed_canonical,
                                    &self.ctx.store,
                                )
                            },
                        );
                    {
                        let fcu_guard = self.ctx.store.lock_fcu().await;
                        self.ctx
                            .store
                            .forkchoice_update_from_sync_locked(
                                fcu_guard,
                                seed_canonical,
                                anchor_hdr.number,
                                anchor_hash,
                                anchor_safe,
                                anchor_finalized,
                            )
                            .await?;
                    }
                    if let Some(td) = hint_td {
                        let diff_above = collected_desc[..anchor_idx]
                            .iter()
                            .fold(U256::zero(), |acc, h| acc.saturating_add(h.difficulty));
                        let exact_anchor_td = td.saturating_sub(diff_above);
                        let _ = self
                            .ctx
                            .store
                            .set_block_total_difficulty(anchor_hash, exact_anchor_td);
                        let _ = self
                            .ctx
                            .store
                            .set_block_total_difficulty(tip_hdr.hash(), td);
                        if settled_hdr.hash() != tip_hdr.hash() {
                            let diff_above_settled = collected_desc[..SNAP_TARGET_SETTLE_LAG_BLOCKS.min(anchor_idx)]
                                .iter()
                                .fold(U256::zero(), |acc, h| acc.saturating_add(h.difficulty));
                            let _ = self.ctx.store.set_block_total_difficulty(
                                settled_hdr.hash(),
                                td.saturating_sub(diff_above_settled),
                            );
                        }
                    }
                    self.ctx.note_highest_peer_block(tip_hdr.number);
                    {
                        let fcu_guard = self.ctx.store.lock_fcu().await;
                        self.ctx
                            .store
                            .set_header_download_checkpoint_locked(fcu_guard, anchor_hash)
                            .await?;
                    }

                    ethrex_p2p::snap::constants::set_snap_block_time_ms(snap.block_interval);
                    effective_target = settled_hdr.hash();
                    effective_height = settled_hdr.number;
                    anchored = true;
                    tracing::info!(
                        "[bsc_sync] anchored SnapSync at checkpoint block={} hash={:?} sync_target={:?} validators={} epoch={} turn_length={:?}",
                        anchor_hdr.number,
                        anchor_hash,
                        effective_target,
                        snap.validators.len(),
                        snap.epoch_num,
                        snap.turn_length
                    );
                }
            }

            if !anchored {
                tracing::warn!(
                    "[bsc_sync] deferred SnapSync start (collected_headers={}); waiting for next peer status/block instead of starting from genesis #0",
                    collected_desc.len()
                );
                return Ok(());
            }
        } else {
            // Once a sync cycle is actively running, throttle FCU retargets so BSC's 450ms
            // block stream never races `SyncManager` preflight or pivot publication.
            let min_interval = if snap_pending {
                SNAP_SYNC_RETARGET_MIN_INTERVAL
            } else {
                FULL_SYNC_RETARGET_MIN_INTERVAL
            };
            if syncer_active {
                let should_throttle = self
                    .last_sync_retarget
                    .lock()
                    .unwrap()
                    .is_some_and(|t| t.elapsed() < min_interval);
                if should_throttle {
                    return Ok(());
                }
            }
            // Monotonic height gate: while a cycle is active (and recently retargeted), never let
            // a lagging peer's status move `fcu_head` backwards (which aborts the running SnapSync
            // cycle). If no retarget succeeded for >= 60s, allow replacing a potentially poisoned
            // high watermark with a fresh verified Parlia target.
            let stale_retarget = self
                .last_sync_retarget
                .lock()
                .unwrap()
                .is_some_and(|t| t.elapsed() >= Duration::from_secs(60));
            let prev_highest = self.highest_fcu_target_height.load(Ordering::Relaxed);
            if snap_pending {
                let Some(settled) = self
                    .peers
                    .request_headers_from_peer(
                        Some(peer_id),
                        target_hash,
                        (SNAP_TARGET_SETTLE_LAG_BLOCKS + 1) as u64,
                        true,
                        Duration::from_secs(2),
                    )
                    .await
                else {
                    return Ok(());
                };
                let Some(settled_hdr) = settled.last() else {
                    return Ok(());
                };
                let contiguous = settled
                    .windows(2)
                    .all(|w| w[0].parent_hash == w[1].hash() || w[1].parent_hash == w[0].hash());
                if !contiguous
                    || (settled.len() <= SNAP_TARGET_SETTLE_LAG_BLOCKS && settled_hdr.number != 0)
                    || !settled
                        .iter()
                        .all(|h| self.is_plausible_parlia_sync_header(h, local_num, max_allowed_ts))
                    || (syncer_active && !stale_retarget && settled_hdr.number <= prev_highest)
                {
                    return Ok(());
                }
                effective_target = settled_hdr.hash();
                effective_height = settled_hdr.number;
            } else {
                // `probe_valid_sync_target_header` already rejects targets at/below the local head,
                // non-Parlia extra-data/difficulty/signatures, far-future timestamps, and implausible
                // heights.
                let Some(tip_hdr) = self
                    .probe_valid_sync_target_header(peer_id, target_hash)
                    .await
                else {
                    tracing::debug!(
                        "[bsc_sync] ignoring unprobed or non-Parlia FullSync target {target_hash:?} from peer={peer_id:?}"
                    );
                    return Ok(());
                };
                if syncer_active && !stale_retarget && tip_hdr.number <= prev_highest {
                    return Ok(());
                }
                effective_height = tip_hdr.number;
            }

            if syncer_active && !stale_retarget {
                self.highest_fcu_target_height
                    .fetch_max(effective_height, Ordering::Relaxed);
            } else {
                self.highest_fcu_target_height
                    .store(effective_height, Ordering::Relaxed);
            }
            *self.last_sync_retarget.lock().unwrap() = Some(Instant::now());
            let _fcu_guard = self.ctx.store.lock_fcu().await;
            handle.syncer.sync_to_fcu_head(effective_target);
            return Ok(());
        }

        if syncer_active {
            self.highest_fcu_target_height
                .fetch_max(effective_height, Ordering::Relaxed);
        } else {
            self.highest_fcu_target_height
                .store(effective_height, Ordering::Relaxed);
        }
        *self.last_sync_retarget.lock().unwrap() = Some(Instant::now());
        let _fcu_guard = self.ctx.store.lock_fcu().await;
        handle.syncer.sync_to_fcu_head(effective_target);
        Ok(())
    }

    pub fn enqueue_peer_block(&self, peer_id: H256, block: Block) {
        self.enqueue_peer_block_with_sidecars(peer_id, block, Vec::new());
    }

    pub fn enqueue_peer_block_with_sidecars(
        &self,
        peer_id: H256,
        block: Block,
        sidecars: Vec<crate::rpc::blob_sidecars::BscBlobSidecar>,
    ) {
        let _ = self.tx.try_send(ImportEvent::PeerBlock {
            peer_id,
            block: Box::new(block),
            sidecars,
        });
    }

    pub fn enqueue_peer_hashes(&self, peer_id: H256, hashes: Vec<(H256, u64)>) {
        if !hashes.is_empty() {
            let _ = self
                .tx
                .try_send(ImportEvent::PeerHashes { peer_id, hashes });
        }
    }

    async fn run_worker(self, mut rx: mpsc::Receiver<ImportEvent>, cancel: CancellationToken) {
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                maybe_ev = rx.recv() => {
                    let Some(ev) = maybe_ev else { break; };
                    match ev {
                        ImportEvent::PeerBlock {
                            peer_id,
                            block,
                            sidecars,
                        } => {
                            if self.is_snap_pending() || self.needs_head_state_recovery() {
                                let _ = self
                                    .trigger_deep_sync(peer_id, block.header.hash(), None)
                                    .await;
                                continue;
                            }
                            if self.is_syncer_active() {
                                let local_head =
                                    self.ctx.store.get_latest_block_number().unwrap_or(0);
                                let parent_known = self
                                    .ctx
                                    .store
                                    .get_block_header_by_hash(block.header.parent_hash)
                                    .ok()
                                    .flatten()
                                    .is_some();
                                if !parent_known
                                    && block.header.number.saturating_sub(local_head)
                                        > MAX_INTERACTIVE_BSC_RANGE_GAP
                                {
                                    let _ = self
                                        .trigger_deep_sync(peer_id, block.header.hash(), None)
                                        .await;
                                    continue;
                                }
                            }
                            if let Err(err) =
                                self.handle_peer_block(peer_id, *block, sidecars).await
                            {
                                tracing::debug!("[bsc_import] peer={peer_id:?} block import err={err}");
                            }
                        }
                        ImportEvent::PeerHashes { peer_id, hashes } => {
                            if self.is_snap_pending() || self.needs_head_state_recovery() {
                                if let Some(&(hash, _)) = hashes.last() {
                                    let _ = self.trigger_deep_sync(peer_id, hash, None).await;
                                }
                                continue;
                            }
                            let local_head =
                                self.ctx.store.get_latest_block_number().unwrap_or(0);
                            let highest_unknown = hashes
                                .into_iter()
                                .filter(|(hash, _)| {
                                    self.ctx
                                        .store
                                        .get_block_header_by_hash(*hash)
                                        .ok()
                                        .flatten()
                                        .is_none()
                                })
                                .max_by_key(|&(_, number)| number);
                            if let Some((hash, number)) = highest_unknown {
                                if self.is_syncer_active()
                                    && number.saturating_sub(local_head)
                                        > MAX_INTERACTIVE_BSC_RANGE_GAP
                                {
                                    let _ = self.trigger_deep_sync(peer_id, hash, None).await;
                                } else if let Err(err) =
                                    self.sync_and_import_target(peer_id, number, hash).await
                                {
                                    tracing::debug!(
                                        "[bsc_import] peer={peer_id:?} hash sync #{number} ({hash:?}) err={err}"
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    async fn handle_peer_block(
        &self,
        peer_id: H256,
        block: Block,
        sidecars: Vec<crate::rpc::blob_sidecars::BscBlobSidecar>,
    ) -> eyre::Result<()> {
        let block_hash = block.header.hash();
        if self
            .ctx
            .store
            .get_block_header_by_hash(block_hash)
            .ok()
            .flatten()
            .is_some()
        {
            return Ok(());
        }

        // Fetch missing ancestors via `bsc/2` `GetBlocksByRange` if parent is unknown.
        if block.header.number > 0
            && self
                .ctx
                .store
                .get_block_header_by_hash(block.header.parent_hash)
                .ok()
                .flatten()
                .is_none()
        {
            self.sync_and_import_target(peer_id, block.header.number - 1, block.header.parent_hash)
                .await?;
        }

        self.import_block_with_sidecars(block, sidecars, Some(peer_id))
            .await?;
        Ok(())
    }

    /// Walks backwards via `bsc/2` `GetBlocksByRange` in chunks of up to 64 blocks until connecting
    /// to a locally stored ancestor, then imports all fetched blocks in ascending height order.
    pub async fn sync_and_import_target(
        &self,
        preferred_peer: H256,
        target_height: u64,
        target_hash: H256,
    ) -> eyre::Result<()> {
        let local_head = self.ctx.store.get_latest_block_number().unwrap_or(0);
        let gap = target_height.saturating_sub(local_head);
        // Cap single interactive `bsc/2` catch-up burst to `MAX_INTERACTIVE_BSC_RANGE_GAP` (1_024
        // blocks); delegate deeper gaps or active SnapSync to `SyncManager::sync_to_fcu_head`.
        if gap > MAX_INTERACTIVE_BSC_RANGE_GAP
            || self.is_snap_pending()
            || self.needs_head_state_recovery()
        {
            let _ = self
                .trigger_deep_sync(preferred_peer, target_hash, None)
                .await;
            return Ok(());
        }

        let mut chain_desc: Vec<(Block, Vec<crate::rpc::blob_sidecars::BscBlobSidecar>)> =
            Vec::new();
        let mut cursor_height = target_height;
        let mut cursor_hash = target_hash;

        loop {
            if self
                .ctx
                .store
                .get_block_header_by_hash(cursor_hash)
                .ok()
                .flatten()
                .is_some()
            {
                break;
            }
            let batch_count = cursor_height
                .saturating_sub(local_head.saturating_sub(8))
                .clamp(1, MAX_REQUEST_RANGE_BLOCKS_COUNT);

            let fetched = match self
                .peers
                .request_blocks_by_range(
                    Some(preferred_peer),
                    cursor_height,
                    cursor_hash,
                    batch_count,
                    RANGE_REQUEST_TIMEOUT,
                )
                .await
            {
                Some(blocks) => blocks,
                None => {
                    // Direct `eth/68` `GetBlockHeaders` + `GetBlockBodies` fallback without
                    // spinning a 20s `SyncManager` retry loop on unserved/orphan hashes.
                    let maybe_handle = self.p2p_sync.read().unwrap().clone();
                    let Some(mut handle) = maybe_handle else {
                        return Err(eyre::eyre!(
                            "failed to fetch missing ancestor range ending at #{cursor_height} ({cursor_hash:?})"
                        ));
                    };
                    let Some(headers) = self
                        .peers
                        .request_headers_from_peer(
                            Some(preferred_peer),
                            cursor_hash,
                            batch_count,
                            true,
                            Duration::from_secs(2),
                        )
                        .await
                    else {
                        if !chain_desc.is_empty() {
                            let _ = self
                                .trigger_deep_sync(preferred_peer, target_hash, None)
                                .await;
                        }
                        return Err(eyre::eyre!(
                            "failed to fetch headers for missing range ending at #{cursor_height} ({cursor_hash:?})"
                        ));
                    };
                    let Ok(Some(bodies)) = handle.peer_handler.request_block_bodies(&headers).await
                    else {
                        if !chain_desc.is_empty() {
                            let _ = self
                                .trigger_deep_sync(preferred_peer, target_hash, None)
                                .await;
                        }
                        return Err(eyre::eyre!(
                            "failed to fetch bodies for missing range ending at #{cursor_height} ({cursor_hash:?})"
                        ));
                    };
                    if bodies.is_empty() {
                        if !chain_desc.is_empty() {
                            let _ = self
                                .trigger_deep_sync(preferred_peer, target_hash, None)
                                .await;
                        }
                        return Err(eyre::eyre!(
                            "empty bodies response for missing range ending at #{cursor_height} ({cursor_hash:?})"
                        ));
                    }
                    headers
                        .into_iter()
                        .zip(bodies)
                        .map(|(h, b)| (Block::new(h, b), Vec::new()))
                        .collect()
                }
            };
            if fetched.is_empty() {
                break;
            }

            // `go-bsc` returns blocks in descending order `[start, start-1, ...]`; handle both
            // descending and ascending peer orderings cleanly.
            let mut sorted = fetched;
            sorted.sort_by_key(|(b, _)| std::cmp::Reverse(b.header.number));

            let mut connected = false;
            for (blk, sc) in sorted {
                let parent_known = self
                    .ctx
                    .store
                    .get_block_header_by_hash(blk.header.parent_hash)
                    .ok()
                    .flatten()
                    .is_some();
                cursor_height = blk.header.number.saturating_sub(1);
                cursor_hash = blk.header.parent_hash;
                chain_desc.push((blk, sc));
                if parent_known || cursor_height == 0 {
                    connected = true;
                    break;
                }
            }
            if connected || chain_desc.len() > 2_048 {
                break;
            }
        }

        for (blk, sc) in chain_desc.into_iter().rev() {
            self.import_block_with_sidecars(blk, sc, Some(preferred_peer))
                .await?;
        }
        Ok(())
    }

    /// Validates, executes, stores, and applies Parlia + Fast Finality fork-choice to `block`.
    pub async fn import_block(
        &self,
        block: Block,
        origin_peer: Option<H256>,
    ) -> eyre::Result<BlockImportStatus> {
        self.import_block_with_sidecars(block, Vec::new(), origin_peer)
            .await
    }

    /// Validates (including DA/KZG blob sidecars), executes, stores, and applies Parlia + Fast
    /// Finality fork-choice to `(block, sidecars)`.
    pub async fn import_block_with_sidecars(
        &self,
        mut block: Block,
        sidecars: Vec<crate::rpc::blob_sidecars::BscBlobSidecar>,
        origin_peer: Option<H256>,
    ) -> eyre::Result<BlockImportStatus> {
        // Normalize Cancun+ empty withdrawals (`Some(vec![])`) if peer omitted body withdrawals list.
        if block.header.withdrawals_root.is_some() && block.body.withdrawals.is_none() {
            block.body.withdrawals = Some(Vec::new());
        } else if block.header.withdrawals_root.is_none() {
            block.body.withdrawals = None;
        }

        let block_hash = block.header.hash();
        let block_number = block.header.number;

        if self
            .ctx
            .store
            .get_block_header_by_hash(block_hash)
            .ok()
            .flatten()
            .is_some()
        {
            return Ok(BlockImportStatus::AlreadyKnown {
                number: block_number,
                hash: block_hash,
            });
        }

        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if origin_peer.is_some() && block.header.timestamp > now_secs {
            let delta = block.header.timestamp.saturating_sub(now_secs);
            if delta <= 2 {
                tokio::time::sleep(Duration::from_millis((delta * 1_000).min(1_500))).await;
            } else {
                return Err(eyre::eyre!(
                    "block #{block_number} ({block_hash:?}) rejected: timestamp {} is in the future (now={now_secs})",
                    block.header.timestamp
                ));
            }
        }

        // Validate blob sidecars (DA + KZG) before importing/executing when not already cached.
        let validated_sidecars = if let Some(existing) = self
            .ctx
            .blob_sidecars
            .get(&self.ctx.store, block_hash)
        {
            (*existing).clone()
        } else {
            let opt_sc = (!sidecars.is_empty()).then_some(sidecars.as_slice());
            crate::rpc::blob_sidecars::validate_block_blob_sidecars(
                &self.ctx.chain_spec,
                &block.header,
                &block.body,
                opt_sc,
                now_secs,
            )
            .map_err(|e| {
                eyre::eyre!("block #{block_number} ({block_hash:?}) failed DA validation: {e}")
            })?
        };

        let included_hashes: Vec<H256> = block
            .body
            .transactions
            .iter()
            .map(|tx| tx.hash(&NativeCrypto))
            .collect();

        let blockchain = self.ctx.blockchain.clone();
        let block_for_exec = block.clone();
        tokio::task::spawn_blocking(move || blockchain.add_block_pipeline(block_for_exec, None))
            .await
            .map_err(|e| eyre::eyre!("block execution join error: {e}"))?
            .map_err(|e: ChainError| {
                eyre::eyre!("block #{block_number} ({block_hash:?}) rejected: {e}")
            })?;

        if !validated_sidecars.is_empty() {
            self.ctx
                .blob_sidecars
                .put(&self.ctx.store, block_number, block_hash, validated_sidecars.clone());
        }

        // Serialize canonical forkchoice evaluation & updates.
        let _fc_guard = self.ctx.forkchoice_lock.lock().await;

        let new_snap = self
            .ctx
            .snapshot_provider
            .snapshot(block_hash)
            .map_err(|e| eyre::eyre!("snapshot lookup after import failed: {e}"))?
            .ok_or_else(|| eyre::eyre!("missing snapshot after importing {block_hash:?}"))?;
        let new_td = self
            .ctx
            .store
            .get_block_total_difficulty(block_hash)
            .ok()
            .flatten()
            .unwrap_or(block.header.difficulty);

        let cur_head_num = self.ctx.store.get_latest_block_number().unwrap_or(0);
        let cur_head_hdr = self
            .ctx
            .store
            .get_block_header(cur_head_num)
            .ok()
            .flatten()
            .unwrap_or_else(|| self.ctx.chain_spec.genesis_header().clone());
        let cur_head_hash = cur_head_hdr.hash();
        let cur_justified = if self
            .ctx
            .chain_spec
            .is_plato_active_at_block(cur_head_hdr.number)
        {
            self.ctx
                .snapshot_provider
                .snapshot(cur_head_hash)
                .ok()
                .flatten()
                .map(|s| s.get_justified_number())
                .unwrap_or(0)
        } else {
            0
        };
        let new_justified = if self.ctx.chain_spec.is_plato_active_at_block(block_number) {
            new_snap.get_justified_number()
        } else {
            0
        };
        let cur_td = self
            .ctx
            .store
            .get_block_total_difficulty(cur_head_hash)
            .ok()
            .flatten()
            .unwrap_or(cur_head_hdr.difficulty);

        let incoming_fc =
            HeaderForForkchoice::from_header(&block.header, new_justified, new_td);
        let current_fc = HeaderForForkchoice::from_header(&cur_head_hdr, cur_justified, cur_td);

        let should_switch = block.header.parent_hash == cur_head_hash
            || BscForkChoiceRule::is_need_reorg(&incoming_fc, &current_fc);

        if !should_switch {
            return Ok(BlockImportStatus::ImportedSideFork {
                number: block_number,
                hash: block_hash,
            });
        }

        let (safe_hash, finalized_hash) = resolve_fcu_safe_and_finalized(
            &self.ctx.store,
            self.ctx.chain_spec.genesis_hash(),
            cur_head_hash,
            &block.header,
            block_hash,
            new_snap.vote_data.target_hash,
            new_snap.vote_data.source_hash,
        );

        apply_fork_choice_for_blockchain(
            &self.ctx.blockchain,
            block_hash,
            safe_hash,
            finalized_hash,
            None,
        )
        .await
        .map_err(|e| eyre::eyre!("apply_fork_choice failed at #{block_number}: {e:?}"))?;

        self.ctx.blockchain.set_synced();
        let maybe_sync = self.p2p_sync.read().unwrap().clone();
        if let Some(handle) = maybe_sync {
            handle
                .syncer
                .note_external_canonical_head(block_number)
                .await;
        }

        if !included_hashes.is_empty() {
            let _ = self
                .ctx
                .blockchain
                .mempool
                .remove_included_transactions(included_hashes.clone());
        }

        let (head_ver, _) = self.ctx.store.canonical_head_snapshot();
        self.ctx
            .notify_new_head_versioned(head_ver, block.header.clone());
        self.ctx.events.on_canonical_head_committed(
            &self.ctx.store,
            self.ctx.snapshot_provider.as_ref(),
            &self.ctx.vote_pool,
            &block.header,
        );

        // Cast & gossip a Fast Finality BLS vote if this node has an active validator BLS signer.
        if self.ctx.chain_spec.is_luban_active_at_block(block_number)
            && let Some(bls_signer) = &self.ctx.bls_signer
        {
            let voter_snap = self
                .ctx
                .snapshot_provider
                .snapshot(block.header.parent_hash)
                .ok()
                .flatten()
                .unwrap_or_else(|| new_snap.clone());
            let our_vote_addr = bls_signer.vote_address();
            let is_active_voter = voter_snap
                .validators_map
                .values()
                .any(|info| info.vote_addr == our_vote_addr);
            if is_active_voter {
                let (src_num, src_hash) =
                    new_snap.justified_number_and_hash(self.ctx.chain_spec.genesis_hash());
                if block_number > src_num {
                    let vote = bls_signer.sign_vote(VoteData {
                        source_number: src_num,
                        source_hash: src_hash,
                        target_number: block_number,
                        target_hash: block_hash,
                    });
                    let _ = self
                        .ctx
                        .vote_pool
                        .insert_verified(vote.clone(), block_number);
                    self.peers.broadcast_votes(vec![vote], None).await;
                }
            }
        }

        tracing::info!(
            "[bsc_import] imported canonical block={} hash={:?} coinbase={:?} txs={} gas_used={} justified={} finalized={}",
            block_number,
            block_hash,
            block.header.coinbase,
            block.body.transactions.len(),
            block.header.gas_used,
            new_snap.get_justified_number(),
            new_snap.get_finalized_number()
        );

        let raw_sidecars = if validated_sidecars.is_empty() {
            None
        } else {
            use ethrex_rlp::encode::RLPEncode;
            let mut buf = Vec::new();
            validated_sidecars.encode(&mut buf);
            Some(bytes::Bytes::from(buf))
        };
        self.peers
            .propagate_block(block, new_td, raw_sidecars, origin_peer)
            .await;

        Ok(BlockImportStatus::ImportedCanonical {
            number: block_number,
            hash: block_hash,
        })
    }
}

/// Resolves `(safe_hash, finalized_hash)` for [`apply_fork_choice_for_blockchain`] while clamping
/// any Fast Finality target older than the local canonical `SnapSync` horizon to `H256::zero()`
/// so missing ancient headers never fail `apply_fork_choice` with `ElementNotFound` / `Disconnected`.
fn resolve_fcu_safe_and_finalized(
    store: &Store,
    genesis_hash: H256,
    cur_head_hash: H256,
    head_header: &BlockHeader,
    head_hash: H256,
    raw_safe_hash: H256,
    raw_finalized_hash: H256,
) -> (H256, H256) {
    let mut branch_blocks: Vec<(u64, H256)> = Vec::new();
    let mut fork_point = head_header.number.saturating_sub(1);
    if head_header.parent_hash != cur_head_hash {
        let mut cursor_hash = head_header.parent_hash;
        for _ in 0..2_048 {
            let Some(hdr) = store.get_block_header_by_hash(cursor_hash).ok().flatten() else {
                fork_point = 0;
                break;
            };
            if store
                .get_canonical_block_hash_sync(hdr.number)
                .ok()
                .flatten()
                == Some(cursor_hash)
            {
                fork_point = hdr.number;
                break;
            }
            branch_blocks.push((hdr.number, cursor_hash));
            if hdr.number == 0 {
                fork_point = 0;
                break;
            }
            cursor_hash = hdr.parent_hash;
        }
    }

    let resolve_one = |raw: H256| -> Option<(u64, H256)> {
        let cand = if raw.is_zero() { genesis_hash } else { raw };
        if cand.is_zero() {
            return None;
        }
        if cand == head_hash {
            return Some((head_header.number, head_hash));
        }
        let hdr = store.get_block_header_by_hash(cand).ok().flatten()?;
        if hdr.number > head_header.number {
            return None;
        }
        if branch_blocks
            .iter()
            .any(|&(n, h)| n == hdr.number && h == cand)
        {
            return Some((hdr.number, cand));
        }
        if hdr.number <= fork_point
            && store
                .get_canonical_block_hash_sync(hdr.number)
                .ok()
                .flatten()
                == Some(cand)
        {
            return Some((hdr.number, cand));
        }
        None
    };

    let safe = resolve_one(raw_safe_hash);
    let mut finalized = resolve_one(raw_finalized_hash);
    if let (Some((f_num, _)), Some(s)) = (finalized, safe)
        && f_num > s.0
    {
        finalized = Some(s);
    }
    (
        safe.map_or(H256::zero(), |(_, h)| h),
        finalized.map_or(H256::zero(), |(_, h)| h),
    )
}
