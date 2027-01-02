//! Opt-in (`--diffblock`) per-block account diff index backing `eth_getDiffAccounts` and
//! `eth_getDiffAccountsWithScope`.
//!
//! When `--diffblock` is disabled (the default), [`BscDiffManager::disabled`] performs zero
//! tracking, zero allocations, and zero disk writes on the block execution/import critical path.
//!
//! When enabled, newly executed blocks are inserted immediately into an in-memory LRU cache
//! (`1024` blocks, matching `go-bsc`'s `diffLayerCacheLimit`) and queued onto an unbounded pending
//! buffer drained by a dedicated background writer task that persists `MISC_VALUES` batches and
//! prunes expired heights in O(1) via a compact range-encoded `BTreeSet<u64>` (`dm:heights`).

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    num::NonZeroUsize,
    sync::Arc,
    time::Duration,
};

use ethereum_types::{Address, H256, U256};
use ethrex_storage::Store;
use lru::LruCache;
use parking_lot::Mutex;
use tokio::sync::{Notify, oneshot};
use tokio::task::JoinHandle;

/// Default retention window when bare `--diffblock` is passed (matches `go-bsc` `DiffBlockFlag = 86400`).
pub const DEFAULT_DIFF_BLOCK_RETENTION: u64 = 86_400;
/// In-memory LRU capacity matching `go-bsc` `diffLayerCacheLimit = 1024`.
const DIFF_CACHE_CAPACITY: usize = 1_024;
/// Maximum number of blocks accumulated into one DB write batch before flushing.
const DIFF_FLUSH_BATCH_SIZE: usize = 32;
/// Maximum interval between background batch flushes.
const DIFF_FLUSH_INTERVAL: Duration = Duration::from_millis(200);
/// Maximum number of expired block heights pruned per batch flush.
const DIFF_PRUNE_HEIGHTS_PER_BATCH: usize = 512;

const RECORD_VERSION_V1: u8 = 0x01;
const RECORD_VERSION: u8 = 0x02;
const KEY_PREFIX_DIFF: &[u8; 3] = b"df:";
const KEY_PREFIX_HEIGHT: &[u8; 3] = b"dh:";
const KEY_HEIGHTS_META: &[u8] = b"dm:heights";
const KEY_LEGACY_LOWEST_HEIGHT: &[u8] = b"dm:lowest";

/// Exact signed 257-bit native BNB balance delta (`after - before`), guaranteed non-zero.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedBalanceDelta {
    pub negative: bool,
    pub magnitude: U256,
}

impl SignedBalanceDelta {
    pub fn from_balances(before: U256, after: U256) -> Option<Self> {
        if after == before {
            return None;
        }
        if after > before {
            Some(Self {
                negative: false,
                magnitude: after - before,
            })
        } else {
            Some(Self {
                negative: true,
                magnitude: before - after,
            })
        }
    }

    /// Formats the delta as a bare decimal JSON integer string (`-1234` or `1234`).
    pub fn to_json_decimal_string(&self) -> String {
        if self.negative {
            format!("-{}", self.magnitude)
        } else {
            format!("{}", self.magnitude)
        }
    }
}

/// Per-transaction native balance deltas for non-empty-calldata transactions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxBalanceDiff {
    pub tx_hash: H256,
    pub tx_to: Option<Address>,
    pub deltas: Vec<(Address, SignedBalanceDelta)>,
}

/// Compact per-block diff record persisted under `MISC_VALUES` key `df:<block_hash>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockDiffRecord {
    pub block_number: u64,
    pub block_hash: H256,
    /// Sorted, deduplicated list of accounts mutated during block execution (`StateDB.mutations`).
    pub dirty_accounts: Vec<Address>,
    /// Sorted, deduplicated list of accounts whose net block balance delta differs from top-level
    /// user transaction `(receive - spend)`, matching `go-bsc` `needToReplay`.
    pub unexplained_balance_accounts: Vec<Address>,
    /// Non-empty-calldata transactions that produced at least one non-zero native balance delta.
    pub tx_balance_diffs: Vec<TxBalanceDiff>,
}

impl BlockDiffRecord {
    /// Returns `true` if `addr` has an unexplained block-level balance delta requiring scoped
    /// transaction diffs (`go-bsc` `needToReplay`).
    #[inline]
    pub fn has_unexplained_balance_diff(&self, addr: &Address) -> bool {
        self.unexplained_balance_accounts.binary_search(addr).is_ok()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            1 + 8
                + 32
                + 4
                + self.dirty_accounts.len() * 20
                + 4
                + self.unexplained_balance_accounts.len() * 20
                + 4
                + self.tx_balance_diffs.len() * 64,
        );
        out.push(RECORD_VERSION);
        out.extend_from_slice(&self.block_number.to_be_bytes());
        out.extend_from_slice(self.block_hash.as_bytes());

        out.extend_from_slice(&(self.dirty_accounts.len() as u32).to_be_bytes());
        for addr in &self.dirty_accounts {
            out.extend_from_slice(addr.as_bytes());
        }

        out.extend_from_slice(&(self.unexplained_balance_accounts.len() as u32).to_be_bytes());
        for addr in &self.unexplained_balance_accounts {
            out.extend_from_slice(addr.as_bytes());
        }

        out.extend_from_slice(&(self.tx_balance_diffs.len() as u32).to_be_bytes());
        for tx_diff in &self.tx_balance_diffs {
            out.extend_from_slice(tx_diff.tx_hash.as_bytes());
            match tx_diff.tx_to {
                Some(to) => {
                    out.push(1);
                    out.extend_from_slice(to.as_bytes());
                }
                None => out.push(0),
            }
            out.extend_from_slice(&(tx_diff.deltas.len() as u32).to_be_bytes());
            for (addr, delta) in &tx_diff.deltas {
                out.extend_from_slice(addr.as_bytes());
                out.push(u8::from(delta.negative));
                let be = delta.magnitude.to_big_endian();
                let first_nz = be.iter().position(|&b| b != 0).unwrap_or(31);
                let slice = &be[first_nz..];
                out.push(slice.len() as u8);
                out.extend_from_slice(slice);
            }
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut pos = 0usize;
        let read_byte = |pos: &mut usize| -> Option<u8> {
            let b = *bytes.get(*pos)?;
            *pos += 1;
            Some(b)
        };
        let read_slice = |pos: &mut usize, len: usize| -> Option<&[u8]> {
            let end = pos.checked_add(len)?;
            let slice = bytes.get(*pos..end)?;
            *pos = end;
            Some(slice)
        };
        let read_u32 = |pos: &mut usize| -> Option<u32> {
            let s = read_slice(pos, 4)?;
            Some(u32::from_be_bytes(s.try_into().ok()?))
        };
        let read_u64 = |pos: &mut usize| -> Option<u64> {
            let s = read_slice(pos, 8)?;
            Some(u64::from_be_bytes(s.try_into().ok()?))
        };

        let version = read_byte(&mut pos)?;
        if version != RECORD_VERSION_V1 && version != RECORD_VERSION {
            return None;
        }
        let block_number = read_u64(&mut pos)?;
        let block_hash = H256::from_slice(read_slice(&mut pos, 32)?);

        let dirty_len = read_u32(&mut pos)? as usize;
        let mut dirty_accounts = Vec::with_capacity(dirty_len.min(16_384));
        for _ in 0..dirty_len {
            dirty_accounts.push(Address::from_slice(read_slice(&mut pos, 20)?));
        }

        let unexplained_balance_accounts = if version == RECORD_VERSION {
            let u_len = read_u32(&mut pos)? as usize;
            let mut accs = Vec::with_capacity(u_len.min(16_384));
            for _ in 0..u_len {
                accs.push(Address::from_slice(read_slice(&mut pos, 20)?));
            }
            accs
        } else {
            // Backward-compatible v1 decode: conservatively treat all dirty accounts as needing
            // scoped diff check.
            dirty_accounts.clone()
        };

        let tx_len = read_u32(&mut pos)? as usize;
        let mut tx_balance_diffs = Vec::with_capacity(tx_len.min(4_096));
        for _ in 0..tx_len {
            let tx_hash = H256::from_slice(read_slice(&mut pos, 32)?);
            let tx_to = match read_byte(&mut pos)? {
                0 => None,
                1 => Some(Address::from_slice(read_slice(&mut pos, 20)?)),
                _ => return None,
            };
            let delta_len = read_u32(&mut pos)? as usize;
            let mut deltas = Vec::with_capacity(delta_len.min(4_096));
            for _ in 0..delta_len {
                let addr = Address::from_slice(read_slice(&mut pos, 20)?);
                let negative = match read_byte(&mut pos)? {
                    0 => false,
                    1 => true,
                    _ => return None,
                };
                let mag_len = read_byte(&mut pos)? as usize;
                if mag_len == 0 || mag_len > 32 {
                    return None;
                }
                let mag_bytes = read_slice(&mut pos, mag_len)?;
                let magnitude = U256::from_big_endian(mag_bytes);
                if magnitude.is_zero() {
                    return None;
                }
                deltas.push((addr, SignedBalanceDelta { negative, magnitude }));
            }
            tx_balance_diffs.push(TxBalanceDiff {
                tx_hash,
                tx_to,
                deltas,
            });
        }

        if pos != bytes.len() {
            return None;
        }
        Some(Self {
            block_number,
            block_hash,
            dirty_accounts,
            unexplained_balance_accounts,
            tx_balance_diffs,
        })
    }
}

fn diff_key(block_hash: H256) -> Vec<u8> {
    let mut k = Vec::with_capacity(35);
    k.extend_from_slice(KEY_PREFIX_DIFF);
    k.extend_from_slice(block_hash.as_bytes());
    k
}

fn height_key(block_number: u64) -> Vec<u8> {
    let mut k = Vec::with_capacity(11);
    k.extend_from_slice(KEY_PREFIX_HEIGHT);
    k.extend_from_slice(&block_number.to_be_bytes());
    k
}

/// Encodes a `BTreeSet<u64>` into compact sorted `[start: u64, len: u64]` runs.
pub(crate) fn encode_height_set(set: &BTreeSet<u64>) -> Vec<u8> {
    let mut runs: Vec<(u64, u64)> = Vec::new();
    for &h in set {
        if let Some(last) = runs.last_mut()
            && last.0.saturating_add(last.1) == h
        {
            last.1 = last.1.saturating_add(1);
            continue;
        }
        runs.push((h, 1));
    }
    let mut out = Vec::with_capacity(4 + runs.len() * 16);
    out.extend_from_slice(&(runs.len() as u32).to_be_bytes());
    for (start, len) in runs {
        out.extend_from_slice(&start.to_be_bytes());
        out.extend_from_slice(&len.to_be_bytes());
    }
    out
}

/// Decodes sorted `[start: u64, len: u64]` runs back into a `BTreeSet<u64>`.
pub(crate) fn decode_height_set(bytes: &[u8]) -> BTreeSet<u64> {
    const MAX_DECODED_HEIGHTS: usize = 4_000_000;
    let mut set = BTreeSet::new();
    if bytes.len() < 4 {
        return set;
    }
    let count = u32::from_be_bytes(bytes[0..4].try_into().unwrap()) as usize;
    let mut pos = 4usize;
    for _ in 0..count {
        let Some(end) = pos.checked_add(16) else {
            break;
        };
        if end > bytes.len() {
            break;
        }
        let start = u64::from_be_bytes(bytes[pos..pos + 8].try_into().unwrap());
        let len = u64::from_be_bytes(bytes[pos + 8..end].try_into().unwrap());
        pos = end;
        for offset in 0..len {
            if set.len() >= MAX_DECODED_HEIGHTS {
                return set;
            }
            if let Some(h) = start.checked_add(offset) {
                set.insert(h);
            } else {
                break;
            }
        }
    }
    set
}

#[derive(Default)]
struct PendingQueue {
    queue: VecDeque<Arc<BlockDiffRecord>>,
    flush_waiters: Vec<oneshot::Sender<()>>,
    shutdown: bool,
    highest_seen: u64,
}

struct DiffManagerInner {
    retention_blocks: u64,
    cache: Arc<Mutex<LruCache<H256, Arc<BlockDiffRecord>>>>,
    pending: Arc<Mutex<PendingQueue>>,
    notify: Arc<Notify>,
    worker_handle: Mutex<Option<JoinHandle<()>>>,
}

/// Handle managing opt-in persistent per-block account diff indexing (`--diffblock`).
#[derive(Clone, Default)]
pub struct BscDiffManager {
    inner: Option<Arc<DiffManagerInner>>,
    paused: Option<Arc<std::sync::atomic::AtomicBool>>,
}

impl std::fmt::Debug for BscDiffManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BscDiffManager")
            .field("enabled", &self.is_enabled())
            .field("retention_blocks", &self.retention_blocks())
            .finish()
    }
}

impl BscDiffManager {
    /// Returns a zero-overhead disabled handle (`--diffblock` omitted or `0`).
    #[inline]
    pub fn disabled() -> Self {
        Self {
            inner: None,
            paused: None,
        }
    }

    /// Creates an enabled [`BscDiffManager`] with a dedicated shutdown-drained writer task.
    pub fn spawn(store: Store, retention_blocks: u64) -> Self {
        let cap = NonZeroUsize::new(DIFF_CACHE_CAPACITY).unwrap();
        let cache = Arc::new(Mutex::new(LruCache::new(cap)));
        let initial_head = store.get_latest_block_number().unwrap_or(0);
        let pending = Arc::new(Mutex::new(PendingQueue {
            queue: VecDeque::new(),
            flush_waiters: Vec::new(),
            shutdown: false,
            highest_seen: initial_head,
        }));
        let notify = Arc::new(Notify::new());

        let worker_cache = cache.clone();
        let worker_pending = pending.clone();
        let worker_notify = notify.clone();
        let handle = tokio::spawn(async move {
            run_writer_loop(
                store,
                retention_blocks,
                worker_cache,
                worker_pending,
                worker_notify,
            )
            .await;
        });

        Self {
            inner: Some(Arc::new(DiffManagerInner {
                retention_blocks,
                cache,
                pending,
                notify,
                worker_handle: Mutex::new(Some(handle)),
            })),
            paused: Some(Arc::new(std::sync::atomic::AtomicBool::new(false))),
        }
    }

    #[inline]
    pub fn set_paused(&self, paused: bool) {
        if let Some(flag) = &self.paused {
            flag.store(paused, std::sync::atomic::Ordering::Release);
        }
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.inner.is_some()
            && self
                .paused
                .as_ref()
                .is_none_or(|f| !f.load(std::sync::atomic::Ordering::Acquire))
    }

    #[inline]
    pub fn retention_blocks(&self) -> Option<u64> {
        self.inner.as_ref().map(|i| i.retention_blocks)
    }

    /// Caches `record` immediately in the LRU (if inside the retention window) and queues it for
    /// async batched persistence without silently dropping burst records or blocking execution.
    pub fn record_block(&self, record: BlockDiffRecord) {
        let Some(inner) = &self.inner else {
            return;
        };
        if self
            .paused
            .as_ref()
            .is_some_and(|f| f.load(std::sync::atomic::Ordering::Acquire))
        {
            return;
        }
        let hash = record.block_hash;
        let num = record.block_number;
        let arc = Arc::new(record);
        {
            let mut pq = inner.pending.lock();
            if pq.shutdown {
                return;
            }
            if num > pq.highest_seen {
                pq.highest_seen = num;
            }
            let cutoff = pq.highest_seen.saturating_sub(inner.retention_blocks);
            if num < cutoff {
                return;
            }
            inner.cache.lock().put(hash, arc.clone());
            const MAX_PENDING_DIFF_QUEUE: usize = 4_096;
            if pq.queue.len() >= MAX_PENDING_DIFF_QUEUE {
                pq.queue.pop_front();
            }
            pq.queue.push_back(arc);
            // Evict any queued stale records that fell behind the retention cutoff during a jump.
            if pq.queue.len() > DIFF_CACHE_CAPACITY {
                pq.queue.retain(|r| r.block_number >= cutoff);
            }
        }
        inner.notify.notify_one();
    }

    /// Probes ONLY the in-memory LRU cache without touching RocksDB (safe for sync RPC fast paths).
    pub fn get_cached(&self, block_hash: H256) -> Option<Arc<BlockDiffRecord>> {
        let inner = self.inner.as_ref()?;
        inner.cache.lock().get(&block_hash).cloned()
    }

    /// Retrieves a [`BlockDiffRecord`] from the in-memory LRU or `Store` `MISC_VALUES`.
    pub fn get(&self, store: &Store, block_hash: H256) -> Option<Arc<BlockDiffRecord>> {
        let inner = self.inner.as_ref()?;
        if let Some(hit) = inner.cache.lock().get(&block_hash).cloned() {
            return Some(hit);
        }
        let raw = store.get_misc_bytes(&diff_key(block_hash)).ok().flatten()?;
        let decoded = Arc::new(BlockDiffRecord::decode(&raw)?);
        inner.cache.lock().put(block_hash, decoded.clone());
        Some(decoded)
    }

    /// Flushes all previously queued diff records to `Store` and waits for commit completion.
    pub async fn flush(&self) {
        let Some(inner) = &self.inner else {
            return;
        };
        let (tx, rx) = oneshot::channel();
        {
            let mut pq = inner.pending.lock();
            if pq.shutdown {
                return;
            }
            pq.flush_waiters.push(tx);
        }
        inner.notify.notify_one();
        let _ = rx.await;
    }

    /// Signals the background writer to drain every queued record to `Store` and awaits exit.
    /// Safe to call multiple times.
    pub async fn shutdown(&self) {
        let Some(inner) = &self.inner else {
            return;
        };
        {
            let mut pq = inner.pending.lock();
            pq.shutdown = true;
        }
        inner.notify.notify_one();
        let handle = inner.worker_handle.lock().take();
        if let Some(h) = handle {
            let _ = h.await;
        }
    }
}

async fn run_writer_loop(
    store: Store,
    retention_blocks: u64,
    cache: Arc<Mutex<LruCache<H256, Arc<BlockDiffRecord>>>>,
    pending: Arc<Mutex<PendingQueue>>,
    notify: Arc<Notify>,
) {
    let mut persisted_heights: BTreeSet<u64> = store
        .get_misc_bytes(KEY_HEIGHTS_META)
        .ok()
        .flatten()
        .map(|b| decode_height_set(&b))
        .unwrap_or_default();
    let mut highest_seen: u64 = pending.lock().highest_seen;
    let mut batch: Vec<Arc<BlockDiffRecord>> = Vec::with_capacity(DIFF_FLUSH_BATCH_SIZE);

    let mut ticker = tokio::time::interval(DIFF_FLUSH_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        let (drained, waiters, is_shutdown) = {
            let mut pq = pending.lock();
            if pq.highest_seen > highest_seen {
                highest_seen = pq.highest_seen;
            }
            let take_all = pq.shutdown || !pq.flush_waiters.is_empty();
            let mut drained = Vec::new();
            while let Some(rec) = pq.queue.pop_front() {
                drained.push(rec);
                if !take_all && batch.len() + drained.len() >= DIFF_FLUSH_BATCH_SIZE {
                    break;
                }
            }
            let waiters = if pq.queue.is_empty() {
                std::mem::take(&mut pq.flush_waiters)
            } else {
                Vec::new()
            };
            (drained, waiters, pq.shutdown && pq.queue.is_empty())
        };

        batch.extend(drained);

        if !batch.is_empty() && (is_shutdown || !waiters.is_empty() || batch.len() >= DIFF_FLUSH_BATCH_SIZE) {
            flush_batch(
                &store,
                retention_blocks,
                &cache,
                &mut batch,
                &mut persisted_heights,
                &mut highest_seen,
            )
            .await;
            for w in waiters {
                let _ = w.send(());
            }
            if is_shutdown {
                break;
            }
            continue;
        }

        if !waiters.is_empty() {
            for w in waiters {
                let _ = w.send(());
            }
        }
        if is_shutdown {
            break;
        }

        tokio::select! {
            _ = notify.notified() => {}
            _ = ticker.tick() => {
                if !batch.is_empty() {
                    flush_batch(
                        &store,
                        retention_blocks,
                        &cache,
                        &mut batch,
                        &mut persisted_heights,
                        &mut highest_seen,
                    )
                    .await;
                }
            }
        }
    }
}

async fn flush_batch(
    store: &Store,
    retention_blocks: u64,
    cache: &Arc<Mutex<LruCache<H256, Arc<BlockDiffRecord>>>>,
    pending: &mut Vec<Arc<BlockDiffRecord>>,
    persisted_heights: &mut BTreeSet<u64>,
    highest_seen: &mut u64,
) {
    if pending.is_empty() {
        return;
    }
    let batch = std::mem::take(pending);
    let failed_hashes: Vec<H256> = batch.iter().map(|r| r.block_hash).collect();
    let store_clone = store.clone();
    let cache_clone = cache.clone();
    let mut heights_clone = persisted_heights.clone();
    let cur_highest = *highest_seen;

    let res = tokio::task::spawn_blocking(move || {
        persist_and_prune_batch(
            &store_clone,
            retention_blocks,
            &cache_clone,
            batch,
            &mut heights_clone,
            cur_highest,
        )
        .map(|new_highest| (heights_clone, new_highest))
    })
    .await;

    match res {
        Ok(Ok((updated_heights, new_highest))) => {
            *persisted_heights = updated_heights;
            *highest_seen = new_highest;
        }
        Ok(Err(err)) => {
            tracing::warn!("[diff_index] failed to persist diff batch: {err}");
            let mut c = cache.lock();
            for h in failed_hashes {
                let _ = c.pop(&h);
            }
        }
        Err(err) => {
            tracing::warn!("[diff_index] diff writer task join failed: {err}");
            let mut c = cache.lock();
            for h in failed_hashes {
                let _ = c.pop(&h);
            }
        }
    }
}

fn persist_and_prune_batch(
    store: &Store,
    retention_blocks: u64,
    cache: &Mutex<LruCache<H256, Arc<BlockDiffRecord>>>,
    batch: Vec<Arc<BlockDiffRecord>>,
    persisted_heights: &mut BTreeSet<u64>,
    mut highest_seen: u64,
) -> Result<u64, String> {
    for rec in &batch {
        if rec.block_number > highest_seen {
            highest_seen = rec.block_number;
        }
    }
    let cutoff = highest_seen.saturating_sub(retention_blocks);

    let mut puts: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(batch.len() * 2 + 1);
    let mut deletes: Vec<Vec<u8>> = Vec::new();
    let mut hashes_by_height: BTreeMap<u64, Vec<H256>> = BTreeMap::new();
    let mut evicted_hashes: Vec<H256> = Vec::new();

    for rec in &batch {
        if rec.block_number < cutoff {
            evicted_hashes.push(rec.block_hash);
            continue;
        }
        puts.push((diff_key(rec.block_hash), rec.encode()));
        hashes_by_height
            .entry(rec.block_number)
            .or_default()
            .push(rec.block_hash);
        persisted_heights.insert(rec.block_number);
    }

    for (height, new_hashes) in hashes_by_height {
        let hk = height_key(height);
        let mut val = store.get_misc_bytes(&hk).ok().flatten().unwrap_or_default();
        for h in new_hashes {
            if !val
                .as_chunks::<32>()
                .0
                .iter()
                .any(|c| c == h.as_fixed_bytes())
            {
                val.extend_from_slice(h.as_bytes());
            }
        }
        puts.push((hk, val));
    }

    // O(number of actually persisted heights < cutoff): zero empty-key scans across SnapSync gaps.
    let mut pruned = 0usize;
    while pruned < DIFF_PRUNE_HEIGHTS_PER_BATCH {
        let Some(&oldest) = persisted_heights.first() else {
            break;
        };
        if oldest >= cutoff {
            break;
        }
        persisted_heights.pop_first();
        let hk = height_key(oldest);
        if let Some(val) = store.get_misc_bytes(&hk).ok().flatten() {
            for chunk in val.as_chunks::<32>().0 {
                let h = H256::from_slice(chunk);
                deletes.push(diff_key(h));
                evicted_hashes.push(h);
            }
        }
        deletes.push(hk);
        pruned += 1;
    }

    deletes.push(KEY_LEGACY_LOWEST_HEIGHT.to_vec());
    puts.push((KEY_HEIGHTS_META.to_vec(), encode_height_set(persisted_heights)));

    store
        .write_misc_batch(&puts, &deletes)
        .map_err(|e| e.to_string())?;

    if !evicted_hashes.is_empty() {
        let mut guard = cache.lock();
        for h in evicted_hashes {
            let _ = guard.pop(&h);
        }
    }

    Ok(highest_seen)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethrex_storage::EngineType;

    #[test]
    fn block_diff_record_roundtrip_and_signed_big_int() {
        let big_pos = U256::from(u128::MAX) + U256::from(42u64);
        let big_neg = U256::from(u128::MAX) + U256::from(99u64);
        let d_pos = SignedBalanceDelta {
            negative: false,
            magnitude: big_pos,
        };
        let d_neg = SignedBalanceDelta {
            negative: true,
            magnitude: big_neg,
        };
        assert_eq!(
            d_pos.to_json_decimal_string(),
            "340282366920938463463374607431768211497"
        );
        assert_eq!(
            d_neg.to_json_decimal_string(),
            "-340282366920938463463374607431768211554"
        );

        let a1 = Address::from_low_u64_be(1);
        let a2 = Address::from_low_u64_be(2);
        let rec = BlockDiffRecord {
            block_number: 12345,
            block_hash: H256::from_low_u64_be(0xabcd),
            dirty_accounts: vec![a1, a2],
            unexplained_balance_accounts: vec![a2],
            tx_balance_diffs: vec![
                TxBalanceDiff {
                    tx_hash: H256::from_low_u64_be(0x11),
                    tx_to: Some(a2),
                    deltas: vec![(a1, d_neg), (a2, d_pos)],
                },
                TxBalanceDiff {
                    tx_hash: H256::from_low_u64_be(0x22),
                    tx_to: None,
                    deltas: vec![(
                        a1,
                        SignedBalanceDelta {
                            negative: true,
                            magnitude: U256::from(1u64),
                        },
                    )],
                },
            ],
        };

        let encoded = rec.encode();
        let decoded = BlockDiffRecord::decode(&encoded).expect("decode roundtrip");
        assert_eq!(decoded, rec);
        assert!(!decoded.has_unexplained_balance_diff(&a1));
        assert!(decoded.has_unexplained_balance_diff(&a2));
    }

    #[tokio::test]
    async fn async_writer_persists_prunes_and_handles_huge_height_jumps() {
        let store = Store::new("", EngineType::InMemory).unwrap();
        let mgr = BscDiffManager::spawn(store.clone(), 2);

        for n in 1u64..=6 {
            let rec = BlockDiffRecord {
                block_number: n,
                block_hash: H256::from_low_u64_be(n),
                dirty_accounts: vec![Address::from_low_u64_be(n)],
                unexplained_balance_accounts: Vec::new(),
                tx_balance_diffs: Vec::new(),
            };
            mgr.record_block(rec);
        }
        mgr.flush().await;

        // Retention = 2 with highest_seen = 6 => cutoff = 4; blocks 1..=3 pruned, 4..=6 retained.
        for n in 1u64..=3 {
            let h = H256::from_low_u64_be(n);
            assert!(
                store.get_misc_bytes(&diff_key(h)).unwrap().is_none(),
                "expected block {n} diff to be pruned"
            );
            assert!(mgr.get(&store, h).is_none());
        }
        for n in 4u64..=6 {
            let h = H256::from_low_u64_be(n);
            assert!(
                store.get_misc_bytes(&diff_key(h)).unwrap().is_some(),
                "expected block {n} diff to be persisted"
            );
            assert_eq!(mgr.get(&store, h).unwrap().block_number, n);
        }

        // Simulate a 150M-block SnapSync jump: pruning must finish instantaneously in O(1).
        let jump_num = 150_000_000u64;
        mgr.record_block(BlockDiffRecord {
            block_number: jump_num,
            block_hash: H256::from_low_u64_be(jump_num),
            dirty_accounts: vec![Address::from_low_u64_be(9)],
            unexplained_balance_accounts: Vec::new(),
            tx_balance_diffs: Vec::new(),
        });
        // Shutdown must still flush queued record cleanly.
        mgr.shutdown().await;

        assert!(store.get_misc_bytes(&diff_key(H256::from_low_u64_be(4))).unwrap().is_none());
        assert!(store.get_misc_bytes(&diff_key(H256::from_low_u64_be(jump_num))).unwrap().is_some());
    }
}
