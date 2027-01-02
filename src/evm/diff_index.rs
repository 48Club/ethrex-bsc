//! Opt-in (`--diffblock`) per-block account diff index backing `eth_getDiffAccounts` and
//! `eth_getDiffAccountsWithScope`.
//!
//! When `--diffblock` is disabled (the default), [`BscDiffManager::disabled`] performs zero
//! tracking, zero allocations, and zero disk writes on the block execution/import critical path.
//!
//! When enabled, newly executed blocks are inserted immediately into an in-memory LRU cache
//! (`1024` blocks, matching `go-bsc`'s `diffLayerCacheLimit`) and queued onto a bounded async
//! writer that batches `MISC_VALUES` puts and height-based retention pruning outside block import.

use std::{
    collections::{BTreeMap, HashMap},
    num::NonZeroUsize,
    sync::{Arc, Mutex},
    time::Duration,
};

use ethereum_types::{Address, H256, U256};
use ethrex_storage::Store;
use lru::LruCache;
use tokio::sync::{mpsc, oneshot};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

/// Default retention window when bare `--diffblock` is passed (matches `go-bsc` `DiffBlockFlag = 86400`).
pub const DEFAULT_DIFF_BLOCK_RETENTION: u64 = 86_400;
/// In-memory LRU capacity matching `go-bsc` `diffLayerCacheLimit = 1024`.
const DIFF_CACHE_CAPACITY: usize = 1_024;
/// Bounded queue depth between block execution and the async persistence worker.
const DIFF_WRITER_QUEUE_CAP: usize = 4_096;
/// Maximum number of blocks accumulated into one RocksDB write batch before flushing.
const DIFF_FLUSH_BATCH_SIZE: usize = 32;
/// Maximum interval between background batch flushes.
const DIFF_FLUSH_INTERVAL: Duration = Duration::from_millis(200);
/// Maximum number of expired block heights pruned per batch flush.
const DIFF_PRUNE_HEIGHTS_PER_BATCH: usize = 512;

const RECORD_VERSION: u8 = 0x01;
const KEY_PREFIX_DIFF: &[u8; 3] = b"df:";
const KEY_PREFIX_HEIGHT: &[u8; 3] = b"dh:";
const KEY_LOWEST_HEIGHT: &[u8] = b"dm:lowest";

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
    /// Non-empty-calldata transactions that produced at least one non-zero native balance delta.
    pub tx_balance_diffs: Vec<TxBalanceDiff>,
}

impl BlockDiffRecord {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            1 + 8 + 32 + 4 + self.dirty_accounts.len() * 20 + 4 + self.tx_balance_diffs.len() * 64,
        );
        out.push(RECORD_VERSION);
        out.extend_from_slice(&self.block_number.to_be_bytes());
        out.extend_from_slice(self.block_hash.as_bytes());

        out.extend_from_slice(&(self.dirty_accounts.len() as u32).to_be_bytes());
        for addr in &self.dirty_accounts {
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

        if read_byte(&mut pos)? != RECORD_VERSION {
            return None;
        }
        let block_number = read_u64(&mut pos)?;
        let block_hash = H256::from_slice(read_slice(&mut pos, 32)?);

        let dirty_len = read_u32(&mut pos)? as usize;
        let mut dirty_accounts = Vec::with_capacity(dirty_len.min(16_384));
        for _ in 0..dirty_len {
            dirty_accounts.push(Address::from_slice(read_slice(&mut pos, 20)?));
        }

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

enum DiffWriterCmd {
    Record(Arc<BlockDiffRecord>),
    Flush(oneshot::Sender<()>),
}

struct DiffManagerInner {
    retention_blocks: u64,
    cache: Arc<Mutex<LruCache<H256, Arc<BlockDiffRecord>>>>,
    writer_tx: mpsc::Sender<DiffWriterCmd>,
}

/// Handle managing opt-in persistent per-block account diff indexing (`--diffblock`).
#[derive(Clone, Default)]
pub struct BscDiffManager {
    inner: Option<Arc<DiffManagerInner>>,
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
        Self { inner: None }
    }

    /// Creates an enabled [`BscDiffManager`] and spawns its background batch writer + pruner task.
    pub fn spawn_tracked(
        store: Store,
        retention_blocks: u64,
        cancel: CancellationToken,
        tracker: &TaskTracker,
    ) -> Self {
        let cap = NonZeroUsize::new(DIFF_CACHE_CAPACITY).unwrap();
        let cache = Arc::new(Mutex::new(LruCache::new(cap)));
        let (writer_tx, writer_rx) = mpsc::channel(DIFF_WRITER_QUEUE_CAP);

        let worker_cache = cache.clone();
        tracker.spawn(async move {
            run_writer_loop(store, retention_blocks, worker_cache, writer_rx, cancel).await;
        });

        Self {
            inner: Some(Arc::new(DiffManagerInner {
                retention_blocks,
                cache,
                writer_tx,
            })),
        }
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.inner.is_some()
    }

    #[inline]
    pub fn retention_blocks(&self) -> Option<u64> {
        self.inner.as_ref().map(|i| i.retention_blocks)
    }

    /// Caches `record` immediately in the LRU and enqueues it for async batched persistence.
    /// Never blocks block execution on synchronous disk writes.
    pub fn record_block(&self, record: BlockDiffRecord) {
        let Some(inner) = &self.inner else {
            return;
        };
        let hash = record.block_hash;
        let arc = Arc::new(record);
        {
            let mut guard = inner.cache.lock().unwrap();
            guard.put(hash, arc.clone());
        }
        if let Err(err) = inner.writer_tx.try_send(DiffWriterCmd::Record(arc)) {
            match err {
                mpsc::error::TrySendError::Full(cmd) => {
                    tracing::warn!(
                        "[diff_index] async writer queue full; dropping persisted diff write for {hash:?}"
                    );
                    drop(cmd);
                }
                mpsc::error::TrySendError::Closed(_) => {}
            }
        }
    }

    /// Retrieves a [`BlockDiffRecord`] from the in-memory LRU or `Store` `MISC_VALUES`.
    pub fn get(&self, store: &Store, block_hash: H256) -> Option<Arc<BlockDiffRecord>> {
        let inner = self.inner.as_ref()?;
        if let Some(hit) = inner.cache.lock().unwrap().get(&block_hash).cloned() {
            return Some(hit);
        }
        let raw = store.get_misc_bytes(&diff_key(block_hash)).ok().flatten()?;
        let decoded = Arc::new(BlockDiffRecord::decode(&raw)?);
        inner.cache.lock().unwrap().put(block_hash, decoded.clone());
        Some(decoded)
    }

    /// Flushes all previously queued diff records to `Store` and waits for commit completion.
    pub async fn flush(&self) {
        let Some(inner) = &self.inner else {
            return;
        };
        let (tx, rx) = oneshot::channel();
        if inner.writer_tx.send(DiffWriterCmd::Flush(tx)).await.is_ok() {
            let _ = rx.await;
        }
    }
}

async fn run_writer_loop(
    store: Store,
    retention_blocks: u64,
    cache: Arc<Mutex<LruCache<H256, Arc<BlockDiffRecord>>>>,
    mut rx: mpsc::Receiver<DiffWriterCmd>,
    cancel: CancellationToken,
) {
    let mut pending: Vec<Arc<BlockDiffRecord>> = Vec::with_capacity(DIFF_FLUSH_BATCH_SIZE);
    let mut lowest_cursor: Option<u64> = store
        .get_misc_bytes(KEY_LOWEST_HEIGHT)
        .ok()
        .flatten()
        .and_then(|b| (b.len() == 8).then(|| u64::from_be_bytes(b.try_into().unwrap())));
    let mut highest_seen: u64 = 0;

    let mut ticker = tokio::time::interval(DIFF_FLUSH_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = cancel.cancelled() => {
                while let Ok(cmd) = rx.try_recv() {
                    match cmd {
                        DiffWriterCmd::Record(rec) => pending.push(rec),
                        DiffWriterCmd::Flush(done) => {
                            flush_batch(&store, retention_blocks, &cache, &mut pending, &mut lowest_cursor, &mut highest_seen).await;
                            let _ = done.send(());
                        }
                    }
                }
                flush_batch(&store, retention_blocks, &cache, &mut pending, &mut lowest_cursor, &mut highest_seen).await;
                break;
            }
            Some(cmd) = rx.recv() => {
                match cmd {
                    DiffWriterCmd::Record(rec) => {
                        pending.push(rec);
                        if pending.len() >= DIFF_FLUSH_BATCH_SIZE {
                            flush_batch(&store, retention_blocks, &cache, &mut pending, &mut lowest_cursor, &mut highest_seen).await;
                        }
                    }
                    DiffWriterCmd::Flush(done) => {
                        flush_batch(&store, retention_blocks, &cache, &mut pending, &mut lowest_cursor, &mut highest_seen).await;
                        let _ = done.send(());
                    }
                }
            }
            _ = ticker.tick() => {
                if !pending.is_empty() {
                    flush_batch(&store, retention_blocks, &cache, &mut pending, &mut lowest_cursor, &mut highest_seen).await;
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
    lowest_cursor: &mut Option<u64>,
    highest_seen: &mut u64,
) {
    if pending.is_empty() {
        return;
    }
    let batch = std::mem::take(pending);
    let store_clone = store.clone();
    let cache_clone = cache.clone();
    let cur_lowest = *lowest_cursor;
    let cur_highest = *highest_seen;

    let res = tokio::task::spawn_blocking(move || {
        persist_and_prune_batch(
            &store_clone,
            retention_blocks,
            &cache_clone,
            batch,
            cur_lowest,
            cur_highest,
        )
    })
    .await;

    match res {
        Ok(Ok((new_lowest, new_highest))) => {
            *lowest_cursor = new_lowest;
            *highest_seen = new_highest;
        }
        Ok(Err(err)) => {
            tracing::warn!("[diff_index] failed to persist diff batch: {err}");
        }
        Err(err) => {
            tracing::warn!("[diff_index] diff writer task join failed: {err}");
        }
    }
}

fn persist_and_prune_batch(
    store: &Store,
    retention_blocks: u64,
    cache: &Mutex<LruCache<H256, Arc<BlockDiffRecord>>>,
    batch: Vec<Arc<BlockDiffRecord>>,
    mut lowest_cursor: Option<u64>,
    mut highest_seen: u64,
) -> Result<(Option<u64>, u64), String> {
    let mut puts: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(batch.len() * 2 + 1);
    let mut deletes: Vec<Vec<u8>> = Vec::new();
    let mut hashes_by_height: BTreeMap<u64, Vec<H256>> = BTreeMap::new();

    for rec in &batch {
        if rec.block_number > highest_seen {
            highest_seen = rec.block_number;
        }
        lowest_cursor = Some(lowest_cursor.map_or(rec.block_number, |l| l.min(rec.block_number)));
        puts.push((diff_key(rec.block_hash), rec.encode()));
        hashes_by_height
            .entry(rec.block_number)
            .or_default()
            .push(rec.block_hash);
    }

    // Track in-batch merged height lists so pruning sees same-batch entries cleanly.
    let mut merged_heights: HashMap<u64, Vec<u8>> = HashMap::with_capacity(hashes_by_height.len());
    for (height, new_hashes) in hashes_by_height {
        let hk = height_key(height);
        let mut val = store.get_misc_bytes(&hk).ok().flatten().unwrap_or_default();
        for h in new_hashes {
            if !val.as_chunks::<32>().0.iter().any(|c| c == h.as_fixed_bytes()) {
                val.extend_from_slice(h.as_bytes());
            }
        }
        merged_heights.insert(height, val.clone());
        puts.push((hk, val));
    }

    // Prune blocks strictly older than `highest_seen.saturating_sub(retention_blocks)`.
    let cutoff = highest_seen.saturating_sub(retention_blocks);
    let mut evicted_hashes: Vec<H256> = Vec::new();
    if let Some(mut cursor) = lowest_cursor {
        let mut pruned = 0usize;
        while cursor < cutoff && pruned < DIFF_PRUNE_HEIGHTS_PER_BATCH {
            let hk = height_key(cursor);
            let raw = merged_heights
                .remove(&cursor)
                .or_else(|| store.get_misc_bytes(&hk).ok().flatten());
            if let Some(val) = raw {
                for chunk in val.as_chunks::<32>().0 {
                    let h = H256::from_slice(chunk);
                    deletes.push(diff_key(h));
                    evicted_hashes.push(h);
                }
                deletes.push(hk.clone());
                puts.retain(|(k, _)| k != &hk && !deletes.contains(k));
            }
            cursor = cursor.saturating_add(1);
            pruned += 1;
        }
        lowest_cursor = Some(cursor);
        puts.push((KEY_LOWEST_HEIGHT.to_vec(), cursor.to_be_bytes().to_vec()));
    }

    store
        .write_misc_batch(&puts, &deletes)
        .map_err(|e| e.to_string())?;

    if !evicted_hashes.is_empty() {
        let mut guard = cache.lock().unwrap();
        for h in evicted_hashes {
            let _ = guard.pop(&h);
        }
    }

    Ok((lowest_cursor, highest_seen))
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
    }

    #[tokio::test]
    async fn async_writer_persists_and_prunes_beyond_retention() {
        let store = Store::new("", EngineType::InMemory).unwrap();
        let cancel = CancellationToken::new();
        let tracker = TaskTracker::new();
        let mgr = BscDiffManager::spawn_tracked(store.clone(), 2, cancel.clone(), &tracker);

        for n in 1u64..=6 {
            let rec = BlockDiffRecord {
                block_number: n,
                block_hash: H256::from_low_u64_be(n),
                dirty_accounts: vec![Address::from_low_u64_be(n)],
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
        assert_eq!(
            store.get_misc_bytes(KEY_LOWEST_HEIGHT).unwrap(),
            Some(4u64.to_be_bytes().to_vec())
        );

        cancel.cancel();
        tracker.close();
        tracker.wait().await;
    }
}
