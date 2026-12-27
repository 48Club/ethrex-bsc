//! Parlia [`SnapshotProvider`] trait and `Store`-backed LRU implementation with automatic
//! ancestor replay from genesis or nearest cached snapshot.

use std::{num::NonZeroUsize, sync::{Arc, Mutex}};

use ethereum_types::H256;
use ethrex_common::types::BlockHeader;
use ethrex_storage::Store;
use lru::LruCache;

use crate::{chainspec::BscChainSpec, hardforks::BscHardforks};

use super::{
    consensus::Parlia,
    error::ParliaConsensusError,
    snapshot::{EpochTransitionData, Snapshot},
};

/// Read/write access to Parlia [`Snapshot`]s indexed by block hash.
pub trait SnapshotProvider: Send + Sync + std::fmt::Debug {
    /// Looks up or reconstructs the [`Snapshot`] at `block_hash`.
    fn snapshot(&self, block_hash: H256) -> Result<Option<Snapshot>, ParliaConsensusError>;

    /// Caches `snapshot` under `snapshot.block_hash`.
    fn insert(&self, snapshot: Snapshot);

    /// Looks up a header by hash (used during delayed epoch checkpoint lookup & attestation checks).
    fn header_by_hash(&self, block_hash: H256) -> Option<BlockHeader>;
}

/// [`Store`]-backed [`SnapshotProvider`] maintaining a large in-memory LRU cache and replaying
/// missing ancestor headers back to genesis when needed.
pub struct DbSnapshotProvider {
    store: Store,
    parlia: Parlia,
    cache: Mutex<LruCache<H256, Snapshot>>,
}

impl std::fmt::Debug for DbSnapshotProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DbSnapshotProvider")
            .field("chain_id", &self.parlia.chain_spec().chain_id)
            .finish_non_exhaustive()
    }
}

impl DbSnapshotProvider {
    pub fn new(store: Store, chain_spec: Arc<BscChainSpec>, capacity: usize) -> Self {
        let cap = NonZeroUsize::new(capacity.max(64)).unwrap();
        let parlia = Parlia::new(chain_spec);
        let provider = Self {
            store,
            parlia,
            cache: Mutex::new(LruCache::new(cap)),
        };
        if let Ok(genesis_snap) = provider.build_genesis_snapshot() {
            provider.insert(genesis_snap);
        }
        provider
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    pub fn parlia(&self) -> &Parlia {
        &self.parlia
    }

    fn build_genesis_snapshot(&self) -> Result<Snapshot, ParliaConsensusError> {
        let spec = self.parlia.chain_spec();
        let genesis = spec.genesis_header();
        let is_luban = spec.is_luban_active_at_block(0);
        let is_bohr = spec.is_bohr_active_at_timestamp(0, genesis.timestamp);
        let (validators, vote_addrs) =
            self.parlia
                .parse_validators_from_header(genesis, spec.parlia.epoch)?;
        let turn_length = if is_bohr {
            self.parlia
                .get_turn_length_from_header(genesis, spec.parlia.epoch)?
        } else {
            Some(1)
        };
        let mut snap = Snapshot::new(
            validators,
            0,
            spec.genesis_hash(),
            spec.parlia.epoch,
            is_luban.then_some(vote_addrs),
        );
        snap.turn_length = turn_length;
        Ok(snap)
    }

    /// Walks back `count` ancestors starting from `start_parent_hash` (`count == 0` returns
    /// the header at `start_parent_hash`).
    pub fn ancestor_header(&self, mut hash: H256, mut steps_back: u64) -> Option<BlockHeader> {
        loop {
            let hdr = self.store.get_block_header_by_hash(hash).ok().flatten()?;
            if steps_back == 0 {
                return Some(hdr);
            }
            if hdr.number == 0 {
                return None;
            }
            hash = hdr.parent_hash;
            steps_back -= 1;
        }
    }

    /// Resolves delayed epoch checkpoint data when `header.number > 0` and
    /// `header.number % parent_snap.epoch_num == parent_snap.miner_history_check_len()`.
    pub fn resolve_epoch_transition(
        &self,
        header: &BlockHeader,
        parent_snap: &Snapshot,
    ) -> Result<Option<EpochTransitionData>, ParliaConsensusError> {
        let check_len = parent_snap.miner_history_check_len();
        if header.number == 0 || header.number % parent_snap.epoch_num != check_len {
            return Ok(None);
        }
        // Walk back `check_len` blocks from `header` (= `check_len - 1` steps from `header.parent_hash`,
        // or `header` itself if `check_len == 0`).
        let checkpoint_header = if check_len == 0 {
            header.clone()
        } else {
            self.ancestor_header(header.parent_hash, check_len - 1)
                .ok_or(ParliaConsensusError::MissingParentSnapshot(
                    header.parent_hash,
                ))?
        };
        let spec = self.parlia.chain_spec();
        let is_luban = spec.is_luban_active_at_block(checkpoint_header.number);
        let is_bohr = spec
            .is_bohr_active_at_timestamp(checkpoint_header.number, checkpoint_header.timestamp);
        let (validators, vote_addrs) = self
            .parlia
            .parse_validators_from_header(&checkpoint_header, parent_snap.epoch_num)?;
        let turn_length = if is_bohr {
            self.parlia
                .get_turn_length_from_header(&checkpoint_header, parent_snap.epoch_num)?
        } else {
            None
        };
        Ok(Some(EpochTransitionData {
            validators,
            vote_addrs: is_luban.then_some(vote_addrs),
            turn_length,
        }))
    }
}

impl SnapshotProvider for DbSnapshotProvider {
    fn snapshot(&self, block_hash: H256) -> Result<Option<Snapshot>, ParliaConsensusError> {
        if let Some(snap) = self.cache.lock().unwrap().get(&block_hash).cloned() {
            return Ok(Some(snap));
        }

        let spec = self.parlia.chain_spec();
        if block_hash == spec.genesis_hash() {
            let snap = self.build_genesis_snapshot()?;
            self.insert(snap.clone());
            return Ok(Some(snap));
        }

        // Walk ancestor chain until we hit a cached snapshot or genesis.
        let mut headers_to_apply: Vec<BlockHeader> = Vec::new();
        let mut cursor = block_hash;
        let mut base_snap = loop {
            if let Some(snap) = self.cache.lock().unwrap().get(&cursor).cloned() {
                break snap;
            }
            if cursor == spec.genesis_hash() {
                let snap = self.build_genesis_snapshot()?;
                self.insert(snap.clone());
                break snap;
            }
            let Some(hdr) = self
                .store
                .get_block_header_by_hash(cursor)
                .map_err(|e| ParliaConsensusError::Store(e.to_string()))?
            else {
                return Ok(None);
            };
            if hdr.number == 0 {
                if hdr.hash() == spec.genesis_hash() {
                    let snap = self.build_genesis_snapshot()?;
                    self.insert(snap.clone());
                    break snap;
                }
                return Ok(None);
            }
            cursor = hdr.parent_hash;
            headers_to_apply.push(hdr);
        };

        // Replay collected headers in ascending order.
        for hdr in headers_to_apply.into_iter().rev() {
            let proposer = self.parlia.recover_proposer(&hdr)?;
            let transition = self.resolve_epoch_transition(&hdr, &base_snap)?;
            let attestation = self
                .parlia
                .get_vote_attestation_from_header(&hdr, base_snap.epoch_num)?;
            let hdr_hash = hdr.hash();
            base_snap = base_snap.apply(
                proposer,
                hdr.number,
                hdr_hash,
                &hdr.extra_data,
                transition,
                attestation.as_ref(),
                spec.is_bohr_active_at_timestamp(hdr.number, hdr.timestamp),
                spec.is_lorentz_active_at_timestamp(hdr.number, hdr.timestamp),
                spec.is_maxwell_active_at_timestamp(hdr.number, hdr.timestamp),
                spec.is_fermi_active_at_timestamp(hdr.number, hdr.timestamp),
            )?;
            self.insert(base_snap.clone());
        }

        Ok(Some(base_snap))
    }

    fn insert(&self, snapshot: Snapshot) {
        self.cache
            .lock()
            .unwrap()
            .put(snapshot.block_hash, snapshot);
    }

    fn header_by_hash(&self, block_hash: H256) -> Option<BlockHeader> {
        self.store
            .get_block_header_by_hash(block_hash)
            .ok()
            .flatten()
    }
}
