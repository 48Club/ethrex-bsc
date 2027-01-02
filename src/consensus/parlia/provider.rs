//! Parlia [`SnapshotProvider`] trait and `Store`-backed LRU implementation with automatic
//! ancestor replay from genesis or nearest cached snapshot.

use std::{num::NonZeroUsize, sync::Arc};

use ethereum_types::H256;
use ethrex_common::types::BlockHeader;
use ethrex_storage::Store;
use lru::LruCache;
use parking_lot::Mutex;

use crate::{
    chainspec::BscChainSpec,
    hardforks::{BscHardfork, BscHardforks, ForkCondition},
};

use super::{
    consensus::Parlia,
    constants::{DEFAULT_EPOCH_LENGTH, LORENTZ_EPOCH_LENGTH, MAXWELL_EPOCH_LENGTH},
    error::ParliaConsensusError,
    snapshot::{EpochTransitionData, Snapshot, block_interval_ms},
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

    /// Returns the active Parlia epoch length (`200`, `500`, or `1000`) at `(number, timestamp)`,
    /// matching `go-bsc` `snapshot.go:351-360` where `EpochLength` only switches at a boundary
    /// block `B` (`B % new_epoch == 0`) when block `B - 1` already had the fork active.
    pub fn epoch_length_at(&self, number: u64, timestamp: u64) -> u64 {
        let spec = self.parlia.chain_spec();
        if spec.parlia.epoch != DEFAULT_EPOCH_LENGTH {
            return spec.parlia.epoch;
        }
        let fork_epoch_active = |fork: BscHardfork, new_epoch: u64, is_active: fn(&BscChainSpec, u64, u64) -> bool| -> bool {
            if !is_active(spec, number, timestamp) {
                return false;
            }
            let anchor = (number / new_epoch) * new_epoch;
            if anchor == 0 {
                return false;
            }
            match self.store.get_block_header(anchor - 1).ok().flatten() {
                Some(prev) => is_active(spec, prev.number, prev.timestamp),
                None => match spec.hardforks.fork(fork) {
                    ForkCondition::Timestamp(fork_ts) => timestamp >= fork_ts.saturating_add(3_600),
                    ForkCondition::Block(fork_blk) => anchor > fork_blk,
                    ForkCondition::Never => false,
                },
            }
        };
        if fork_epoch_active(
            BscHardfork::Maxwell,
            MAXWELL_EPOCH_LENGTH,
            |s, n, t| s.is_maxwell_active_at_timestamp(n, t),
        ) {
            MAXWELL_EPOCH_LENGTH
        } else if fork_epoch_active(
            BscHardfork::Lorentz,
            LORENTZ_EPOCH_LENGTH,
            |s, n, t| s.is_lorentz_active_at_timestamp(n, t),
        ) {
            LORENTZ_EPOCH_LENGTH
        } else {
            DEFAULT_EPOCH_LENGTH
        }
    }

    /// Bootstraps a Parlia [`Snapshot`] directly from two consecutive ancestor epoch checkpoint
    /// headers `(e_prev2, e_base)` inside `headers_desc` (newest -> oldest), eliminating the need
    /// to walk back to Genesis `#0` after `SnapSync` or on pruned-history BSC nodes.
    ///
    /// Returns `(base_snap_at_switch_block, remaining_newer_headers_desc)`.
    fn try_bootstrap_from_epoch_checkpoints(
        &self,
        headers_desc: &[BlockHeader],
        e_prev2: &BlockHeader,
    ) -> Result<Option<(Snapshot, Vec<BlockHeader>)>, ParliaConsensusError> {
        let spec = self.parlia.chain_spec();
        let epoch_prev2 = self.epoch_length_at(e_prev2.number, e_prev2.timestamp);
        if e_prev2.number == 0 || !e_prev2.number.is_multiple_of(epoch_prev2) {
            return Ok(None);
        }

        let (vals_prev2, _) = self
            .parlia
            .parse_validators_from_header(e_prev2, epoch_prev2)?;
        let tl_prev2 = if spec.is_bohr_active_at_timestamp(e_prev2.number, e_prev2.timestamp) {
            self.parlia
                .get_turn_length_from_header(e_prev2, epoch_prev2)?
                .unwrap_or(1)
        } else {
            1
        };
        let check_len_prev2 =
            ((vals_prev2.len() as u64 / 2 + 1) * (tl_prev2.max(1) as u64)).saturating_sub(1);

        let e_base_num = e_prev2.number + epoch_prev2;
        let Some(e_base) = headers_desc.iter().find(|h| h.number == e_base_num) else {
            return Ok(None);
        };
        let epoch_base = self.epoch_length_at(e_base.number, e_base.timestamp);
        if !e_base.number.is_multiple_of(epoch_base) {
            return Ok(None);
        }

        let switch_num = e_base.number + check_len_prev2;
        let Some(switch_pos) = headers_desc.iter().position(|h| h.number == switch_num) else {
            return Ok(None);
        };
        let switch_hdr = &headers_desc[switch_pos];

        let is_luban = spec.is_luban_active_at_block(e_base.number);
        let is_bohr = spec.is_bohr_active_at_timestamp(switch_hdr.number, switch_hdr.timestamp);
        let is_lorentz =
            spec.is_lorentz_active_at_timestamp(switch_hdr.number, switch_hdr.timestamp);
        let is_maxwell =
            spec.is_maxwell_active_at_timestamp(switch_hdr.number, switch_hdr.timestamp);
        let is_fermi = spec.is_fermi_active_at_timestamp(switch_hdr.number, switch_hdr.timestamp);

        let (vals_base, votes_base) = self
            .parlia
            .parse_validators_from_header(e_base, epoch_base)?;
        let tl_base = if spec.is_bohr_active_at_timestamp(e_base.number, e_base.timestamp) {
            self.parlia.get_turn_length_from_header(e_base, epoch_base)?
        } else {
            Some(1)
        };

        let switch_hash = switch_hdr.hash();
        let mut snap = Snapshot::new(
            vals_base,
            switch_hdr.number,
            switch_hash,
            epoch_base,
            is_luban.then_some(votes_base),
        );
        snap.turn_length = tl_base.or(Some(1));
        snap.block_interval = block_interval_ms(is_lorentz, is_maxwell, is_fermi);

        if is_bohr {
            let sentinel = u64::MAX - switch_hdr.number / snap.epoch_num;
            snap.recent_proposers
                .insert(sentinel, ethereum_types::Address::zero());
        } else {
            let window = snap.miner_history_check_len() + 1;
            let start = switch_hdr.number.saturating_sub(window) + 1;
            for h in headers_desc
                .iter()
                .filter(|h| h.number >= start && h.number <= switch_hdr.number)
            {
                let prop = self.parlia.recover_proposer(h)?;
                snap.recent_proposers.insert(h.number, prop);
            }
        }

        // Replay `VoteAttestation`s oldest-to-newest across `[oldest..=switch_hdr]` so both
        // `target` (justified) and `source` (finalized) match `go-bsc` even when `switch_hdr`
        // omits an attestation or carries a non-consecutive BEP-590 Fermi gap vote.
        for h in headers_desc[switch_pos..].iter().rev() {
            let h_epoch = self.epoch_length_at(h.number, h.timestamp);
            let h_fermi = spec.is_fermi_active_at_timestamp(h.number, h.timestamp);
            if let Some(att) = self.parlia.get_vote_attestation_from_header(h, h_epoch)? {
                snap.apply_attestation(&att, h.parent_hash, h.number, h_fermi);
            }
        }

        self.insert(snap.clone());
        let newer_desc = headers_desc[..switch_pos].to_vec();
        Ok(Some((snap, newer_desc)))
    }
}

impl SnapshotProvider for DbSnapshotProvider {
    fn snapshot(&self, block_hash: H256) -> Result<Option<Snapshot>, ParliaConsensusError> {
        if let Some(snap) = self.cache.lock().get(&block_hash).cloned() {
            return Ok(Some(snap));
        }

        let spec = self.parlia.chain_spec();
        if block_hash == spec.genesis_hash() {
            let snap = self.build_genesis_snapshot()?;
            self.insert(snap.clone());
            return Ok(Some(snap));
        }

        // Walk ancestor chain until we hit a cached snapshot, genesis, or two full epoch
        // checkpoints `(e_prev2, e_base)` (at most `~2,500` headers on Mainnet).
        let mut headers_to_apply: Vec<BlockHeader> = Vec::new();
        let mut cursor = block_hash;
        let mut base_snap = loop {
            if let Some(snap) = self.cache.lock().get(&cursor).cloned() {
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

            let epoch_here = self.epoch_length_at(hdr.number, hdr.timestamp);
            if hdr.number.is_multiple_of(epoch_here)
                && headers_to_apply.len() as u64 >= epoch_here + 256
                && let Some((boot_snap, trimmed_desc)) =
                    self.try_bootstrap_from_epoch_checkpoints(&headers_to_apply, &hdr)?
            {
                headers_to_apply = trimmed_desc;
                break boot_snap;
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
        self.cache.lock().put(snapshot.block_hash, snapshot);
    }

    fn header_by_hash(&self, block_hash: H256) -> Option<BlockHeader> {
        self.store
            .get_block_header_by_hash(block_hash)
            .ok()
            .flatten()
    }
}
