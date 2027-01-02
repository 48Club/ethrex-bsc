//! Thread-safe BLS12-381 Fast Finality `VotePool` for collecting, deduplicating, pruning, and
//! aggregating `VoteEnvelope`s into `VoteAttestation`s.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::RwLock,
};

use blst::min_pk::{AggregateSignature, Signature};
use bytes::Bytes;
use ethereum_types::H256;

use super::{
    constants::{FUTURE_VOTE_BLOCK_HORIZON, MAX_VOTE_POOL_CAPACITY},
    error::ParliaConsensusError,
    vote::{VoteAddress, VoteAttestation, VoteData, VoteEnvelope, VoteSignature},
};

/// Result of inserting a vote into [`VotePool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoteInsertOutcome {
    /// Newly inserted into active vote pool.
    Inserted,
    /// Queued as a future vote (target height ahead of local head within horizon).
    BufferedFuture,
    /// Duplicate vote already present in pool.
    Duplicate,
    /// Ignored because target height is stale or exceeds future horizon.
    OutOfRange,
    /// Equivocation detected (same validator signed two distinct target hashes at the same height).
    Equivocation,
}

#[derive(Default)]
struct VotePoolInner {
    /// `target_number -> target_hash -> (vote_address -> VoteEnvelope)`
    cur_votes: BTreeMap<u64, HashMap<H256, HashMap<VoteAddress, VoteEnvelope>>>,
    /// `target_number -> Vec<VoteEnvelope>` for blocks not yet imported locally.
    future_votes: BTreeMap<u64, Vec<VoteEnvelope>>,
    /// Dedup set of seen vote hashes (`VoteEnvelope::hash()`).
    seen_hashes: HashSet<H256>,
    /// Total votes stored across `cur_votes` + `future_votes`.
    total_votes: usize,
}

/// Concurrent Fast Finality vote pool shared by BSC P2P (`VotesPacket` `0x01`), block import,
/// and PoSA miner.
#[derive(Default)]
pub struct VotePool {
    inner: RwLock<VotePoolInner>,
    vote_tx: RwLock<Option<tokio::sync::broadcast::Sender<VoteEnvelope>>>,
}

impl std::fmt::Debug for VotePool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let len = self.len();
        f.debug_struct("VotePool").field("len", &len).finish()
    }
}

impl VotePool {
    pub fn new() -> Self {
        Self::default()
    }

    /// Attaches a broadcast channel notified whenever a new verified vote enters the pool.
    pub fn set_vote_notifier(&self, tx: tokio::sync::broadcast::Sender<VoteEnvelope>) {
        *self.vote_tx.write().unwrap() = Some(tx);
    }

    fn emit_vote_if_new(&self, vote: &VoteEnvelope, outcome: VoteInsertOutcome) {
        if matches!(
            outcome,
            VoteInsertOutcome::Inserted | VoteInsertOutcome::BufferedFuture
        ) && let Some(tx) = self.vote_tx.read().unwrap().as_ref()
            && tx.receiver_count() > 0
        {
            let _ = tx.send(vote.clone());
        }
    }

    pub fn len(&self) -> usize {
        self.inner.read().unwrap().total_votes
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Validates BLS signature and inserts `vote` relative to `local_head_number`.
    pub fn verify_and_insert(
        &self,
        vote: VoteEnvelope,
        local_head_number: u64,
    ) -> Result<VoteInsertOutcome, ParliaConsensusError> {
        let target_num = vote.data.target_number;
        if target_num + 256 < local_head_number
            || target_num > local_head_number.saturating_add(FUTURE_VOTE_BLOCK_HORIZON)
        {
            return Ok(VoteInsertOutcome::OutOfRange);
        }
        let vote_hash = vote.hash();
        if self.inner.read().unwrap().seen_hashes.contains(&vote_hash) {
            return Ok(VoteInsertOutcome::Duplicate);
        }
        vote.verify()?;
        Ok(self.insert_verified_with_hash(vote, vote_hash, local_head_number))
    }

    /// Inserts an already signature-verified [`VoteEnvelope`].
    pub fn insert_verified(&self, vote: VoteEnvelope, local_head_number: u64) -> VoteInsertOutcome {
        let vote_hash = vote.hash();
        self.insert_verified_with_hash(vote, vote_hash, local_head_number)
    }

    fn insert_verified_with_hash(
        &self,
        vote: VoteEnvelope,
        vote_hash: H256,
        local_head_number: u64,
    ) -> VoteInsertOutcome {
        let target_num = vote.data.target_number;
        if target_num + 256 < local_head_number
            || target_num > local_head_number.saturating_add(FUTURE_VOTE_BLOCK_HORIZON)
        {
            return VoteInsertOutcome::OutOfRange;
        }

        let mut guard = self.inner.write().unwrap();
        if !guard.seen_hashes.insert(vote_hash) {
            return VoteInsertOutcome::Duplicate;
        }

        // Enforce hard capacity bound by evicting the oldest height bucket if full.
        if guard.total_votes >= MAX_VOTE_POOL_CAPACITY {
            Self::evict_oldest_locked(&mut guard);
        }

        if target_num > local_head_number {
            guard
                .future_votes
                .entry(target_num)
                .or_default()
                .push(vote.clone());
            guard.total_votes += 1;
            drop(guard);
            self.emit_vote_if_new(&vote, VoteInsertOutcome::BufferedFuture);
            return VoteInsertOutcome::BufferedFuture;
        }

        let vote_for_emit = vote.clone();
        let outcome = Self::insert_into_cur_locked(&mut guard, vote);
        if !matches!(outcome, VoteInsertOutcome::Inserted) {
            guard.seen_hashes.remove(&vote_hash);
        }
        drop(guard);
        self.emit_vote_if_new(&vote_for_emit, outcome);
        outcome
    }

    fn insert_into_cur_locked(
        guard: &mut VotePoolInner,
        vote: VoteEnvelope,
    ) -> VoteInsertOutcome {
        let target_num = vote.data.target_number;
        let target_hash = vote.data.target_hash;
        let voter = vote.vote_address;

        let by_hash = guard.cur_votes.entry(target_num).or_default();
        // Check for equivocation across different target hashes at the same height.
        for (existing_hash, voters_map) in by_hash.iter() {
            if *existing_hash != target_hash && voters_map.contains_key(&voter) {
                return VoteInsertOutcome::Equivocation;
            }
        }

        let voters_map = by_hash.entry(target_hash).or_default();
        if voters_map.contains_key(&voter) {
            return VoteInsertOutcome::Duplicate;
        }
        voters_map.insert(voter, vote);
        guard.total_votes += 1;
        VoteInsertOutcome::Inserted
    }

    fn evict_oldest_locked(guard: &mut VotePoolInner) {
        if let Some((&oldest_num, _)) = guard.cur_votes.iter().next() {
            if let Some(by_hash) = guard.cur_votes.remove(&oldest_num) {
                for (_, voters) in by_hash {
                    for (_, v) in voters {
                        guard.seen_hashes.remove(&v.hash());
                        guard.total_votes = guard.total_votes.saturating_sub(1);
                    }
                }
            }
        } else if let Some((&oldest_num, _)) = guard.future_votes.iter().next()
            && let Some(list) = guard.future_votes.remove(&oldest_num)
        {
            for v in list {
                guard.seen_hashes.remove(&v.hash());
                guard.total_votes = guard.total_votes.saturating_sub(1);
            }
        }
    }

    /// Promotes buffered future votes up to `new_head_number` and prunes votes older than
    /// `new_head_number.saturating_sub(keep_depth)`.
    pub fn on_new_head(&self, new_head_number: u64, keep_depth: u64) {
        let mut guard = self.inner.write().unwrap();

        let ready_heights: Vec<u64> = guard
            .future_votes
            .range(..=new_head_number)
            .map(|(&h, _)| h)
            .collect();
        for h in ready_heights {
            if let Some(votes) = guard.future_votes.remove(&h) {
                guard.total_votes = guard.total_votes.saturating_sub(votes.len());
                for vote in votes {
                    let vh = vote.hash();
                    if !matches!(
                        Self::insert_into_cur_locked(&mut guard, vote),
                        VoteInsertOutcome::Inserted
                    ) {
                        guard.seen_hashes.remove(&vh);
                    }
                }
            }
        }

        let cutoff = new_head_number.saturating_sub(keep_depth);
        let stale_heights: Vec<u64> = guard
            .cur_votes
            .range(..cutoff)
            .map(|(&h, _)| h)
            .collect();
        for h in stale_heights {
            if let Some(by_hash) = guard.cur_votes.remove(&h) {
                for (_, voters) in by_hash {
                    for (_, v) in voters {
                        guard.seen_hashes.remove(&v.hash());
                        guard.total_votes = guard.total_votes.saturating_sub(1);
                    }
                }
            }
        }
    }

    /// Returns all active votes matching `(target_number, target_hash)`.
    pub fn fetch_votes(&self, target_number: u64, target_hash: H256) -> Vec<VoteEnvelope> {
        let guard = self.inner.read().unwrap();
        guard
            .cur_votes
            .get(&target_number)
            .and_then(|by_hash| by_hash.get(&target_hash))
            .map(|voters| voters.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Attempts to assemble a quorum `>= ceil(2 * N / 3)` [`VoteAttestation`] for
    /// `(target_number, target_hash)` given the ordered active validator BLS vote addresses.
    pub fn assemble_attestation(
        &self,
        target_number: u64,
        target_hash: H256,
        expected_source: Option<(u64, H256)>,
        ordered_vote_addrs: &[VoteAddress],
    ) -> Option<VoteAttestation> {
        let val_count = ordered_vote_addrs.len();
        if val_count == 0 || val_count > 64 {
            return None;
        }
        let quorum = (val_count * 2).div_ceil(3);

        let votes = self.fetch_votes(target_number, target_hash);
        if votes.len() < quorum {
            return None;
        }

        // Group votes by exact `VoteData` (matching `expected_source` if specified).
        let mut by_data: HashMap<VoteData, Vec<&VoteEnvelope>> = HashMap::new();
        for v in &votes {
            if let Some((src_num, src_hash)) = expected_source
                && (v.data.source_number != src_num || v.data.source_hash != src_hash)
            {
                continue;
            }
            by_data.entry(v.data).or_default().push(v);
        }

        let pos_map: HashMap<VoteAddress, usize> = ordered_vote_addrs
            .iter()
            .copied()
            .enumerate()
            .map(|(idx, addr)| (addr, idx))
            .collect();

        for (data, group) in by_data {
            let mut bitset = 0u64;
            let mut sigs = Vec::with_capacity(group.len());
            for env in group {
                let Some(&idx) = pos_map.get(&env.vote_address) else {
                    continue;
                };
                if (bitset & (1u64 << idx)) != 0 {
                    continue;
                }
                let Ok(sig) = Signature::from_bytes(env.signature.as_slice()) else {
                    continue;
                };
                bitset |= 1u64 << idx;
                sigs.push(sig);
            }
            if (bitset.count_ones() as usize) >= quorum {
                let sig_refs: Vec<&Signature> = sigs.iter().collect();
                let agg = AggregateSignature::aggregate(&sig_refs, true)
                    .ok()?
                    .to_signature();
                return Some(VoteAttestation {
                    vote_address_set: bitset,
                    agg_signature: VoteSignature(agg.to_bytes()),
                    data,
                    extra: Bytes::new(),
                });
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::parlia::bls_signer::BlsSigner;

    #[test]
    fn test_vote_pool_insert_future_promotion_and_quorum_assembly() {
        let s0 = BlsSigner::from_seed(&[0x01; 32]).unwrap();
        let s1 = BlsSigner::from_seed(&[0x02; 32]).unwrap();
        let s2 = BlsSigner::from_seed(&[0x03; 32]).unwrap();
        let ordered = vec![s0.vote_address(), s1.vote_address(), s2.vote_address()];

        let pool = VotePool::new();
        let data = VoteData {
            source_number: 99,
            source_hash: H256::repeat_byte(0x99),
            target_number: 100,
            target_hash: H256::repeat_byte(0xaa),
        };

        // Insert as future vote when head is 99
        assert_eq!(
            pool.verify_and_insert(s0.sign_vote(data), 99).unwrap(),
            VoteInsertOutcome::BufferedFuture
        );
        // Promote head to 100
        pool.on_new_head(100, 64);
        assert_eq!(pool.fetch_votes(100, data.target_hash).len(), 1);
        assert!(pool.assemble_attestation(100, data.target_hash, None, &ordered).is_none());

        // Second vote reaches 2/3 quorum
        assert_eq!(
            pool.verify_and_insert(s2.sign_vote(data), 100).unwrap(),
            VoteInsertOutcome::Inserted
        );
        let att = pool
            .assemble_attestation(100, data.target_hash, Some((99, data.source_hash)), &ordered)
            .expect("quorum reached");
        att.verify_against_validators(&ordered)
            .expect("assembled attestation verifies");

        // Conflicting vote from s0 at height 100 triggers Equivocation
        let conflicting = VoteData {
            target_hash: H256::repeat_byte(0xff),
            ..data
        };
        assert_eq!(
            pool.verify_and_insert(s0.sign_vote(conflicting), 100).unwrap(),
            VoteInsertOutcome::Equivocation
        );
    }

    #[test]
    fn test_fetch_votes_by_block_hash_isolates_conflicting_target_numbers() {
        let s0 = BlsSigner::from_seed(&[0x11; 32]).unwrap();
        let s1 = BlsSigner::from_seed(&[0x12; 32]).unwrap();
        let target_hash = H256::repeat_byte(0x42);

        let pool = VotePool::new();
        let v0 = s0.sign_vote(VoteData {
            source_number: 99,
            source_hash: H256::repeat_byte(0x09),
            target_number: 100,
            target_hash,
        });
        let v1 = s1.sign_vote(VoteData {
            source_number: 99,
            source_hash: H256::repeat_byte(0x09),
            target_number: 101,
            target_hash,
        });

        assert_eq!(pool.verify_and_insert(v0, 100).unwrap(), VoteInsertOutcome::Inserted);
        assert_eq!(pool.verify_and_insert(v1, 100).unwrap(), VoteInsertOutcome::BufferedFuture);
        pool.on_new_head(101, 64);

        assert_eq!(pool.fetch_votes(100, target_hash).len(), 1);
        assert_eq!(pool.fetch_votes(101, target_hash).len(), 1);
    }
}
