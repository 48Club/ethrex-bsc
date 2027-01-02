//! Parlia epoch validator snapshot state machine (`Snapshot`), delayed validator set transitions,
//! Bohr BEP-404 recents clearing, Maxwell BEP-524 finalized pruning, and Fast Finality checkpoint
//! progression.

use std::collections::{BTreeMap, HashMap};

use ethereum_types::{Address, H256};
use serde::{Deserialize, Serialize};

use super::{
    constants::{
        DEFAULT_BLOCK_INTERVAL_MS, DEFAULT_EPOCH_LENGTH, DEFAULT_TURN_LENGTH,
        EXTRA_VANITY_LEN, FERMI_BLOCK_INTERVAL_MS, LORENTZ_BLOCK_INTERVAL_MS,
        LORENTZ_EPOCH_LENGTH, MAXWELL_BLOCK_INTERVAL_MS, MAXWELL_EPOCH_LENGTH,
    },
    error::ParliaConsensusError,
    vote::{VoteAddress, VoteAttestation, VoteData},
};

/// Interval (in blocks) at which snapshots are persisted to disk.
pub const CHECKPOINT_INTERVAL: u64 = 1024;

/// Computes the child block's epoch length across Lorentz (`200 -> 500`) and Maxwell (`500 -> 1000`).
#[inline]
pub fn next_epoch_length(
    mut epoch: u64,
    next_block_number: u64,
    lorentz_active: bool,
    maxwell_active: bool,
) -> u64 {
    if epoch == DEFAULT_EPOCH_LENGTH
        && lorentz_active
        && next_block_number.is_multiple_of(LORENTZ_EPOCH_LENGTH)
    {
        epoch = LORENTZ_EPOCH_LENGTH;
    }
    if epoch == LORENTZ_EPOCH_LENGTH
        && maxwell_active
        && next_block_number.is_multiple_of(MAXWELL_EPOCH_LENGTH)
    {
        epoch = MAXWELL_EPOCH_LENGTH;
    }
    epoch
}

/// Computes the active block interval (in milliseconds) at a given fork state.
#[inline]
pub fn block_interval_ms(lorentz_active: bool, maxwell_active: bool, fermi_active: bool) -> u64 {
    if fermi_active {
        FERMI_BLOCK_INTERVAL_MS
    } else if maxwell_active {
        MAXWELL_BLOCK_INTERVAL_MS
    } else if lorentz_active {
        LORENTZ_BLOCK_INTERVAL_MS
    } else {
        DEFAULT_BLOCK_INTERVAL_MS
    }
}

/// Validator metadata stored in [`Snapshot::validators_map`].
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorInfo {
    /// 1-based position (`idx + 1`) in sorted `Snapshot::validators`.
    pub index: u64,
    /// BLS12-381 Fast Finality vote public key (zero prior to Luban).
    pub vote_addr: VoteAddress,
}

/// Epoch checkpoint validator set parsed from an epoch boundary header (`number % epoch == 0`),
/// awaiting delayed activation `miner_history_check_len()` blocks later.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochTransitionData {
    pub validators: Vec<Address>,
    pub vote_addrs: Option<Vec<VoteAddress>>,
    pub turn_length: Option<u8>,
}

/// Immutable-style Parlia consensus state at a specific `(block_number, block_hash)`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    /// Active epoch length (`200`, `500`, or `1000`).
    pub epoch_num: u64,
    /// Block height of this snapshot.
    pub block_number: u64,
    /// Block hash of this snapshot.
    pub block_hash: H256,
    /// Ascending sorted active validator addresses.
    pub validators: Vec<Address>,
    /// Per-validator 1-based index and BLS vote address.
    pub validators_map: HashMap<Address, ValidatorInfo>,
    /// Recent block proposers `block_number -> validator` used to enforce `sign_recently` cooldown.
    pub recent_proposers: BTreeMap<u64, Address>,
    /// Latest attested Fast Finality checkpoint link (`target` = justified, `source` = finalized).
    pub vote_data: VoteData,
    /// Consecutive blocks per validator turn (`None` or `Some(1)` pre-Bohr; `8` Lorentz; `16` Maxwell).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_length: Option<u8>,
    /// Active block interval in milliseconds (`3000`, `1500`, `750`, or `450`).
    pub block_interval: u64,
    /// Recent 4-byte hex fork-hash tags from `extra_data[28..32]`.
    #[serde(default)]
    pub recent_fork_hashes: BTreeMap<u64, String>,
}

impl Snapshot {
    /// Constructs a genesis or checkpoint [`Snapshot`].
    pub fn new(
        mut validators: Vec<Address>,
        block_number: u64,
        block_hash: H256,
        epoch_num: u64,
        vote_addrs: Option<Vec<VoteAddress>>,
    ) -> Self {
        let epoch_num = if epoch_num == 0 {
            DEFAULT_EPOCH_LENGTH
        } else {
            epoch_num
        };
        let validators_map = Self::build_validators_map(&mut validators, vote_addrs);
        Self {
            epoch_num,
            block_number,
            block_hash,
            validators,
            validators_map,
            recent_proposers: BTreeMap::new(),
            vote_data: VoteData::default(),
            turn_length: Some(DEFAULT_TURN_LENGTH),
            block_interval: DEFAULT_BLOCK_INTERVAL_MS,
            recent_fork_hashes: BTreeMap::new(),
        }
    }

    fn build_validators_map(
        validators: &mut [Address],
        vote_addrs: Option<Vec<VoteAddress>>,
    ) -> HashMap<Address, ValidatorInfo> {
        let mut map = HashMap::with_capacity(validators.len());
        if let Some(vote_addrs) = vote_addrs {
            assert_eq!(
                validators.len(),
                vote_addrs.len(),
                "validators and vote_addrs length mismatch"
            );
            for (v, va) in validators.iter().copied().zip(vote_addrs) {
                map.insert(
                    v,
                    ValidatorInfo {
                        index: 0,
                        vote_addr: va,
                    },
                );
            }
            validators.sort();
            for (idx, v) in validators.iter().enumerate() {
                if let Some(info) = map.get_mut(v) {
                    info.index = (idx + 1) as u64;
                }
            }
        } else {
            validators.sort();
            for (idx, v) in validators.iter().copied().enumerate() {
                map.insert(
                    v,
                    ValidatorInfo {
                        index: (idx + 1) as u64,
                        vote_addr: VoteAddress::ZERO,
                    },
                );
            }
        }
        map
    }

    /// Effective consecutive blocks per turn (`>= 1`).
    #[inline]
    pub fn effective_turn_length(&self) -> u64 {
        self.turn_length.unwrap_or(DEFAULT_TURN_LENGTH).max(1) as u64
    }

    /// Number of recent blocks across which a validator may sign at most `turn_length` times:
    /// `(validators.len() / 2 + 1) * turn_length - 1`.
    ///
    /// Also equals the delayed-activation offset (`block_number % epoch_num == miner_history_check_len()`)
    /// at which an epoch checkpoint's validator set takes effect!
    #[inline]
    pub fn miner_history_check_len(&self) -> u64 {
        if self.validators.is_empty() {
            return 0;
        }
        let turn = self.effective_turn_length();
        ((self.validators.len() as u64) / 2 + 1)
            .saturating_mul(turn)
            .saturating_sub(1)
    }

    /// Returns ordered active BLS [`VoteAddress`] list aligned 1:1 with `self.validators`.
    pub fn ordered_vote_addresses(&self) -> Vec<VoteAddress> {
        self.validators
            .iter()
            .map(|v| {
                self.validators_map
                    .get(v)
                    .map(|i| i.vote_addr)
                    .unwrap_or(VoteAddress::ZERO)
            })
            .collect()
    }

    /// Returns `0-based` validator index if `validator` is in the active set.
    #[inline]
    pub fn index_of(&self, validator: Address) -> Option<usize> {
        self.validators_map
            .get(&validator)
            .and_then(|info| info.index.checked_sub(1))
            .map(|i| i as usize)
    }

    /// Returns `true` if `validator` has already exhausted its quota of `turn_length` blocks
    /// within the active sliding window when evaluating `child_block_number`.
    #[inline]
    pub fn sign_recently_at(&self, validator: Address, child_block_number: u64) -> bool {
        let limit = self.effective_turn_length() as usize;
        let window_len = self.miner_history_check_len() + 1;
        let cutoff = child_block_number.saturating_sub(window_len);
        let has_cutoff = child_block_number >= window_len;
        let count = self
            .recent_proposers
            .iter()
            .filter(|&(&num, &v)| {
                v == validator && (!has_cutoff || num > cutoff)
            })
            .count();
        count >= limit
    }

    /// Returns `true` if `validator` cannot sign the immediate next block (`self.block_number + 1`).
    #[inline]
    pub fn sign_recently(&self, validator: Address) -> bool {
        self.sign_recently_at(validator, self.block_number + 1)
    }

    /// Returns the scheduled in-turn validator for `child_block_number` (`self.block_number + 1`):
    /// `validators[((child_block_number / turn_length) % validators.len())]`.
    #[inline]
    pub fn inturn_validator_for(&self, child_block_number: u64) -> Address {
        if self.validators.is_empty() {
            return Address::zero();
        }
        let turn = self.effective_turn_length();
        let offset = ((child_block_number / turn) % (self.validators.len() as u64)) as usize;
        self.validators[offset]
    }

    /// Convenience wrapper for the next block (`self.block_number + 1`).
    #[inline]
    pub fn inturn_validator(&self) -> Address {
        self.inturn_validator_for(self.block_number + 1)
    }

    /// Returns `true` if `validator` is the in-turn proposer for `self.block_number + 1`.
    #[inline]
    pub fn is_inturn(&self, validator: Address) -> bool {
        self.inturn_validator() == validator
    }

    /// Finalized block height from the latest attested Fast Finality checkpoint (`source_number`).
    #[inline]
    pub fn get_finalized_number(&self) -> u64 {
        self.vote_data.source_number
    }

    /// Justified block height from the latest attested Fast Finality checkpoint (`target_number`).
    #[inline]
    pub fn get_justified_number(&self) -> u64 {
        self.vote_data.target_number
    }

    /// Justified `(number, hash)` checkpoint matching `go-bsc` `GetJustifiedNumberAndHash`:
    /// returns `(0, genesis_hash)` before the first attestation (`target_hash == 0x0`).
    #[inline]
    pub fn justified_number_and_hash(&self, genesis_hash: H256) -> (u64, H256) {
        if self.vote_data.target_hash.is_zero() {
            (0, genesis_hash)
        } else {
            (self.vote_data.target_number, self.vote_data.target_hash)
        }
    }

    /// Updates `self.vote_data` matching `go-bsc` `Snapshot.updateAttestation`:
    /// - Pre-Fermi: only applies when `target` is the direct parent of `child_number`.
    /// - BEP-590 (Fermi+): when `self.vote_data` is already initialized and
    ///   `source_number + 1 != target_number` (gap vote), advances ONLY `target` (justified),
    ///   preserving `source` (finalized).
    pub fn apply_attestation(
        &mut self,
        att: &VoteAttestation,
        parent_hash: H256,
        child_number: u64,
        is_fermi: bool,
    ) {
        if !is_fermi
            && (att.data.target_hash != parent_hash
                || att.data.target_number.saturating_add(1) != child_number)
        {
            return;
        }
        if att.data.target_number <= self.vote_data.target_number {
            return;
        }
        if !self.vote_data.target_hash.is_zero()
            && att.data.source_number.saturating_add(1) != att.data.target_number
        {
            self.vote_data.target_number = att.data.target_number;
            self.vote_data.target_hash = att.data.target_hash;
        } else {
            self.vote_data = att.data;
        }
    }

    /// Applies a single validated child block onto a cloned snapshot, returning the child snapshot.
    #[allow(clippy::too_many_arguments)]
    pub fn apply(
        &self,
        proposer: Address,
        child_number: u64,
        child_hash: H256,
        extra_data: &[u8],
        epoch_transition: Option<EpochTransitionData>,
        attestation: Option<&VoteAttestation>,
        is_bohr: bool,
        is_lorentz: bool,
        is_maxwell: bool,
        is_fermi: bool,
    ) -> Result<Self, ParliaConsensusError> {
        let mut snap = self.clone();

        // Active epoch length for validating/switching on `child_number` is `parent_snap.epoch_num`
        // (matching `go-bsc` `snapshot.go:349`: `epochLength := snap.EpochLength` saved first).
        let epoch_length = snap.epoch_num;

        // Prune proposers outside the sliding `miner_history_check_len + 1` window.
        let window_len = snap.miner_history_check_len() + 1;
        if child_number >= window_len {
            let evict_block = child_number - window_len;
            snap.recent_proposers.remove(&evict_block);
        }
        if child_number >= CHECKPOINT_INTERVAL {
            snap.recent_fork_hashes
                .remove(&(child_number - CHECKPOINT_INTERVAL));
        }

        // Verify proposer membership and recent-signing cooldown.
        if !snap.validators_map.contains_key(&proposer) {
            return Err(ParliaConsensusError::UnauthorizedValidator(proposer));
        }
        if snap.sign_recently(proposer) {
            return Err(ParliaConsensusError::RecentlySigned(proposer));
        }

        // Apply BLS VoteAttestation (BEP-590 Fermi+ gap votes preserve finalized `source`).
        if let Some(att) = attestation {
            snap.apply_attestation(att, self.block_hash, child_number, is_fermi);
        }

        snap.recent_proposers.insert(child_number, proposer);

        // BEP-524 (Maxwell+): prune recent proposers at or below the newly finalized block height.
        if is_maxwell {
            let finalized = snap.get_finalized_number();
            if finalized > 0 {
                let finalized_keys: Vec<u64> = snap
                    .recent_proposers
                    .range(..=finalized)
                    .map(|(&k, _)| k)
                    .collect();
                for k in finalized_keys {
                    snap.recent_proposers.remove(&k);
                }
            }
        }

        if extra_data.len() >= EXTRA_VANITY_LEN {
            snap.recent_fork_hashes
                .insert(child_number, hex::encode(&extra_data[28..32]));
        }

        snap.block_interval = block_interval_ms(is_lorentz, is_maxwell, is_fermi);

        // Transition epoch length for `next_block_number = child_number + 1` when Lorentz/Maxwell
        // is already active on `child_number` (matching `go-bsc` `snapshot.go:351-360`).
        snap.epoch_num = next_epoch_length(
            epoch_length,
            child_number.saturating_add(1),
            is_lorentz,
            is_maxwell,
        );

        // Delayed epoch validator set switch when `child_number % epoch_length == miner_history_check_len()`.
        if let Some(mut transition) = epoch_transition {
            // BEP-404 (Bohr+): clear recents once per epoch when switching validator sets.
            if is_bohr {
                let sentinel = u64::MAX - child_number / epoch_length;
                if !snap.recent_proposers.contains_key(&sentinel) {
                    snap.recent_proposers.clear();
                    snap.recent_proposers.insert(sentinel, Address::zero());
                }
            }

            if let Some(tl) = transition.turn_length {
                snap.turn_length = Some(tl);
            }
            snap.validators_map =
                Self::build_validators_map(&mut transition.validators, transition.vote_addrs);
            snap.validators = transition.validators;

            // Trim recents if the new validator set shrank `miner_history_check_len`.
            let new_limit = (snap.miner_history_check_len() + 1) as usize;
            let normal_count = snap
                .recent_proposers
                .keys()
                .filter(|&&k| k <= child_number)
                .count();
            if normal_count > new_limit {
                let to_remove: Vec<u64> = snap
                    .recent_proposers
                    .keys()
                    .copied()
                    .filter(|&k| k <= child_number)
                    .take(normal_count - new_limit)
                    .collect();
                for k in to_remove {
                    snap.recent_proposers.remove(&k);
                }
            }
        }

        snap.block_number = child_number;
        snap.block_hash = child_hash;
        Ok(snap)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_snapshot_inturn_recent_proposers_and_bohr_transition() {
        let v1 = Address::repeat_byte(0x01);
        let v2 = Address::repeat_byte(0x02);
        let v3 = Address::repeat_byte(0x03);
        let mut snap = Snapshot::new(vec![v3, v1, v2], 0, H256::zero(), 200, None);
        // Sorted order: [v1, v2, v3]; miner_history_check_len = (3/2 + 1)*1 - 1 = 1
        assert_eq!(snap.validators, vec![v1, v2, v3]);
        assert_eq!(snap.miner_history_check_len(), 1);
        assert_eq!(snap.inturn_validator_for(1), v2); // (1 / 1) % 3 = 1 -> v2

        // Apply block 1 signed by v2
        snap = snap
            .apply(v2, 1, H256::repeat_byte(0x11), &[0u8; 97], None, None, false, false, false, false)
            .unwrap();
        assert!(snap.sign_recently(v2));
        // v2 cannot immediately sign block 2
        assert!(matches!(
            snap.apply(v2, 2, H256::repeat_byte(0x22), &[0u8; 97], None, None, false, false, false, false),
            Err(ParliaConsensusError::RecentlySigned(_))
        ));

        // v3 signs block 2 -> v2 is evicted from window (2 - 2 = 0; window_len = 2, 2 - 2 = 0, wait:
        // at block 2, evict_block = 2 - 2 = 0, so recent_proposers holds {1: v2, 2: v3}; at block 3,
        // evict_block = 3 - 2 = 1 -> v2 evicted and can sign block 3!).
        snap = snap
            .apply(v3, 2, H256::repeat_byte(0x22), &[0u8; 97], None, None, false, false, false, false)
            .unwrap();
        snap = snap
            .apply(v1, 3, H256::repeat_byte(0x33), &[0u8; 97], None, None, false, false, false, false)
            .unwrap();
        assert!(!snap.sign_recently(v2));

        // Bohr epoch transition clears recent_proposers and updates turn_length to 4
        let v4 = Address::repeat_byte(0x04);
        snap = snap
            .apply(
                v2,
                4,
                H256::repeat_byte(0x44),
                &[0u8; 97],
                Some(EpochTransitionData {
                    validators: vec![v1, v2, v3, v4],
                    vote_addrs: None,
                    turn_length: Some(4),
                }),
                None,
                true,
                true,
                false,
                false,
            )
            .unwrap();
        assert_eq!(snap.turn_length, Some(4));
        assert_eq!(snap.validators.len(), 4);
        assert!(!snap.sign_recently(v1));
    }

    #[test]
    fn test_next_epoch_length_transitions() {
        assert_eq!(next_epoch_length(200, 499, true, false), 200);
        assert_eq!(next_epoch_length(200, 500, true, false), 500);
        assert_eq!(next_epoch_length(500, 1000, true, true), 1000);
        // Local devnet where both Lorentz and Maxwell are active from genesis
        assert_eq!(next_epoch_length(200, 1000, true, true), 1000);
    }

    #[test]
    fn test_justified_number_and_hash_returns_genesis_when_none() {
        let genesis_hash = H256::repeat_byte(0x99);
        let snap = Snapshot::new(
            vec![Address::repeat_byte(0x01)],
            0,
            genesis_hash,
            200,
            None,
        );
        assert_eq!(snap.justified_number_and_hash(genesis_hash), (0, genesis_hash));
    }
}
