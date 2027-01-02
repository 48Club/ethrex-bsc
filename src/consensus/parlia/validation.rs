//! Parlia header, body, and snapshot pre-execution validation (`HeaderVerifier`), including
//! gas limit bounds, post-London zero baseFee, Cancun/Bohr/Pascal optional header fields, BEP-657
//! Mendel `% 5` blob eligibility, ECDSA seal recovery, BLS `VoteAttestation` verification, and
//! double-sign block proposal detection.

use std::{
    num::NonZeroUsize,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use ethereum_types::{Address, H256};
use ethrex_common::types::{Block, BlockHeader};
use lru::LruCache;

use crate::{
    consensus::eip4844::{
        DATA_GAS_PER_BLOB, is_blob_eligible_block, next_block_excess_blob_gas_with_mendel,
    },
    hardforks::{BscHardforks, EthereumHardfork},
};

use super::{
    consensus::Parlia,
    constants::{
        EMPTY_OMMERS_HASH, EMPTY_WITHDRAWALS_HASH, K_ANCESTOR_GENERATION_DEPTH_DEFAULT,
        K_ANCESTOR_GENERATION_DEPTH_FERMI,
    },
    error::ParliaConsensusError,
    provider::SnapshotProvider,
    snapshot::Snapshot,
    util::{
        calculate_difficulty, calculate_millisecond_timestamp, is_valid_millisecond_mix_digest,
    },
    vote::VoteAttestation,
};

/// Minimum allowed block gas limit (`5_000`).
pub const MIN_GAS_LIMIT: u64 = 5_000;
/// Maximum allowed block gas limit (`0x7fff_ffff_ffff_ffff`).
pub const MAX_GAS_LIMIT: u64 = i64::MAX as u64;
/// Pre-Lorentz gas limit bound divisor (`256`).
pub const GAS_LIMIT_BOUND_DIVISOR_BEFORE_LORENTZ: u64 = 256;
/// Lorentz+ gas limit bound divisor (`1024`), matching `go-bsc` `consensus/parlia/parlia.go`.
pub const GAS_LIMIT_BOUND_DIVISOR_AFTER_LORENTZ: u64 = 1_024;

/// Stateful Parlia header verifier tracking `(height, proposer) -> block_hash` to flag equivocating
/// double-signed proposals at the same height.
pub struct HeaderVerifier {
    parlia: Parlia,
    seen_proposals: Mutex<LruCache<(u64, Address), H256>>,
}

impl std::fmt::Debug for HeaderVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeaderVerifier")
            .field("chain_id", &self.parlia.chain_id())
            .finish_non_exhaustive()
    }
}

impl HeaderVerifier {
    pub fn new(parlia: Parlia) -> Self {
        Self {
            parlia,
            seen_proposals: Mutex::new(LruCache::new(NonZeroUsize::new(4096).unwrap())),
        }
    }

    pub fn parlia(&self) -> &Parlia {
        &self.parlia
    }

    /// Validates structural header fields that depend only on `header` and `parent` (independent of
    /// Parlia validator snapshot).
    pub fn validate_header_fields(
        &self,
        header: &BlockHeader,
        parent: &BlockHeader,
        check_future_clock: bool,
    ) -> Result<(), ParliaConsensusError> {
        let spec = self.parlia.chain_spec();

        if header.nonce != 0 {
            return Err(ParliaConsensusError::InvalidNonce(
                header.nonce.to_be_bytes(),
            ));
        }
        if header.ommers_hash != EMPTY_OMMERS_HASH {
            return Err(ParliaConsensusError::InvalidOmmersHash(header.ommers_hash));
        }
        if header.gas_used > header.gas_limit {
            return Err(ParliaConsensusError::GasUsedExceedsLimit {
                gas_used: header.gas_used,
                gas_limit: header.gas_limit,
            });
        }

        // Reject unauthenticated Amsterdam header fields (not covered by Parlia SealHash).
        if header.block_access_list_hash.is_some() || header.slot_number.is_some() {
            return Err(ParliaConsensusError::InvalidExtraData {
                block: header.number,
                reason: "unexpected Amsterdam header field (block_access_list_hash/slot_number) on Parlia header".into(),
            });
        }

        let is_lorentz = spec.is_lorentz_active_at_timestamp(header.number, header.timestamp);
        if !is_valid_millisecond_mix_digest(header, is_lorentz) {
            return Err(ParliaConsensusError::InvalidMixDigest(header.prev_randao));
        }

        // Future clock check (matching `go-bsc` `verifyHeader`: `header.Time > uint64(time.Now().Unix())`)
        if check_future_clock
            && let Ok(dur) = SystemTime::now().duration_since(UNIX_EPOCH)
        {
            let now_secs = dur.as_secs();
            if header.timestamp > now_secs {
                return Err(ParliaConsensusError::TimestampInFuture {
                    now_ms: dur.as_millis() as u64,
                    actual_ms: calculate_millisecond_timestamp(header),
                });
            }
        }

        // Gas limit delta check (`1/256` pre-Lorentz, `1/1024` Lorentz+)
        let is_bohr = spec.is_bohr_active_at_timestamp(header.number, header.timestamp);
        let divisor = if is_lorentz {
            GAS_LIMIT_BOUND_DIVISOR_AFTER_LORENTZ
        } else {
            GAS_LIMIT_BOUND_DIVISOR_BEFORE_LORENTZ
        };
        let diff = header.gas_limit.abs_diff(parent.gas_limit);
        let limit = parent.gas_limit / divisor;
        if diff >= limit
            || header.gas_limit < MIN_GAS_LIMIT
            || header.gas_limit > MAX_GAS_LIMIT
        {
            return Err(ParliaConsensusError::InvalidGasLimit {
                parent: parent.gas_limit,
                child: header.gas_limit,
            });
        }

        // Post-London zero baseFeePerGas rule on BSC
        let is_london = spec
            .hardforks
            .eth_fork(EthereumHardfork::London)
            .active_at_block(header.number);
        if is_london {
            if header.base_fee_per_gas != Some(0) {
                return Err(ParliaConsensusError::InvalidBaseFee(header.base_fee_per_gas));
            }
        } else if header.base_fee_per_gas.is_some() {
            return Err(ParliaConsensusError::InvalidBaseFee(header.base_fee_per_gas));
        }

        // Withdrawals root: absent before Cancun, `Some(EMPTY_WITHDRAWALS_HASH)` from Cancun+
        let is_cancun = spec.is_cancun_active_at_timestamp(header.number, header.timestamp);
        let expected_withdrawals = is_cancun.then_some(EMPTY_WITHDRAWALS_HASH);
        if header.withdrawals_root != expected_withdrawals {
            return Err(ParliaConsensusError::InvalidWithdrawalsRoot {
                expected: expected_withdrawals,
                actual: header.withdrawals_root,
            });
        }

        // `parent_beacon_block_root`: absent before Bohr, `Some(H256::zero())` from Bohr+
        let expected_beacon_root = is_bohr.then_some(H256::zero());
        if header.parent_beacon_block_root != expected_beacon_root {
            return Err(ParliaConsensusError::InvalidParentBeaconRoot {
                expected: expected_beacon_root,
                actual: header.parent_beacon_block_root,
            });
        }

        // `requests_hash`: absent before Pascal/Prague, `Some(_)` from Pascal+
        let is_pascal = spec.is_pascal_active_at_timestamp(header.number, header.timestamp);
        if header.requests_hash.is_some() != is_pascal {
            return Err(ParliaConsensusError::InvalidRequestsHash {
                expected: is_pascal,
                actual: header.requests_hash,
            });
        }

        // EIP-4844 & BEP-657 (Mendel `% 5`) blob header fields
        if is_cancun {
            let expected_excess = next_block_excess_blob_gas_with_mendel(
                spec,
                parent.number,
                parent.timestamp,
                parent.excess_blob_gas,
                parent.blob_gas_used,
                header.number,
                header.timestamp,
            );
            if header.excess_blob_gas != expected_excess {
                return Err(ParliaConsensusError::InvalidBlobFields {
                    block: header.number,
                    reason: format!(
                        "excess_blob_gas mismatch: expected {expected_excess:?}, got {:?}",
                        header.excess_blob_gas
                    ),
                });
            }
            let Some(blob_gas_used) = header.blob_gas_used else {
                return Err(ParliaConsensusError::InvalidBlobFields {
                    block: header.number,
                    reason: "missing blob_gas_used on Cancun+ header".into(),
                });
            };
            if !is_blob_eligible_block(spec, header.number, header.timestamp) && blob_gas_used != 0
            {
                return Err(ParliaConsensusError::InvalidBlobFields {
                    block: header.number,
                    reason: format!(
                        "non-zero blob_gas_used={blob_gas_used} on BEP-657 ineligible block {}",
                        header.number
                    ),
                });
            }
            if let Some(params) = spec.blob_params_at(header.number, header.timestamp) {
                let max_blob_gas = (params.max as u64) * DATA_GAS_PER_BLOB;
                if blob_gas_used > max_blob_gas || !blob_gas_used.is_multiple_of(DATA_GAS_PER_BLOB)
                {
                    return Err(ParliaConsensusError::InvalidBlobFields {
                        block: header.number,
                        reason: format!(
                            "invalid blob_gas_used={blob_gas_used} (max={max_blob_gas})"
                        ),
                    });
                }
            }
        } else if header.blob_gas_used.is_some() || header.excess_blob_gas.is_some() {
            return Err(ParliaConsensusError::InvalidBlobFields {
                block: header.number,
                reason: "unexpected blob fields pre-Cancun".into(),
            });
        }

        Ok(())
    }

    /// Full Parlia consensus header verification against `parent` and `parent_snap`, returning the
    /// verified decoded [`VoteAttestation`] (if present) and the new child [`Snapshot`].
    pub fn verify_header_and_apply_snapshot(
        &self,
        header: &BlockHeader,
        parent: &BlockHeader,
        parent_snap: &Snapshot,
        provider: &dyn SnapshotProvider,
        check_future_clock: bool,
    ) -> Result<(Option<VoteAttestation>, Snapshot), ParliaConsensusError> {
        self.validate_header_fields(header, parent, check_future_clock)?;

        let spec = self.parlia.chain_spec();
        let is_bohr = spec.is_bohr_active_at_timestamp(header.number, header.timestamp);
        let is_lorentz = spec.is_lorentz_active_at_timestamp(header.number, header.timestamp);
        let is_maxwell = spec.is_maxwell_active_at_timestamp(header.number, header.timestamp);
        let is_fermi = spec.is_fermi_active_at_timestamp(header.number, header.timestamp);

        // Active epoch length for validating `header` is `parent_snap.epoch_num` (`go-bsc`).
        let child_epoch = parent_snap.epoch_num;

        // Validate extra_data structure on epoch and non-epoch blocks.
        if header.number.is_multiple_of(child_epoch) {
            let _ = self
                .parlia
                .parse_validators_from_header(header, child_epoch)?;
            let _ = self
                .parlia
                .get_turn_length_from_header(header, child_epoch)?;
        }

        // Recover ECDSA seal signer and verify `signer == header.coinbase`.
        let proposer = self.parlia.recover_proposer(header)?;
        if proposer != header.coinbase {
            return Err(ParliaConsensusError::CoinbaseMismatch {
                coinbase: header.coinbase,
                signer: proposer,
            });
        }

        // Verify proposer membership and recent-signing cooldown on `parent_snap`.
        if !parent_snap.validators_map.contains_key(&proposer) {
            return Err(ParliaConsensusError::UnauthorizedValidator(proposer));
        }
        if parent_snap.sign_recently_at(proposer, header.number) {
            return Err(ParliaConsensusError::RecentlySigned(proposer));
        }

        // Verify difficulty (`2` in-turn, `1` out-of-turn).
        let expected_difficulty =
            calculate_difficulty(parent_snap.inturn_validator_for(header.number), proposer);
        if header.difficulty != expected_difficulty {
            return Err(ParliaConsensusError::InvalidDifficulty {
                expected: expected_difficulty,
                actual: header.difficulty,
            });
        }

        // Verify minimum timestamp including out-of-turn backoff.
        let min_ms = self
            .parlia
            .min_block_timestamp_ms(parent_snap, parent, header, proposer);
        let actual_ms = calculate_millisecond_timestamp(header);
        if actual_ms < min_ms {
            return Err(ParliaConsensusError::TimestampTooEarly { min_ms, actual_ms });
        }

        // Decode & verify BLS Fast Finality VoteAttestation if present.
        let mut attestation = self
            .parlia
            .get_vote_attestation_from_header(header, child_epoch)?;
        if let Some(att) = &attestation
            && let Err(err) =
                self.verify_vote_attestation(att, header, parent, parent_snap, provider, is_fermi)
        {
            if spec.is_plato_active_at_block(header.number) {
                return Err(err);
            }
            tracing::warn!(
                "[parlia] pre-Plato invalid VoteAttestation at block={}: {err}",
                header.number
            );
            attestation = None;
        }

        // Check for double-sign proposal at `(header.number, proposer)`.
        let header_hash = header.hash();
        {
            let mut seen = self.seen_proposals.lock().unwrap();
            if let Some(&prev_hash) = seen.get(&(header.number, proposer))
                && prev_hash != header_hash
            {
                tracing::warn!(
                    "[parlia] double-sign proposal detected at block={} proposer={:?} prev={:?} cur={:?}",
                    header.number,
                    proposer,
                    prev_hash,
                    header_hash
                );
            }
            seen.put((header.number, proposer), header_hash);
        }

        // Resolve delayed epoch transition if `header.number % child_epoch == miner_history_check_len()`.
        let transition = self.resolve_transition_via_provider(header, parent_snap, child_epoch, provider)?;

        let child_snap = parent_snap.apply(
            proposer,
            header.number,
            header_hash,
            &header.extra_data,
            transition,
            attestation.as_ref(),
            is_bohr,
            is_lorentz,
            is_maxwell,
            is_fermi,
        )?;
        Ok((attestation, child_snap))
    }

    fn resolve_transition_via_provider(
        &self,
        header: &BlockHeader,
        parent_snap: &Snapshot,
        child_epoch: u64,
        provider: &dyn SnapshotProvider,
    ) -> Result<Option<super::snapshot::EpochTransitionData>, ParliaConsensusError> {
        let check_len = parent_snap.miner_history_check_len();
        if header.number == 0 || header.number % child_epoch != check_len {
            return Ok(None);
        }
        let checkpoint_header = if check_len == 0 {
            header.clone()
        } else {
            let mut cursor = header.parent_hash;
            let mut rem = check_len - 1;
            loop {
                let hdr = provider
                    .header_by_hash(cursor)
                    .ok_or(ParliaConsensusError::MissingParentSnapshot(cursor))?;
                if rem == 0 {
                    break hdr;
                }
                cursor = hdr.parent_hash;
                rem -= 1;
            }
        };
        let spec = self.parlia.chain_spec();
        let is_luban = spec.is_luban_active_at_block(checkpoint_header.number);
        let is_bohr = spec
            .is_bohr_active_at_timestamp(checkpoint_header.number, checkpoint_header.timestamp);
        let (validators, vote_addrs) = self
            .parlia
            .parse_validators_from_header(&checkpoint_header, child_epoch)?;
        let turn_length = if is_bohr {
            self.parlia
                .get_turn_length_from_header(&checkpoint_header, child_epoch)?
        } else {
            None
        };
        Ok(Some(super::snapshot::EpochTransitionData {
            validators,
            vote_addrs: is_luban.then_some(vote_addrs),
            turn_length,
        }))
    }

    fn verify_vote_attestation(
        &self,
        att: &VoteAttestation,
        header: &BlockHeader,
        parent: &BlockHeader,
        parent_snap: &Snapshot,
        provider: &dyn SnapshotProvider,
        is_fermi: bool,
    ) -> Result<(), ParliaConsensusError> {
        let max_depth = if is_fermi {
            K_ANCESTOR_GENERATION_DEPTH_FERMI
        } else {
            K_ANCESTOR_GENERATION_DEPTH_DEFAULT
        };

        if att.data.source_number >= att.data.target_number {
            return Err(ParliaConsensusError::InvalidAttestation(format!(
                "attestation source_number {} must be < target_number {}",
                att.data.source_number, att.data.target_number
            )));
        }
        if att.data.target_number >= header.number
            || header.number - att.data.target_number > max_depth
        {
            return Err(ParliaConsensusError::InvalidAttestation(format!(
                "attestation target_number {} outside allowed depth {max_depth} of header {}",
                att.data.target_number, header.number
            )));
        }

        // Verify source link matches the justified checkpoint recorded in `parent_snap` (`go-bsc`).
        let (expected_src_num, expected_src_hash) =
            parent_snap.justified_number_and_hash(self.parlia.chain_spec().genesis_hash());
        if att.data.source_number != expected_src_num
            || att.data.source_hash != expected_src_hash
        {
            return Err(ParliaConsensusError::InvalidAttestation(format!(
                "attestation source ({}, {:?}) != parent snapshot justified ({}, {:?})",
                att.data.source_number,
                att.data.source_hash,
                expected_src_num,
                expected_src_hash
            )));
        }

        // Walk back to the attested target ancestor header and verify `target_hash`.
        let steps_from_parent = (header.number - 1) - att.data.target_number;
        let mut target_hdr = parent.clone();
        for _ in 0..steps_from_parent {
            target_hdr = provider
                .header_by_hash(target_hdr.parent_hash)
                .ok_or_else(|| {
                    ParliaConsensusError::InvalidAttestation(
                        "missing ancestor header for VoteAttestation target".into(),
                    )
                })?;
        }
        let actual_target_hash = target_hdr.hash();
        if att.data.target_hash != actual_target_hash {
            return Err(ParliaConsensusError::InvalidAttestation(format!(
                "attestation target_hash {:?} != ancestor hash {:?}",
                att.data.target_hash, actual_target_hash
            )));
        }

        // Verify quorum and BLS aggregate signature against `target_hdr.parent_hash`'s active validator set
        // (matching `go-bsc` `verifyVoteAttestation` & `distributeFinalityReward`).
        let target_snap = if steps_from_parent == 0 {
            parent_snap.clone()
        } else {
            provider
                .snapshot(actual_target_hash)?
                .ok_or(ParliaConsensusError::MissingParentSnapshot(
                    actual_target_hash,
                ))?
        };
        let voter_snap = if target_hdr.number == 0 {
            target_snap
        } else {
            provider
                .snapshot(target_hdr.parent_hash)?
                .unwrap_or(target_snap)
        };
        let ordered_keys = voter_snap.ordered_vote_addresses();
        att.verify_against_validators(&ordered_keys)
    }

    /// Validates block body pre-execution invariants (Mendel `% 5` blob tx exclusion, empty withdrawals).
    pub fn validate_block_body_bsc(&self, block: &Block) -> Result<(), ParliaConsensusError> {
        let spec = self.parlia.chain_spec();
        let header = &block.header;
        let is_cancun = spec.is_cancun_active_at_timestamp(header.number, header.timestamp);
        if !is_cancun && block.body.withdrawals.is_some() {
            return Err(ParliaConsensusError::InvalidWithdrawalsRoot {
                expected: None,
                actual: header.withdrawals_root,
            });
        }
        if is_cancun && block.body.withdrawals.is_none() {
            return Err(ParliaConsensusError::InvalidWithdrawalsRoot {
                expected: Some(EMPTY_WITHDRAWALS_HASH),
                actual: header.withdrawals_root,
            });
        }
        if let Some(withdrawals) = &block.body.withdrawals
            && !withdrawals.is_empty()
        {
            return Err(ParliaConsensusError::InvalidWithdrawalsRoot {
                expected: Some(EMPTY_WITHDRAWALS_HASH),
                actual: header.withdrawals_root,
            });
        }
        if !is_blob_eligible_block(spec, header.number, header.timestamp) {
            let has_blob_tx = block
                .body
                .transactions
                .iter()
                .any(|tx| matches!(tx, ethrex_common::types::Transaction::EIP4844Transaction(_)));
            if has_blob_tx {
                return Err(ParliaConsensusError::InvalidBlobFields {
                    block: header.number,
                    reason: "EIP-4844 blob tx included in non-eligible BEP-657 block".into(),
                });
            }
        }
        let _ = Arc::strong_count(spec);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chainspec::bsc::bsc_mainnet;

    #[test]
    fn test_gas_limit_divisor_changes_at_lorentz_not_bohr() {
        let spec = Arc::new(bsc_mainnet());
        let verifier = HeaderVerifier::new(Parlia::new(spec));
        let parent_limit = 140_000_000u64;
        // Delta = parent / 512: valid under pre-Lorentz (/256), invalid under Lorentz+ (/1024).
        let child_limit = parent_limit + (parent_limit / 512);

        // Post-Bohr (1_727_317_200), post-Pascal (1_742_436_600), pre-Lorentz (1_745_903_100).
        let pascal_ts = 1_743_000_000u64;
        let parent_pascal = BlockHeader {
            number: 47_000_000,
            timestamp: pascal_ts,
            gas_limit: parent_limit,
            base_fee_per_gas: Some(0),
            withdrawals_root: Some(EMPTY_WITHDRAWALS_HASH),
            parent_beacon_block_root: Some(H256::zero()),
            requests_hash: Some(H256::zero()),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            ommers_hash: EMPTY_OMMERS_HASH,
            ..Default::default()
        };
        let mut child_pascal = parent_pascal.clone();
        child_pascal.number = 47_000_001;
        child_pascal.timestamp = pascal_ts + 3;
        child_pascal.gas_limit = child_limit;
        assert!(
            verifier
                .validate_header_fields(&child_pascal, &parent_pascal, false)
                .is_ok(),
            "Bohr/Pascal block with delta parent/512 must be accepted"
        );

        // Post-Lorentz (1_745_903_100): same delta parent/512 must be rejected.
        let lorentz_ts = 1_746_000_000u64;
        let mut parent_lorentz = parent_pascal;
        parent_lorentz.timestamp = lorentz_ts;
        let mut child_lorentz = parent_lorentz.clone();
        child_lorentz.number = 47_000_001;
        child_lorentz.timestamp = lorentz_ts + 2;
        child_lorentz.gas_limit = child_limit;
        assert!(matches!(
            verifier.validate_header_fields(&child_lorentz, &parent_lorentz, false),
            Err(ParliaConsensusError::InvalidGasLimit { .. })
        ));
    }

    #[test]
    fn test_validate_block_body_bsc_withdrawals_fork_gating() {
        let spec = Arc::new(crate::chainspec::bsc::bsc_mainnet());
        let verifier = HeaderVerifier::new(Parlia::new(spec));

        let pre_cancun_hdr = BlockHeader {
            number: 1_000,
            timestamp: 1_600_000_000,
            ..Default::default()
        };
        let pre_with_withdrawals = Block::new(
            pre_cancun_hdr,
            ethrex_common::types::BlockBody {
                transactions: vec![],
                ommers: vec![],
                withdrawals: Some(vec![]),
            },
        );
        assert!(verifier.validate_block_body_bsc(&pre_with_withdrawals).is_err());

        let post_cancun_hdr = BlockHeader {
            number: 47_000_000,
            timestamp: 1_743_000_000,
            ..Default::default()
        };
        let post_missing_withdrawals = Block::new(
            post_cancun_hdr,
            ethrex_common::types::BlockBody {
                transactions: vec![],
                ommers: vec![],
                withdrawals: None,
            },
        );
        assert!(verifier.validate_block_body_bsc(&post_missing_withdrawals).is_err());
    }
}
