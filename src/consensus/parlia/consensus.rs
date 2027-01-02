//! Core Parlia PoSA consensus primitives: ECDSA header seal signing & recovery, `extra_data`
//! validator/turn_length/attestation parsing & assembly, Ramanujan..Fermi timestamp calculation,
//! and Go-compatible out-of-turn validator backoff shuffling.

use std::sync::Arc;

use bytes::Bytes;
use ethereum_types::Address;
use ethrex_common::types::BlockHeader;
use ethrex_rlp::{decode::RLPDecode, encode::RLPEncode};
use secp256k1::{
    Message, SECP256K1, SecretKey,
    ecdsa::{RecoverableSignature, RecoveryId},
};
use sha3::{Digest, Keccak256};

use crate::{chainspec::BscChainSpec, hardforks::BscHardforks};

use super::{
    constants::{
        BACKOFF_TIME_OF_INITIAL_MS, BACKOFF_TIME_OF_WIGGLE_MS, DEFAULT_TURN_LENGTH,
        EXTRA_SEAL_LEN, EXTRA_VANITY_LEN,
        LORENTZ_BACKOFF_TIME_OF_INITIAL_MS, MIN_EXTRA_DATA_LEN, TURN_LENGTH_SIZE,
        VALIDATOR_BYTES_LEN_AFTER_LUBAN, VALIDATOR_BYTES_LEN_BEFORE_LUBAN, VALIDATOR_NUMBER_SIZE,
    },
    error::ParliaConsensusError,
    go_rng::{RngSource, Shuffle},
    snapshot::{Snapshot, block_interval_ms},
    util::{calculate_millisecond_timestamp, hash_with_chain_id},
    vote::{VoteAddress, VoteAttestation},
};

/// Stateless Parlia PoSA engine parameterized by [`BscChainSpec`].
#[derive(Debug, Clone)]
pub struct Parlia {
    chain_spec: Arc<BscChainSpec>,
}

impl Parlia {
    pub fn new(chain_spec: Arc<BscChainSpec>) -> Self {
        Self { chain_spec }
    }

    pub fn chain_spec(&self) -> &Arc<BscChainSpec> {
        &self.chain_spec
    }

    pub fn chain_id(&self) -> u64 {
        self.chain_spec.chain_id
    }

    /// Recovers the 20-byte proposer address from the trailing 65-byte ECDSA `[r || s || v]`
    /// signature in `header.extra_data` over `hash_with_chain_id(header, chain_id)`.
    pub fn recover_proposer(&self, header: &BlockHeader) -> Result<Address, ParliaConsensusError> {
        let extra = &header.extra_data;
        if extra.len() < EXTRA_VANITY_LEN {
            return Err(ParliaConsensusError::ExtraMissingVanity(extra.len()));
        }
        if extra.len() < MIN_EXTRA_DATA_LEN {
            return Err(ParliaConsensusError::ExtraMissingSignature(extra.len()));
        }

        let sig_offset = extra.len() - EXTRA_SEAL_LEN;
        let compact = &extra[sig_offset..sig_offset + 64];
        let v = extra[extra.len() - 1];
        if v > 1 {
            return Err(ParliaConsensusError::RecoverSignatureFailed(format!(
                "invalid recovery id {v} (must be 0 or 1)"
            )));
        }
        let rec_id = RecoveryId::try_from(v as i32)
            .map_err(|e| ParliaConsensusError::RecoverSignatureFailed(e.to_string()))?;
        let sig = RecoverableSignature::from_compact(compact, rec_id)
            .map_err(|e| ParliaConsensusError::RecoverSignatureFailed(e.to_string()))?;

        let seal_hash = hash_with_chain_id(header, self.chain_id());
        let msg = Message::from_digest(*seal_hash.as_fixed_bytes());
        let pubkey = SECP256K1
            .recover_ecdsa(&msg, &sig)
            .map_err(|e| ParliaConsensusError::RecoverSignatureFailed(e.to_string()))?;
        let uncompressed = pubkey.serialize_uncompressed();
        let digest = Keccak256::digest(&uncompressed[1..]);
        Ok(Address::from_slice(&digest[12..32]))
    }

    /// Signs `hash_with_chain_id(header, chain_id)` using `secret_key` and writes the 65-byte
    /// `[r(32) || s(32) || v(1)]` seal into the trailing 65 bytes of `header.extra_data`.
    pub fn seal_header(&self, header: &mut BlockHeader, secret_key: &SecretKey) {
        assert!(
            header.extra_data.len() >= MIN_EXTRA_DATA_LEN,
            "unsealed header extra_data must reserve trailing 65-byte seal slot"
        );
        let seal_hash = hash_with_chain_id(header, self.chain_id());
        let msg = Message::from_digest(*seal_hash.as_fixed_bytes());
        let sig = SECP256K1.sign_ecdsa_recoverable(&msg, secret_key);
        let (rec_id, compact) = sig.serialize_compact();

        let mut buf = header.extra_data.to_vec();
        let seal_start = buf.len() - EXTRA_SEAL_LEN;
        buf[seal_start..seal_start + 64].copy_from_slice(&compact);
        buf[seal_start + 64] = i32::from(rec_id) as u8;
        header.extra_data = Bytes::from(buf);
    }

    /// Returns the raw validator byte slice embedded inside `header.extra_data` at an epoch
    /// boundary block (`header.number % epoch_length == 0`), or `None` on non-epoch blocks.
    pub fn get_validator_bytes_from_header<'a>(
        &self,
        header: &'a BlockHeader,
        epoch_length: u64,
    ) -> Result<Option<&'a [u8]>, ParliaConsensusError> {
        let extra = &header.extra_data;
        if extra.len() < EXTRA_VANITY_LEN {
            return Err(ParliaConsensusError::ExtraMissingVanity(extra.len()));
        }
        // Note: Genesis block (number == 0) in go-bsc carries 32B vanity + N*20B validators + 65B zero seal.
        if header.number != 0 && extra.len() < MIN_EXTRA_DATA_LEN {
            return Err(ParliaConsensusError::ExtraMissingSignature(extra.len()));
        }
        if epoch_length == 0 || !header.number.is_multiple_of(epoch_length) {
            return Ok(None);
        }

        let payload_end = extra.len().saturating_sub(EXTRA_SEAL_LEN);
        if payload_end < EXTRA_VANITY_LEN {
            return Err(ParliaConsensusError::InvalidExtraData {
                block: header.number,
                reason: format!("extra_data too short: {}", extra.len()),
            });
        }
        let payload = &extra[EXTRA_VANITY_LEN..payload_end];
        let is_luban = self.chain_spec.is_luban_active_at_block(header.number);

        // Notice: Even when Luban is active at block 0 (e.g. Rialto / Local devnet), go-bsc genesis
        // extraData can use either pre-Luban (N * 20B, no 1B count) or Luban+ (1B count + N * 68B [+ 1B turn_length]).
        if !is_luban {
            if payload.is_empty()
                || !payload
                    .len()
                    .is_multiple_of(VALIDATOR_BYTES_LEN_BEFORE_LUBAN)
            {
                return Err(ParliaConsensusError::InvalidExtraData {
                    block: header.number,
                    reason: format!(
                        "pre-Luban epoch validator payload len {} not a non-zero multiple of 20",
                        payload.len()
                    ),
                });
            }
            return Ok(Some(payload));
        }

        // At block 0, detect legacy 20B-per-validator genesis extraData (used in Rialto & Local genesis.json!)
        if header.number == 0 {
            let count_candidate = payload.first().copied().unwrap_or(0) as usize;
            let luban_expected = VALIDATOR_NUMBER_SIZE
                + count_candidate * VALIDATOR_BYTES_LEN_AFTER_LUBAN;
            let is_bohr_0 = self.chain_spec.is_bohr_active_at_timestamp(0, header.timestamp);
            let matches_luban = count_candidate > 0
                && (payload.len() == luban_expected
                    || (is_bohr_0 && payload.len() == luban_expected + TURN_LENGTH_SIZE));
            if !matches_luban
                && !payload.is_empty()
                && payload
                    .len()
                    .is_multiple_of(VALIDATOR_BYTES_LEN_BEFORE_LUBAN)
            {
                return Ok(Some(payload));
            }
        }

        if payload.len() < VALIDATOR_NUMBER_SIZE {
            return Err(ParliaConsensusError::InvalidExtraData {
                block: header.number,
                reason: "missing 1-byte Luban validator count".into(),
            });
        }
        let num = payload[0] as usize;
        let bytes_len = num * VALIDATOR_BYTES_LEN_AFTER_LUBAN;
        if num == 0 || payload.len() < VALIDATOR_NUMBER_SIZE + bytes_len {
            return Err(ParliaConsensusError::InvalidExtraData {
                block: header.number,
                reason: format!(
                    "Luban validator count {num} exceeds payload len {}",
                    payload.len()
                ),
            });
        }
        Ok(Some(
            &payload[VALIDATOR_NUMBER_SIZE..VALIDATOR_NUMBER_SIZE + bytes_len],
        ))
    }

    /// Parses sorted `(validators, vote_addresses)` from an epoch boundary header.
    pub fn parse_validators_from_header(
        &self,
        header: &BlockHeader,
        epoch_length: u64,
    ) -> Result<(Vec<Address>, Vec<VoteAddress>), ParliaConsensusError> {
        let Some(val_bytes) = self.get_validator_bytes_from_header(header, epoch_length)? else {
            return Err(ParliaConsensusError::InvalidExtraData {
                block: header.number,
                reason: "not an epoch boundary header".into(),
            });
        };
        let is_luban = self.chain_spec.is_luban_active_at_block(header.number);
        let entry_size = if is_luban
            && !(header.number == 0
                && !val_bytes
                    .len()
                    .is_multiple_of(VALIDATOR_BYTES_LEN_AFTER_LUBAN))
        {
            VALIDATOR_BYTES_LEN_AFTER_LUBAN
        } else {
            VALIDATOR_BYTES_LEN_BEFORE_LUBAN
        };

        let count = val_bytes.len() / entry_size;
        let mut validators = Vec::with_capacity(count);
        let mut vote_addrs = Vec::with_capacity(count);
        for chunk in val_bytes.chunks_exact(entry_size) {
            let addr = Address::from_slice(&chunk[..20]);
            let vote_addr = if entry_size == VALIDATOR_BYTES_LEN_AFTER_LUBAN {
                VoteAddress::from_slice(&chunk[20..68])
            } else {
                VoteAddress::ZERO
            };
            validators.push(addr);
            vote_addrs.push(vote_addr);
        }

        // Verify strictly ascending validator address order on non-genesis epoch headers.
        if header.number > 0 {
            for pair in validators.windows(2) {
                if pair[0] >= pair[1] {
                    return Err(ParliaConsensusError::InvalidExtraData {
                        block: header.number,
                        reason: "epoch validators in extra_data are not strictly ascending".into(),
                    });
                }
            }
        }

        Ok((validators, vote_addrs))
    }

    /// Parses the 1-byte `turn_length` stored immediately after the Luban validator entries at
    /// Bohr+ epoch boundary blocks.
    pub fn get_turn_length_from_header(
        &self,
        header: &BlockHeader,
        epoch_length: u64,
    ) -> Result<Option<u8>, ParliaConsensusError> {
        if !header.number.is_multiple_of(epoch_length)
            || !self
                .chain_spec
                .is_bohr_active_at_timestamp(header.number, header.timestamp)
        {
            return Ok(None);
        }
        if header.number == 0 {
            // Genesis headers frequently omit explicit turn_length byte and default to 1.
            let extra = &header.extra_data;
            let payload_end = extra.len().saturating_sub(EXTRA_SEAL_LEN);
            let payload = &extra[EXTRA_VANITY_LEN..payload_end];
            if !payload.is_empty() {
                let count = payload[0] as usize;
                let offset = VALIDATOR_NUMBER_SIZE + count * VALIDATOR_BYTES_LEN_AFTER_LUBAN;
                if count > 0 && payload.len() >= offset + TURN_LENGTH_SIZE {
                    let tl = payload[offset];
                    self.validate_turn_length(header, tl)?;
                    return Ok(Some(tl));
                }
            }
            return Ok(Some(DEFAULT_TURN_LENGTH));
        }

        let extra = &header.extra_data;
        let payload_end = extra.len().saturating_sub(EXTRA_SEAL_LEN);
        let payload = &extra[EXTRA_VANITY_LEN..payload_end];
        if payload.len() < VALIDATOR_NUMBER_SIZE {
            return Err(ParliaConsensusError::InvalidExtraData {
                block: header.number,
                reason: "missing validator count on Bohr epoch block".into(),
            });
        }
        let num = payload[0] as usize;
        let pos = VALIDATOR_NUMBER_SIZE + num * VALIDATOR_BYTES_LEN_AFTER_LUBAN;
        if payload.len() <= pos {
            return Err(ParliaConsensusError::InvalidExtraData {
                block: header.number,
                reason: "missing turn_length byte on Bohr epoch block".into(),
            });
        }
        let tl = payload[pos];
        self.validate_turn_length(header, tl)?;
        Ok(Some(tl))
    }

    pub fn validate_turn_length(
        &self,
        header: &BlockHeader,
        tl: u8,
    ) -> Result<(), ParliaConsensusError> {
        let is_fermi = self
            .chain_spec
            .is_fermi_active_at_timestamp(header.number, header.timestamp);
        let is_maxwell = self
            .chain_spec
            .is_maxwell_active_at_timestamp(header.number, header.timestamp);
        let valid = if is_fermi {
            tl == 1 || (3..=64).contains(&tl)
        } else if is_maxwell {
            tl == 1 || (3..=16).contains(&tl)
        } else {
            tl == 1 || (3..=9).contains(&tl)
        };
        if !valid {
            return Err(ParliaConsensusError::InvalidTurnLength(tl));
        }
        Ok(())
    }

    /// Decodes the optional RLP-encoded [`VoteAttestation`] trailing in `header.extra_data`
    /// (between vanity / epoch-validator-and-turn-length bytes and the 65-byte ECDSA seal).
    pub fn get_vote_attestation_from_header(
        &self,
        header: &BlockHeader,
        epoch_length: u64,
    ) -> Result<Option<VoteAttestation>, ParliaConsensusError> {
        let extra = &header.extra_data;
        if extra.len() <= MIN_EXTRA_DATA_LEN {
            return Ok(None);
        }
        if !self.chain_spec.is_luban_active_at_block(header.number) {
            let is_epoch = header.number > 0 && header.number.is_multiple_of(epoch_length);
            if is_epoch {
                return Ok(None);
            }
            return Err(ParliaConsensusError::InvalidExtraData {
                block: header.number,
                reason: format!("unexpected extra_data bytes pre-Luban (len={})", extra.len()),
            });
        }

        let payload_end = extra.len() - EXTRA_SEAL_LEN;
        let att_slice = if header.number == 0 || !header.number.is_multiple_of(epoch_length) {
            &extra[EXTRA_VANITY_LEN..payload_end]
        } else {
            let payload = &extra[EXTRA_VANITY_LEN..payload_end];
            if payload.is_empty() {
                return Err(ParliaConsensusError::InvalidExtraData {
                    block: header.number,
                    reason: "empty epoch extra_data".into(),
                });
            }
            let num = payload[0] as usize;
            let mut offset = VALIDATOR_NUMBER_SIZE + num * VALIDATOR_BYTES_LEN_AFTER_LUBAN;
            if self
                .chain_spec
                .is_bohr_active_at_timestamp(header.number, header.timestamp)
            {
                offset += TURN_LENGTH_SIZE;
            }
            if payload.len() < offset {
                return Err(ParliaConsensusError::InvalidExtraData {
                    block: header.number,
                    reason: "truncated epoch extra_data".into(),
                });
            }
            &payload[offset..]
        };

        if att_slice.is_empty() {
            return Ok(None);
        }
        let attestation = VoteAttestation::decode(att_slice).map_err(|e| {
            ParliaConsensusError::InvalidAttestation(format!(
                "failed to RLP-decode VoteAttestation at block {}: {e}",
                header.number
            ))
        })?;
        Ok(Some(attestation))
    }

    /// Assembles unsealed `header.extra_data` (32-byte vanity + optional epoch validators &
    /// `turn_length` + optional RLP `VoteAttestation` + 65-byte zero seal placeholder).
    #[allow(clippy::too_many_arguments)]
    pub fn assemble_unsealed_extra_data(
        &self,
        block_number: u64,
        timestamp: u64,
        epoch_length: u64,
        vanity: &[u8],
        epoch_validators: Option<&[(Address, VoteAddress)]>,
        epoch_turn_length: Option<u8>,
        attestation: Option<&VoteAttestation>,
    ) -> Bytes {
        let mut buf = Vec::with_capacity(256);
        let mut vanity_32 = [0u8; EXTRA_VANITY_LEN];
        let copy_len = vanity.len().min(EXTRA_VANITY_LEN);
        vanity_32[..copy_len].copy_from_slice(&vanity[..copy_len]);
        buf.extend_from_slice(&vanity_32);

        if block_number > 0
            && block_number.is_multiple_of(epoch_length)
            && let Some(vals) = epoch_validators
        {
            let mut sorted = vals.to_vec();
            sorted.sort_by_key(|(addr, _)| *addr);
            let is_luban = self.chain_spec.is_luban_active_at_block(block_number);
            if is_luban {
                buf.push(sorted.len() as u8);
                for (addr, vote_addr) in &sorted {
                    buf.extend_from_slice(addr.as_bytes());
                    buf.extend_from_slice(vote_addr.as_slice());
                }
                if self
                    .chain_spec
                    .is_bohr_active_at_timestamp(block_number, timestamp)
                {
                    buf.push(epoch_turn_length.unwrap_or(DEFAULT_TURN_LENGTH));
                }
            } else {
                for (addr, _) in &sorted {
                    buf.extend_from_slice(addr.as_bytes());
                }
            }
        }

        if let Some(att) = attestation {
            att.encode(&mut buf);
        }

        buf.extend_from_slice(&[0u8; EXTRA_SEAL_LEN]);
        Bytes::from(buf)
    }

    /// Computes out-of-turn validator backoff delay in **milliseconds** matching `go-bsc` and
    /// `reth-bsc` `Parlia::back_off_time` across Planck, Bohr, and Lorentz.
    /// Shared delayed epoch-transition resolver used by both `DbSnapshotProvider` and `HeaderVerifier`.
    pub(crate) fn resolve_epoch_transition_with(
        &self,
        header: &BlockHeader,
        parent_snap: &Snapshot,
        epoch_len: u64,
        get_ancestor: impl FnOnce(ethereum_types::H256, u64) -> Option<BlockHeader>,
    ) -> Result<Option<super::snapshot::EpochTransitionData>, ParliaConsensusError> {
        let check_len = parent_snap.miner_history_check_len();
        if header.number == 0 || header.number % epoch_len != check_len {
            return Ok(None);
        }
        let checkpoint_header = if check_len == 0 {
            header.clone()
        } else {
            get_ancestor(header.parent_hash, check_len - 1)
                .ok_or(ParliaConsensusError::MissingParentSnapshot(
                    header.parent_hash,
                ))?
        };
        let is_luban = self
            .chain_spec
            .is_luban_active_at_block(checkpoint_header.number);
        let is_bohr = self
            .chain_spec
            .is_bohr_active_at_timestamp(checkpoint_header.number, checkpoint_header.timestamp);
        let (validators, vote_addrs) =
            self.parse_validators_from_header(&checkpoint_header, epoch_len)?;
        let turn_length = if is_bohr {
            self.get_turn_length_from_header(&checkpoint_header, epoch_len)?
        } else {
            None
        };
        Ok(Some(super::snapshot::EpochTransitionData {
            validators,
            vote_addrs: is_luban.then_some(vote_addrs),
            turn_length,
        }))
    }

    pub fn back_off_time(
        &self,
        snap: &Snapshot,
        parent: &BlockHeader,
        header: &BlockHeader,
        validator: Address,
    ) -> u64 {
        if snap.is_inturn(validator) {
            return 0;
        }

        let is_planck = self.chain_spec.is_planck_active_at_block(header.number);
        let is_bohr = self
            .chain_spec
            .is_bohr_active_at_timestamp(header.number, header.timestamp);
        let is_parent_lorentz = self
            .chain_spec
            .is_lorentz_active_at_timestamp(parent.number, parent.timestamp);

        let mut delay = if is_parent_lorentz {
            LORENTZ_BACKOFF_TIME_OF_INITIAL_MS
        } else {
            BACKOFF_TIME_OF_INITIAL_MS
        };

        let candidates: Vec<Address> = if is_planck {
            let inturn_addr = snap.inturn_validator();
            if snap.sign_recently(inturn_addr) {
                delay = 0;
            }
            if snap.sign_recently(validator) {
                return 0;
            }
            snap.validators
                .iter()
                .copied()
                .filter(|&addr| {
                    if snap.sign_recently(addr) {
                        return false;
                    }
                    if is_bohr && addr == inturn_addr {
                        return false;
                    }
                    true
                })
                .collect()
        } else {
            snap.validators.clone()
        };

        if candidates.is_empty() {
            return 0;
        }

        let seed = if is_bohr {
            let turn = snap.effective_turn_length() as i64;
            (header.number as i64) / turn
        } else {
            snap.block_number as i64
        };
        let mut rng = RngSource::new(seed);
        let mut back_off_steps: Vec<u64> = (0..candidates.len() as u64).collect();
        back_off_steps.shuffle(&mut rng);

        for (idx, addr) in candidates.iter().copied().enumerate() {
            if addr == validator {
                let step = back_off_steps[idx];
                if delay == 0 && is_parent_lorentz {
                    return if step == 0 {
                        0
                    } else {
                        LORENTZ_BACKOFF_TIME_OF_INITIAL_MS
                            + (step - 1) * BACKOFF_TIME_OF_WIGGLE_MS
                    };
                }
                return delay + step * BACKOFF_TIME_OF_WIGGLE_MS;
            }
        }
        0
    }

    /// Computes the minimum valid block timestamp (in **milliseconds**) for `header` given
    /// `parent` and `snap`, implementing Ramanujan, Planck, Bohr, Lorentz, Maxwell, and Fermi
    /// interval + backoff rules.
    pub fn min_block_timestamp_ms(
        &self,
        snap: &Snapshot,
        parent: &BlockHeader,
        header: &BlockHeader,
        proposer: Address,
    ) -> u64 {
        let parent_ms = calculate_millisecond_timestamp(parent);
        let is_parent_lorentz = self
            .chain_spec
            .is_lorentz_active_at_timestamp(parent.number, parent.timestamp);
        let is_parent_maxwell = self
            .chain_spec
            .is_maxwell_active_at_timestamp(parent.number, parent.timestamp);
        let is_parent_fermi = self
            .chain_spec
            .is_fermi_active_at_timestamp(parent.number, parent.timestamp);

        let period_ms = if is_parent_lorentz {
            block_interval_ms(is_parent_lorentz, is_parent_maxwell, is_parent_fermi)
        } else {
            self.chain_spec.parlia.period.saturating_mul(1_000)
        };

        let is_ramanujan = self.chain_spec.is_ramanujan_active_at_block(header.number);
        if !is_ramanujan {
            // Pre-Ramanujan `go-bsc` only enforces `header.Time > parent.Time`.
            return parent_ms.saturating_add(1_000);
        }

        let min_ms = parent_ms
            .saturating_add(period_ms)
            .saturating_add(self.back_off_time(snap, parent, header, proposer));

        // Pre-Lorentz timestamps had 1-second resolution (`header.timestamp * 1000`), so go-bsc
        // truncated milliseconds to whole seconds (`min_ms / 1000 * 1000`).
        let is_header_lorentz = self
            .chain_spec
            .is_lorentz_active_at_timestamp(header.number, min_ms / 1_000);
        if !is_header_lorentz {
            (min_ms / 1_000) * 1_000
        } else {
            min_ms
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chainspec::bsc_testnet;
    use ethereum_types::{H256, U256};

    #[test]
    fn test_seal_and_recover_proposer_roundtrip() {
        let spec = Arc::new(bsc_testnet());
        let parlia = Parlia::new(spec.clone());
        let sk = SecretKey::from_byte_array(&[0x42; 32]).unwrap();
        let pk = secp256k1::PublicKey::from_secret_key(SECP256K1, &sk);
        let digest = Keccak256::digest(&pk.serialize_uncompressed()[1..]);
        let validator = Address::from_slice(&digest[12..32]);

        let mut header = BlockHeader {
            number: 1,
            parent_hash: spec.genesis_hash(),
            coinbase: validator,
            difficulty: U256::from(2u64),
            gas_limit: 140_000_000,
            timestamp: 1_750_000_000,
            extra_data: parlia.assemble_unsealed_extra_data(
                1,
                1_750_000_000,
                200,
                b"ethrex-bsc",
                None,
                None,
                None,
            ),
            base_fee_per_gas: Some(0),
            withdrawals_root: Some(H256::zero()),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            parent_beacon_block_root: Some(H256::zero()),
            ..Default::default()
        };

        parlia.seal_header(&mut header, &sk);
        let recovered = parlia.recover_proposer(&header).unwrap();
        assert_eq!(recovered, validator);
    }

    #[test]
    fn test_epoch_extra_data_assembly_and_parsing_bohr() {
        let spec = Arc::new(bsc_testnet());
        let parlia = Parlia::new(spec);
        let v1 = Address::repeat_byte(0x11);
        let v2 = Address::repeat_byte(0x22);
        let va1 = VoteAddress([0xa1; 48]);
        let va2 = VoteAddress([0xb2; 48]);
        let ts = 1_750_000_000; // Post-Bohr on Chapel

        let extra = parlia.assemble_unsealed_extra_data(
            45_000_000,
            ts,
            1000,
            b"vanity",
            Some(&[(v2, va2), (v1, va1)]),
            Some(16),
            None,
        );
        let header = BlockHeader {
            number: 45_000_000,
            timestamp: ts,
            extra_data: extra,
            ..Default::default()
        };

        let (vals, votes) = parlia.parse_validators_from_header(&header, 1000).unwrap();
        assert_eq!(vals, vec![v1, v2]);
        assert_eq!(votes, vec![va1, va2]);
        assert_eq!(
            parlia.get_turn_length_from_header(&header, 1000).unwrap(),
            Some(16)
        );
    }
}
