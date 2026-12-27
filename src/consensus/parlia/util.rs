//! Parlia header RLP seal-hash encoding, sub-second millisecond timestamp helpers, and
//! breathe-block boundary checks.

use ethereum_types::{Address, H256, U256};
use ethrex_common::types::BlockHeader;
use ethrex_rlp::encode::RLPEncode;
use ethrex_rlp::structs::Encoder;
use sha3::{Digest, Keccak256};

use super::constants::{DIFF_INTURN, DIFF_NOTURN, EXTRA_SEAL_LEN, BREATHE_BLOCK_INTERVAL_SECS};

/// RLP-encodes a Parlia [`BlockHeader`] prepended with `chain_id` and with the trailing 65-byte
/// ECDSA signature stripped from `extra_data`, matching `go-bsc` `Parlia.SealHash` /
/// `EncodeSigHeader` and `reth-bsc` `encode_header_with_chain_id` bit-for-bit.
///
/// Crucial BSC consensus detail (`BEP-402` Bohr):
/// `go-bsc` only began appending post-London optional header fields (`base_fee_per_gas`,
/// `withdrawals_root`, `blob_gas_used`, `excess_blob_gas`, `parent_beacon_block_root`, and
/// Pascal+ `requests_hash`) to `EncodeSigHeader` once `parent_beacon_block_root == Some(ZERO)`
/// (Bohr+). Pre-Bohr headers — including London, Shanghai, Kepler, Feynman/Cancun, and Haber —
/// encode only `[chain_id, parent_hash .. nonce]`!
pub fn encode_header_with_chain_id(header: &BlockHeader, chain_id: u64) -> Vec<u8> {
    let stripped_extra_len = header.extra_data.len().saturating_sub(EXTRA_SEAL_LEN);
    let stripped_extra = &header.extra_data[..stripped_extra_len];

    let mut out = Vec::with_capacity(640);
    let mut enc = Encoder::new(&mut out)
        .encode_field(&chain_id)
        .encode_field(&header.parent_hash)
        .encode_field(&header.ommers_hash)
        .encode_field(&header.coinbase)
        .encode_field(&header.state_root)
        .encode_field(&header.transactions_root)
        .encode_field(&header.receipts_root)
        .encode_field(&header.logs_bloom)
        .encode_field(&header.difficulty)
        .encode_field(&header.number)
        .encode_field(&header.gas_limit)
        .encode_field(&header.gas_used)
        .encode_field(&header.timestamp)
        .encode_bytes(stripped_extra)
        .encode_field(&header.prev_randao)
        .encode_field(&header.nonce);

    // BEP-402 (Bohr+): post-London optional fields are included in SealHash iff
    // `parent_beacon_block_root == Some(H256::zero())`.
    if header.parent_beacon_block_root == Some(H256::zero()) {
        enc = enc
            .encode_optional_field(&header.base_fee_per_gas)
            .encode_optional_field(&header.withdrawals_root)
            .encode_optional_field(&header.blob_gas_used)
            .encode_optional_field(&header.excess_blob_gas)
            .encode_optional_field(&header.parent_beacon_block_root)
            .encode_optional_field(&header.requests_hash)
            .encode_optional_field(&header.block_access_list_hash)
            .encode_optional_field(&header.slot_number);
    }

    enc.finish();
    out
}

/// Computes Parlia `SealHash` = `keccak256(encode_header_with_chain_id(header, chain_id))`.
#[inline]
pub fn hash_with_chain_id(header: &BlockHeader, chain_id: u64) -> H256 {
    let encoded = encode_header_with_chain_id(header, chain_id);
    let digest = Keccak256::digest(&encoded);
    H256::from_slice(&digest)
}

/// Extracts the sub-second millisecond component (`0..1000`) stored in the low 8 big-endian bytes
/// of `header.prev_randao` (`mix_hash`) from Lorentz+.
#[inline]
pub fn millisecond_remainder(header: &BlockHeader) -> u64 {
    if header.prev_randao.is_zero() {
        return 0;
    }
    let bytes: [u8; 8] = header.prev_randao.as_bytes()[24..32]
        .try_into()
        .expect("slice length is 8");
    u64::from_be_bytes(bytes)
}

/// Validates that `header.prev_randao` (`mix_hash`) has all-zero top 24 bytes and a `< 1000`
/// millisecond remainder (or is completely zero prior to Lorentz).
#[inline]
pub fn is_valid_millisecond_mix_digest(header: &BlockHeader, is_lorentz: bool) -> bool {
    if !is_lorentz {
        return header.prev_randao.is_zero();
    }
    if header.prev_randao.as_bytes()[..24].iter().any(|&b| b != 0) {
        return false;
    }
    millisecond_remainder(header) < 1_000
}

/// Computes full millisecond timestamp `header.timestamp * 1000 + millisecond_remainder(header)`.
#[inline]
pub fn calculate_millisecond_timestamp(header: &BlockHeader) -> u64 {
    header
        .timestamp
        .saturating_mul(1_000)
        .saturating_add(millisecond_remainder(header))
}

/// Encodes a millisecond timestamp into `(timestamp_secs, mix_hash)` on `header` (setting
/// `mix_hash` low 8 bytes when `is_lorentz` is true, or zeroing `mix_hash` pre-Lorentz).
#[inline]
pub fn set_millisecond_timestamp(header: &mut BlockHeader, timestamp_ms: u64, is_lorentz: bool) {
    header.timestamp = timestamp_ms / 1_000;
    if is_lorentz {
        let rem = timestamp_ms % 1_000;
        let mut mix = [0u8; 32];
        mix[24..32].copy_from_slice(&rem.to_be_bytes());
        header.prev_randao = H256::from(mix);
    } else {
        header.prev_randao = H256::zero();
    }
}

/// Returns `true` if `(last_block_time_secs, block_time_secs)` crosses a UTC day boundary
/// (`86_400`s) for Feynman+ `StakeHub` breathe-block validator election.
#[inline]
pub fn is_breathe_block(last_block_time_secs: u64, block_time_secs: u64) -> bool {
    last_block_time_secs > 0
        && (last_block_time_secs / BREATHE_BLOCK_INTERVAL_SECS)
            < (block_time_secs / BREATHE_BLOCK_INTERVAL_SECS)
}

/// Returns `DIFF_INTURN` (`2`) when `proposer == inturn_validator`, else `DIFF_NOTURN` (`1`).
#[inline]
pub fn calculate_difficulty(inturn_validator: Address, proposer: Address) -> U256 {
    if inturn_validator == proposer {
        DIFF_INTURN
    } else {
        DIFF_NOTURN
    }
}

#[allow(dead_code)]
fn _ensure_rlp_encode_imported<T: RLPEncode>(_v: &T) {}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    #[test]
    fn test_millisecond_timestamp_roundtrip_and_validation() {
        let mut header = BlockHeader::default();
        set_millisecond_timestamp(&mut header, 1_745_903_100_750, true);
        assert_eq!(header.timestamp, 1_745_903_100);
        assert_eq!(millisecond_remainder(&header), 750);
        assert_eq!(calculate_millisecond_timestamp(&header), 1_745_903_100_750);
        assert!(is_valid_millisecond_mix_digest(&header, true));
        assert!(!is_valid_millisecond_mix_digest(&header, false));

        // Corrupt upper byte -> invalid
        header.prev_randao.0[0] = 1;
        assert!(!is_valid_millisecond_mix_digest(&header, true));
    }

    #[test]
    fn test_encode_header_with_chain_id_pre_bohr_vs_post_bohr() {
        let mut h = BlockHeader {
            number: 100,
            gas_limit: 140_000_000,
            timestamp: 1_720_000_000,
            extra_data: Bytes::from(vec![0x11; 32 + 65]),
            base_fee_per_gas: Some(0),
            withdrawals_root: Some(H256::repeat_byte(0x56)),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            parent_beacon_block_root: None, // Pre-Bohr (e.g. Cancun/Haber)
            ..Default::default()
        };
        let pre_bohr = encode_header_with_chain_id(&h, 56);

        // Changing signature bytes (trailing 65B) must NOT change SealHash
        let mut h_diff_sig = h.clone();
        let mut extra = vec![0x11; 32];
        extra.extend_from_slice(&[0x99; 65]);
        h_diff_sig.extra_data = Bytes::from(extra);
        assert_eq!(hash_with_chain_id(&h, 56), hash_with_chain_id(&h_diff_sig, 56));

        // Activating Bohr (`parent_beacon_block_root = Some(ZERO)`) appends post-London fields
        h.parent_beacon_block_root = Some(H256::zero());
        let post_bohr = encode_header_with_chain_id(&h, 56);
        assert!(post_bohr.len() > pre_bohr.len());
    }

    #[test]
    fn test_is_breathe_block() {
        assert!(!is_breathe_block(0, 86_400));
        assert!(!is_breathe_block(86_398, 86_399));
        assert!(is_breathe_block(86_399, 86_400));
    }
}
