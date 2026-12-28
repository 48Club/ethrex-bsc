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
        .encode_field(&header.nonce.to_be_bytes());

    // BEP-402 (Bohr+): post-London optional fields are included in SealHash iff
    // `parent_beacon_block_root == Some(H256::zero())`, matching `go-bsc` `types.EncodeSigHeader`
    // and `reth-bsc` `encode_header_with_chain_id`.
    if let Some(parent_beacon_block_root) = header.parent_beacon_block_root
        && parent_beacon_block_root == H256::zero()
    {
        enc = enc
            .encode_field(&header.base_fee_per_gas.unwrap_or_default())
            .encode_field(&header.withdrawals_root.unwrap_or_default())
            .encode_field(&header.blob_gas_used.unwrap_or_default())
            .encode_field(&header.excess_blob_gas.unwrap_or_default())
            .encode_field(&parent_beacon_block_root);
        if let Some(ref requests_hash) = header.requests_hash {
            enc = enc.encode_field(requests_hash);
        }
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

    #[test]
    fn test_mainnet_block_141892001_header_hash_and_proposer_recovery() {
        use std::str::FromStr;
        use std::sync::Arc;
        use ethereum_types::Bloom;
        use crate::chainspec::bsc_mainnet;
        use crate::consensus::parlia::Parlia;

        let extra_hex = "db8301080388353162633061313189676f312e32352e3134836c696e23d35e07f8b5831fffffb860a08a17205aa070f3a429201309d8d9c790380611157168db916334d6ad3785c3902113109c266c2e2ef051fee16a74f80dee328e50d4b57c47af16d2da87aff7c1028f8b35ab4ad7d1e9558d0f7154ef8542f8e75082b26fc694df5bd348cc1ff84c840875199fa005c011de6028f3bb8661cf1d250b273edaf4eb939925366eada87120990ae7a584087519a0a08d4a669f80855528f7c5c685d114dc089496d3480ea3ca64043dfbf32a4d1805807ed18b1ac736559849797313559f03b5b9373f478a9d14fc56ea0adf53c60cca61054fe50f47464c83d720729e84561bd246b83afa3a225f603c9f80dcba089301";
        let bloom_hex = "00ee8b00812e063048a4106081718457004c1100002423600020061285b028840582127060408802515b881d80270002c08a480814c120042495520860247288078f0a5440c2401c110014f90200462260760483a0a52a2dc944102c8405a0d1141800a9033a0920004090401428aa8018199305550000106010567a2018408a40503090090a024285801808006261c289b55c4b000878394200a97604a00922960100008124203a6fa000842380c0221060804a520e04c0a02c28281161c43090890032a020022020422c04201006006635a489609a53bd705040b6b82af01008502ee13956404c39430085a084c14e224481030022b741c100381001891392";

        let expected_miner = Address::from_str("0x5cf810ab8c718ac065b45f892a5badab2b2946b9").unwrap();
        let expected_hash = H256::from_str("0x5d69969839e4283fea7bb0c8f1b5bb0b01eaa7eb3b16c76b3c34190b89e13f51").unwrap();

        let header = BlockHeader {
            parent_hash: H256::from_str("0x8d4a669f80855528f7c5c685d114dc089496d3480ea3ca64043dfbf32a4d1805").unwrap(),
            ommers_hash: H256::from_str("0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347").unwrap(),
            coinbase: expected_miner,
            state_root: H256::from_str("0x957e945e71516ff6543795fb6cf4567d16ad6b57aea8e5a965737aaa561b0162").unwrap(),
            transactions_root: H256::from_str("0x403e1a65f419615b33ffbf8e8b6bf15f6b2151fe5b034954ad8e84e777230f44").unwrap(),
            receipts_root: H256::from_str("0xb4f666200c2a3c100e85541489502ee3a8cac0bedbf00fb2cfe93e6c7f8432e5").unwrap(),
            logs_bloom: Bloom::from_slice(&hex::decode(bloom_hex).unwrap()),
            difficulty: U256::from(2u64),
            number: 0x87519a1,
            gas_limit: 0x4c4b400,
            gas_used: 0x646bb3,
            timestamp: 0x6b31b39c,
            extra_data: Bytes::from(hex::decode(extra_hex).unwrap()),
            prev_randao: H256::from_str("0x000000000000000000000000000000000000000000000000000000000000028a").unwrap(),
            nonce: 0,
            base_fee_per_gas: Some(0),
            withdrawals_root: Some(H256::from_str("0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421").unwrap()),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            parent_beacon_block_root: Some(H256::zero()),
            requests_hash: Some(H256::from_str("0x000000000000000000000002367774398f52fd5169a10e0f5b3b2577fd4d166c").unwrap()),
            ..Default::default()
        };

        assert_eq!(header.hash(), expected_hash);
        let parlia = Parlia::new(Arc::new(bsc_mainnet()));
        let recovered = parlia.recover_proposer(&header).expect("recover proposer");
        assert_eq!(recovered, expected_miner);

        let att = parlia
            .get_vote_attestation_from_header(&header, 1_000)
            .expect("decode vote attestation")
            .expect("present vote attestation");
        assert_eq!(att.data.source_number, 0x875199f);
        assert_eq!(att.data.target_number, 0x87519a0);
    }
}
