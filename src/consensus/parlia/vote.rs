//! Luban / Plato BLS12-381 Fast Finality vote structures, RLP codecs, and BLS aggregate
//! verification (`VoteAddress`, `VoteSignature`, `VoteData`, `VoteEnvelope`, `VoteAttestation`).

use bytes::Bytes;
use ethereum_types::H256;
use ethrex_rlp::{
    decode::RLPDecode,
    encode::RLPEncode,
    error::RLPDecodeError,
    structs::{Decoder, Encoder},
};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};

use super::{
    constants::{BLS_PUBKEY_LEN, BLS_SIGNATURE_LEN, BLST_DST},
    error::ParliaConsensusError,
};

/// 48-byte compressed BLS12-381 G1 validator vote address.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VoteAddress(pub [u8; BLS_PUBKEY_LEN]);

impl Default for VoteAddress {
    fn default() -> Self {
        Self([0u8; BLS_PUBKEY_LEN])
    }
}

impl std::fmt::Debug for VoteAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "0x{}", hex::encode(self.0))
    }
}

impl std::fmt::Display for VoteAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "0x{}", hex::encode(self.0))
    }
}

impl From<[u8; BLS_PUBKEY_LEN]> for VoteAddress {
    fn from(v: [u8; BLS_PUBKEY_LEN]) -> Self {
        Self(v)
    }
}

impl VoteAddress {
    pub const ZERO: Self = Self([0u8; BLS_PUBKEY_LEN]);

    pub fn from_slice(slice: &[u8]) -> Self {
        let mut out = [0u8; BLS_PUBKEY_LEN];
        out.copy_from_slice(slice);
        Self(out)
    }

    pub fn try_from_slice(slice: &[u8]) -> Option<Self> {
        if slice.len() != BLS_PUBKEY_LEN {
            return None;
        }
        Some(Self::from_slice(slice))
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn is_zero(&self) -> bool {
        self.0.iter().all(|&b| b == 0)
    }
}

impl AsRef<[u8]> for VoteAddress {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Serialize for VoteAddress {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&format!("0x{}", hex::encode(self.0)))
    }
}

impl<'de> Deserialize<'de> for VoteAddress {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        let trimmed = s.strip_prefix("0x").unwrap_or(&s);
        let raw = hex::decode(trimmed).map_err(serde::de::Error::custom)?;
        if raw.len() != BLS_PUBKEY_LEN {
            return Err(serde::de::Error::custom(format!(
                "expected {BLS_PUBKEY_LEN}-byte VoteAddress, got {}",
                raw.len()
            )));
        }
        Ok(Self::from_slice(&raw))
    }
}

impl RLPEncode for VoteAddress {
    fn encode(&self, buf: &mut dyn bytes::BufMut) {
        self.0.as_slice().encode(buf);
    }
}

impl RLPDecode for VoteAddress {
    fn decode_unfinished(rlp: &[u8]) -> Result<(Self, &[u8]), RLPDecodeError> {
        let (bytes, rest) = Bytes::decode_unfinished(rlp)?;
        if bytes.len() != BLS_PUBKEY_LEN {
            return Err(RLPDecodeError::InvalidLength);
        }
        Ok((Self::from_slice(&bytes), rest))
    }
}

/// 96-byte compressed BLS12-381 G2 signature.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct VoteSignature(pub [u8; BLS_SIGNATURE_LEN]);

impl Default for VoteSignature {
    fn default() -> Self {
        Self([0u8; BLS_SIGNATURE_LEN])
    }
}

impl std::fmt::Debug for VoteSignature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "0x{}", hex::encode(self.0))
    }
}

impl VoteSignature {
    pub fn from_slice(slice: &[u8]) -> Self {
        let mut out = [0u8; BLS_SIGNATURE_LEN];
        out.copy_from_slice(slice);
        Self(out)
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for VoteSignature {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Serialize for VoteSignature {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&format!("0x{}", hex::encode(self.0)))
    }
}

impl<'de> Deserialize<'de> for VoteSignature {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        let trimmed = s.strip_prefix("0x").unwrap_or(&s);
        let raw = hex::decode(trimmed).map_err(serde::de::Error::custom)?;
        if raw.len() != BLS_SIGNATURE_LEN {
            return Err(serde::de::Error::custom(format!(
                "expected {BLS_SIGNATURE_LEN}-byte VoteSignature, got {}",
                raw.len()
            )));
        }
        Ok(Self::from_slice(&raw))
    }
}

impl RLPEncode for VoteSignature {
    fn encode(&self, buf: &mut dyn bytes::BufMut) {
        self.0.as_slice().encode(buf);
    }
}

impl RLPDecode for VoteSignature {
    fn decode_unfinished(rlp: &[u8]) -> Result<(Self, &[u8]), RLPDecodeError> {
        let (bytes, rest) = Bytes::decode_unfinished(rlp)?;
        if bytes.len() != BLS_SIGNATURE_LEN {
            return Err(RLPDecodeError::InvalidLength);
        }
        Ok((Self::from_slice(&bytes), rest))
    }
}

/// Fast Finality Casper-style source -> target checkpoint link signed by validators.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VoteData {
    pub source_number: u64,
    pub source_hash: H256,
    pub target_number: u64,
    pub target_hash: H256,
}

impl VoteData {
    /// Signing digest: `keccak256(rlp(self))`.
    pub fn hash(&self) -> H256 {
        let mut buf = Vec::with_capacity(96);
        self.encode(&mut buf);
        H256::from_slice(&Keccak256::digest(&buf))
    }
}

impl RLPEncode for VoteData {
    fn encode(&self, buf: &mut dyn bytes::BufMut) {
        Encoder::new(buf)
            .encode_field(&self.source_number)
            .encode_field(&self.source_hash)
            .encode_field(&self.target_number)
            .encode_field(&self.target_hash)
            .finish();
    }
}

impl RLPDecode for VoteData {
    fn decode_unfinished(rlp: &[u8]) -> Result<(Self, &[u8]), RLPDecodeError> {
        let decoder = Decoder::new(rlp)?;
        let (source_number, decoder) = decoder.decode_field("source_number")?;
        let (source_hash, decoder) = decoder.decode_field("source_hash")?;
        let (target_number, decoder) = decoder.decode_field("target_number")?;
        let (target_hash, decoder) = decoder.decode_field("target_hash")?;
        let rest = decoder.finish()?;
        Ok((
            Self {
                source_number,
                source_hash,
                target_number,
                target_hash,
            },
            rest,
        ))
    }
}

/// Individual validator BLS vote broadcast over `bsc/1` & `bsc/2` `VotesPacket` (`0x01`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VoteEnvelope {
    pub vote_address: VoteAddress,
    pub signature: VoteSignature,
    pub data: VoteData,
}

impl VoteEnvelope {
    pub fn hash(&self) -> H256 {
        let mut buf = Vec::with_capacity(256);
        self.encode(&mut buf);
        H256::from_slice(&Keccak256::digest(&buf))
    }

    /// Verifies this single BLS vote against `self.vote_address` and `self.data.hash()`.
    pub fn verify(&self) -> Result<(), ParliaConsensusError> {
        let pk = blst::min_pk::PublicKey::key_validate(self.vote_address.as_slice())
            .map_err(|e| ParliaConsensusError::InvalidAttestation(format!("invalid BLS pubkey: {e:?}")))?;
        let sig = blst::min_pk::Signature::from_bytes(self.signature.as_slice())
            .map_err(|e| ParliaConsensusError::InvalidAttestation(format!("invalid BLS sig: {e:?}")))?;
        let msg = self.data.hash();
        let err = sig.verify(true, msg.as_bytes(), BLST_DST, &[], &pk, true);
        if err != blst::BLST_ERROR::BLST_SUCCESS {
            return Err(ParliaConsensusError::InvalidAttestation(format!(
                "single BLS vote verify failed: {err:?}"
            )));
        }
        Ok(())
    }
}

impl RLPEncode for VoteEnvelope {
    fn encode(&self, buf: &mut dyn bytes::BufMut) {
        Encoder::new(buf)
            .encode_field(&self.vote_address)
            .encode_field(&self.signature)
            .encode_field(&self.data)
            .finish();
    }
}

impl RLPDecode for VoteEnvelope {
    fn decode_unfinished(rlp: &[u8]) -> Result<(Self, &[u8]), RLPDecodeError> {
        let decoder = Decoder::new(rlp)?;
        let (vote_address, decoder) = decoder.decode_field("vote_address")?;
        let (signature, decoder) = decoder.decode_field("signature")?;
        let (data, decoder) = decoder.decode_field("data")?;
        let rest = decoder.finish()?;
        Ok((
            Self {
                vote_address,
                signature,
                data,
            },
            rest,
        ))
    }
}

/// Aggregated BLS Fast Finality attestation embedded in `header.extra_data` (Luban+).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoteAttestation {
    /// 64-bit bitset indexing the active validator list (bit `i` = 1 if validator `i` signed).
    pub vote_address_set: u64,
    /// Aggregated BLS12-381 G2 signature over `data.hash()`.
    pub agg_signature: VoteSignature,
    /// Source -> target checkpoint data.
    pub data: VoteData,
    /// Reserved extension field (must be empty).
    pub extra: Bytes,
}

impl VoteAttestation {
    /// Verifies quorum (`>= ceil(2 * N / 3)`), reserved bitmask bounds, non-empty `extra`, and
    /// `blst::min_pk::Signature::fast_aggregate_verify` against the active ordered BLS keys.
    pub fn verify_against_validators(
        &self,
        ordered_vote_addrs: &[VoteAddress],
    ) -> Result<(), ParliaConsensusError> {
        const MAX_ATTESTATION_EXTRA_LEN: usize = 256;
        if self.extra.len() > MAX_ATTESTATION_EXTRA_LEN {
            return Err(ParliaConsensusError::InvalidAttestation(format!(
                "VoteAttestation.extra ({} bytes) exceeds max {MAX_ATTESTATION_EXTRA_LEN}",
                self.extra.len()
            )));
        }
        let val_count = ordered_vote_addrs.len();
        if val_count == 0 || val_count > 64 {
            return Err(ParliaConsensusError::InvalidAttestation(format!(
                "invalid validator count {val_count} for 64-bit vote_address_set"
            )));
        }
        let voted_count = self.vote_address_set.count_ones() as usize;
        if voted_count > val_count {
            return Err(ParliaConsensusError::InvalidAttestation(format!(
                "vote_address_set popcount {voted_count} exceeds validator count {val_count}"
            )));
        }
        let quorum = (val_count * 2).div_ceil(3);
        if voted_count < quorum {
            return Err(ParliaConsensusError::InvalidAttestation(format!(
                "insufficient BLS votes: got {voted_count}, need >= {quorum} of {val_count}"
            )));
        }

        let mut pks = Vec::with_capacity(voted_count);
        for (idx, vote_addr) in ordered_vote_addrs.iter().enumerate() {
            if (self.vote_address_set & (1u64 << idx)) != 0 {
                let pk = blst::min_pk::PublicKey::key_validate(vote_addr.as_slice()).map_err(
                    |e| {
                        ParliaConsensusError::InvalidAttestation(format!(
                            "validator #{idx} invalid BLS key: {e:?}"
                        ))
                    },
                )?;
                pks.push(pk);
            }
        }
        // Match `go-bsc` `parlia.go:563`: quorum must be satisfied by ACTUAL matched validators
        // (`0..val_count`), not by out-of-range high bits counted in `vote_address_set.count_ones()`.
        if pks.len() < quorum {
            return Err(ParliaConsensusError::InvalidAttestation(format!(
                "insufficient valid validator BLS votes: got {}, need >= {quorum} of {val_count}",
                pks.len()
            )));
        }
        let pk_refs: Vec<&blst::min_pk::PublicKey> = pks.iter().collect();
        let sig = blst::min_pk::Signature::from_bytes(self.agg_signature.as_slice()).map_err(
            |e| ParliaConsensusError::InvalidAttestation(format!("invalid agg BLS sig: {e:?}")),
        )?;
        let msg = self.data.hash();
        let err = sig.fast_aggregate_verify(true, msg.as_bytes(), BLST_DST, &pk_refs);
        if err != blst::BLST_ERROR::BLST_SUCCESS {
            return Err(ParliaConsensusError::InvalidAttestation(format!(
                "fast_aggregate_verify failed: {err:?}"
            )));
        }
        Ok(())
    }
}

impl RLPEncode for VoteAttestation {
    fn encode(&self, buf: &mut dyn bytes::BufMut) {
        Encoder::new(buf)
            .encode_field(&self.vote_address_set)
            .encode_field(&self.agg_signature)
            .encode_field(&self.data)
            .encode_field(&self.extra)
            .finish();
    }
}

impl RLPDecode for VoteAttestation {
    fn decode_unfinished(rlp: &[u8]) -> Result<(Self, &[u8]), RLPDecodeError> {
        let decoder = Decoder::new(rlp)?;
        let (vote_address_set, decoder) = decoder.decode_field("vote_address_set")?;
        let (agg_signature, decoder) = decoder.decode_field("agg_signature")?;
        let (data, decoder) = decoder.decode_field("data")?;
        let (extra, decoder) = decoder.decode_field("extra")?;
        let rest = decoder.finish()?;
        Ok((
            Self {
                vote_address_set,
                agg_signature,
                data,
                extra,
            },
            rest,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use blst::min_pk::{AggregateSignature, SecretKey};

    #[test]
    fn test_bls_vote_and_attestation_rlp_and_verify() {
        let sk0 = SecretKey::key_gen(&[0x11; 32], &[]).unwrap();
        let sk1 = SecretKey::key_gen(&[0x22; 32], &[]).unwrap();
        let sk2 = SecretKey::key_gen(&[0x33; 32], &[]).unwrap();

        let va0 = VoteAddress(sk0.sk_to_pk().to_bytes());
        let va1 = VoteAddress(sk1.sk_to_pk().to_bytes());
        let va2 = VoteAddress(sk2.sk_to_pk().to_bytes());

        let data = VoteData {
            source_number: 100,
            source_hash: H256::repeat_byte(0xaa),
            target_number: 101,
            target_hash: H256::repeat_byte(0xbb),
        };
        let msg = data.hash();

        let sig0 = sk0.sign(msg.as_bytes(), BLST_DST, &[]);
        let sig2 = sk2.sign(msg.as_bytes(), BLST_DST, &[]);

        let env0 = VoteEnvelope {
            vote_address: va0,
            signature: VoteSignature(sig0.to_bytes()),
            data,
        };
        env0.verify().expect("single BLS vote verifies");

        let mut encoded_env = Vec::new();
        env0.encode(&mut encoded_env);
        let decoded_env = VoteEnvelope::decode(&encoded_env).unwrap();
        assert_eq!(decoded_env, env0);

        let agg = AggregateSignature::aggregate(&[&sig0, &sig2], true)
            .unwrap()
            .to_signature();
        let attestation = VoteAttestation {
            vote_address_set: (1 << 0) | (1 << 2), // 2 of 3 validators >= ceil(2*3/3) = 2
            agg_signature: VoteSignature(agg.to_bytes()),
            data,
            extra: Bytes::new(),
        };

        let mut encoded_att = Vec::new();
        attestation.encode(&mut encoded_att);
        let decoded_att = VoteAttestation::decode(&encoded_att).unwrap();
        assert_eq!(decoded_att, attestation);
        decoded_att
            .verify_against_validators(&[va0, va1, va2])
            .expect("2-of-3 quorum aggregate signature verifies");

        // 1-of-3 fails quorum
        let under_quorum = VoteAttestation {
            vote_address_set: 1 << 0,
            agg_signature: VoteSignature(sig0.to_bytes()),
            data,
            extra: Bytes::new(),
        };
        assert!(under_quorum.verify_against_validators(&[va0, va1, va2]).is_err());

        // [C-02] High bit >= validator count is ignored as long as popcount <= validator count
        // AND the matched in-range validators still meet quorum.
        let with_high_bit = VoteAttestation {
            vote_address_set: (1 << 0) | (1 << 2) | (1 << 10),
            agg_signature: VoteSignature(agg.to_bytes()),
            data,
            extra: Bytes::new(),
        };
        assert_eq!(with_high_bit.vote_address_set.count_ones(), 3);
        with_high_bit
            .verify_against_validators(&[va0, va1, va2])
            .expect("high bit ignored when popcount <= val_count and matched pks meet quorum");

        // Regression test [RB-01]: 1 real validator + 1 out-of-range high bit has popcount == 2
        // (>= quorum 2) but only 1 matched validator key (< 2), so it MUST be rejected.
        let forged_quorum = VoteAttestation {
            vote_address_set: (1 << 0) | (1 << 10),
            agg_signature: VoteSignature(sig0.to_bytes()),
            data,
            extra: Bytes::new(),
        };
        assert_eq!(forged_quorum.vote_address_set.count_ones(), 2);
        assert!(
            forged_quorum
                .verify_against_validators(&[va0, va1, va2])
                .is_err(),
            "single validator with dummy high bit must not forge quorum"
        );

        // Popcount > validator count must still be rejected.
        let over_popcount = VoteAttestation {
            vote_address_set: (1 << 0) | (1 << 1) | (1 << 2) | (1 << 10),
            agg_signature: VoteSignature(agg.to_bytes()),
            data,
            extra: Bytes::new(),
        };
        assert!(over_popcount.verify_against_validators(&[va0, va1, va2]).is_err());
    }
}
