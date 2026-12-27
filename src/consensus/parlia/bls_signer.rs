//! Local BLS12-381 Fast Finality vote signer for active validator nodes.

use std::path::Path;

use blst::min_pk::SecretKey;

use super::{
    constants::BLST_DST,
    vote::{VoteAddress, VoteData, VoteEnvelope, VoteSignature},
};

/// Holds a validator's BLS12-381 secret key and derived 48-byte [`VoteAddress`].
pub struct BlsSigner {
    secret_key: SecretKey,
    vote_address: VoteAddress,
}

impl std::fmt::Debug for BlsSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlsSigner")
            .field("vote_address", &self.vote_address)
            .finish_non_exhaustive()
    }
}

impl BlsSigner {
    /// Creates a [`BlsSigner`] from raw 32-byte BLS secret key bytes.
    pub fn from_secret_bytes(bytes: &[u8]) -> eyre::Result<Self> {
        let secret_key = SecretKey::from_bytes(bytes)
            .map_err(|e| eyre::eyre!("invalid 32-byte BLS secret key: {e:?}"))?;
        let vote_address = VoteAddress(secret_key.sk_to_pk().to_bytes());
        Ok(Self {
            secret_key,
            vote_address,
        })
    }

    /// Creates a [`BlsSigner`] from a hex-encoded 32-byte BLS secret key string.
    pub fn from_hex(hex_key: &str) -> eyre::Result<Self> {
        let trimmed = hex_key.trim().strip_prefix("0x").unwrap_or(hex_key.trim());
        let raw = hex::decode(trimmed)
            .map_err(|e| eyre::eyre!("invalid hex BLS secret key: {e}"))?;
        Self::from_secret_bytes(&raw)
    }

    /// Loads a hex-encoded 32-byte BLS secret key from `path`.
    pub fn from_file(path: &Path) -> eyre::Result<Self> {
        let contents = std::fs::read_to_string(path)
            .map_err(|e| eyre::eyre!("failed to read BLS key file {}: {e}", path.display()))?;
        Self::from_hex(&contents)
    }

    /// Deterministic devnet BLS key generated from a 32-byte IKM seed.
    pub fn from_seed(seed: &[u8; 32]) -> eyre::Result<Self> {
        let secret_key = SecretKey::key_gen(seed, &[])
            .map_err(|e| eyre::eyre!("failed to derive BLS key from seed: {e:?}"))?;
        let vote_address = VoteAddress(secret_key.sk_to_pk().to_bytes());
        Ok(Self {
            secret_key,
            vote_address,
        })
    }

    pub fn vote_address(&self) -> VoteAddress {
        self.vote_address
    }

    /// Signs `data` under `BLST_DST` and returns a ready-to-broadcast [`VoteEnvelope`].
    pub fn sign_vote(&self, data: VoteData) -> VoteEnvelope {
        let digest = data.hash();
        let sig = self.secret_key.sign(digest.as_bytes(), BLST_DST, &[]);
        VoteEnvelope {
            vote_address: self.vote_address,
            signature: VoteSignature(sig.to_bytes()),
            data,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethereum_types::H256;

    #[test]
    fn test_bls_signer_produces_verifiable_vote() {
        let signer = BlsSigner::from_seed(&[0x55; 32]).unwrap();
        let vote = signer.sign_vote(VoteData {
            source_number: 10,
            source_hash: H256::repeat_byte(0x01),
            target_number: 11,
            target_hash: H256::repeat_byte(0x02),
        });
        assert_eq!(vote.vote_address, signer.vote_address());
        vote.verify().expect("BLS vote from BlsSigner verifies");
    }
}
