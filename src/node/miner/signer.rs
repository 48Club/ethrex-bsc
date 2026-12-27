//! Validator ECDSA secp256k1 block & system-transaction signer (`MinerSigner`), supporting raw hex
//! private keys, Web3 JSON keystores, and deterministic `--mining.dev` local keys.

use std::path::Path;

use ethereum_types::Address;
use secp256k1::{PublicKey, SECP256K1, SecretKey};
use sha3::{Digest, Keccak256};

/// Deterministic devnet validator private key (`0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80`,
/// address `0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266`).
pub const DEV_VALIDATOR_PRIVKEY_HEX: &str =
    "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

#[derive(Clone)]
pub struct MinerSigner {
    secret_key: SecretKey,
    address: Address,
}

impl std::fmt::Debug for MinerSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MinerSigner")
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

impl MinerSigner {
    pub fn from_secret_key(secret_key: SecretKey) -> Self {
        let pubkey = PublicKey::from_secret_key(SECP256K1, &secret_key);
        let digest = Keccak256::digest(&pubkey.serialize_uncompressed()[1..]);
        let address = Address::from_slice(&digest[12..32]);
        Self {
            secret_key,
            address,
        }
    }

    pub fn from_hex(hex_key: &str) -> eyre::Result<Self> {
        let trimmed = hex_key.trim().strip_prefix("0x").unwrap_or(hex_key.trim());
        let raw = hex::decode(trimmed)
            .map_err(|e| eyre::eyre!("invalid hex validator private key: {e}"))?;
        let sk = SecretKey::from_slice(&raw)
            .map_err(|e| eyre::eyre!("invalid secp256k1 validator private key: {e}"))?;
        Ok(Self::from_secret_key(sk))
    }

    pub fn from_keystore(keystore_path: &Path, password: &str) -> eyre::Result<Self> {
        let raw = eth_keystore::decrypt_key(keystore_path, password)
            .map_err(|e| eyre::eyre!("failed to decrypt validator keystore {}: {e}", keystore_path.display()))?;
        let sk = SecretKey::from_slice(&raw)
            .map_err(|e| eyre::eyre!("invalid secp256k1 key in keystore: {e}"))?;
        Ok(Self::from_secret_key(sk))
    }

    pub fn dev_signer() -> Self {
        Self::from_hex(DEV_VALIDATOR_PRIVKEY_HEX).expect("valid dev validator key")
    }

    pub fn secret_key(&self) -> &SecretKey {
        &self.secret_key
    }

    pub fn address(&self) -> Address {
        self.address
    }
}
