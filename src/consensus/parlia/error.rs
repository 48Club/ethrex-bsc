//! Parlia PoSA consensus error definitions.

use ethereum_types::{Address, H256, U256};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParliaConsensusError {
    #[error("missing 32-byte extra-data vanity prefix (len={0})")]
    ExtraMissingVanity(usize),
    #[error("missing 65-byte extra-data signature seal (len={0})")]
    ExtraMissingSignature(usize),
    #[error("invalid extra-data format at block {block}: {reason}")]
    InvalidExtraData { block: u64, reason: String },
    #[error("non-zero header nonce on Parlia block: {0:?}")]
    InvalidNonce([u8; 8]),
    #[error("invalid ommers hash: expected empty ommers hash, got {0:?}")]
    InvalidOmmersHash(H256),
    #[error("invalid mixHash / prevRandao millisecond remainder: {0:?}")]
    InvalidMixDigest(H256),
    #[error("invalid Parlia baseFeePerGas: expected Some(0) post-London, got {0:?}")]
    InvalidBaseFee(Option<u64>),
    #[error("invalid withdrawals_root: expected {expected:?}, got {actual:?}")]
    InvalidWithdrawalsRoot {
        expected: Option<H256>,
        actual: Option<H256>,
    },
    #[error("invalid parent_beacon_block_root: expected {expected:?}, got {actual:?}")]
    InvalidParentBeaconRoot {
        expected: Option<H256>,
        actual: Option<H256>,
    },
    #[error("invalid requests_hash: expected {expected:?}, got {actual:?}")]
    InvalidRequestsHash {
        expected: bool,
        actual: Option<H256>,
    },
    #[error("invalid blob header fields at block {block}: {reason}")]
    InvalidBlobFields { block: u64, reason: String },
    #[error("invalid block gas limit {child} relative to parent {parent}")]
    InvalidGasLimit { parent: u64, child: u64 },
    #[error("block gas_used {gas_used} exceeds gas_limit {gas_limit}")]
    GasUsedExceedsLimit { gas_used: u64, gas_limit: u64 },
    #[error("ECDSA signature recovery failed: {0}")]
    RecoverSignatureFailed(String),
    #[error("header coinbase {coinbase:?} does not match recovered seal signer {signer:?}")]
    CoinbaseMismatch { coinbase: Address, signer: Address },
    #[error("unauthorized validator {0:?}")]
    UnauthorizedValidator(Address),
    #[error("validator {0:?} signed too recently")]
    RecentlySigned(Address),
    #[error("invalid difficulty: expected {expected}, got {actual}")]
    InvalidDifficulty { expected: U256, actual: U256 },
    #[error("block timestamp {actual_ms}ms earlier than required {min_ms}ms")]
    TimestampTooEarly { min_ms: u64, actual_ms: u64 },
    #[error("block timestamp {actual_ms}ms too far in the future (now={now_ms}ms)")]
    TimestampInFuture { now_ms: u64, actual_ms: u64 },
    #[error("invalid turn length {0}: must be 1 or in 3..=9 (or 16 post-Maxwell)")]
    InvalidTurnLength(u8),
    #[error("invalid BLS VoteAttestation: {0}")]
    InvalidAttestation(String),
    #[error("missing parent snapshot for {0:?}")]
    MissingParentSnapshot(H256),
    #[error("double-sign block proposal detected at height {number} by {validator:?}")]
    DoubleSignBlock { number: u64, validator: Address },
    #[error("snapshot store error: {0}")]
    Store(String),
}
