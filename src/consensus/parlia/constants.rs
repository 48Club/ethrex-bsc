//! Parlia PoSA consensus protocol constants across all BNB Smart Chain hardforks.

use ethereum_types::{H256, U256};

/// Fixed 32-byte vanity prefix in `header.extra_data`.
pub const EXTRA_VANITY_LEN: usize = 32;
/// Fixed 65-byte ECDSA secp256k1 `[r(32) || s(32) || v(1)]` proposer seal suffix in `header.extra_data`.
pub const EXTRA_SEAL_LEN: usize = 65;
/// Minimum valid `header.extra_data` byte length (`32 + 65 = 97`).
pub const MIN_EXTRA_DATA_LEN: usize = EXTRA_VANITY_LEN + EXTRA_SEAL_LEN;

/// 1-byte validator count prefix added at epoch blocks from Luban+.
pub const VALIDATOR_NUMBER_SIZE: usize = 1;
/// Validator entry width prior to Luban (`20`-byte Ethereum address).
pub const VALIDATOR_BYTES_LEN_BEFORE_LUBAN: usize = 20;
/// BLS12-381 G1 compressed public key length (`48` bytes).
pub const BLS_PUBKEY_LEN: usize = 48;
/// BLS12-381 G2 compressed signature length (`96` bytes).
pub const BLS_SIGNATURE_LEN: usize = 96;
/// Validator entry width from Luban+ (`20`-byte address + `48`-byte BLS vote address = `68` bytes).
pub const VALIDATOR_BYTES_LEN_AFTER_LUBAN: usize =
    VALIDATOR_BYTES_LEN_BEFORE_LUBAN + BLS_PUBKEY_LEN;
/// 1-byte `turn_length` field appended after validator bytes at epoch blocks from Bohr+.
pub const TURN_LENGTH_SIZE: usize = 1;

/// Difficulty assigned when `coinbase` is the scheduled in-turn validator.
pub const DIFF_INTURN: U256 = U256([2, 0, 0, 0]);
/// Difficulty assigned when `coinbase` is an out-of-turn backup validator.
pub const DIFF_NOTURN: U256 = U256([1, 0, 0, 0]);

/// Default epoch length (Genesis .. Maxwell): `200` blocks.
pub const DEFAULT_EPOCH_LENGTH: u64 = 200;
/// Lorentz epoch length: `500` blocks.
pub const LORENTZ_EPOCH_LENGTH: u64 = 500;
/// Maxwell+ epoch length: `1000` blocks.
pub const MAXWELL_EPOCH_LENGTH: u64 = 1000;

/// Default consecutive blocks per validator turn prior to Bohr: `1`.
pub const DEFAULT_TURN_LENGTH: u8 = 1;
/// Expected turn length after Lorentz: `8` (governable in `3..=9` or `1`).
pub const LORENTZ_TURN_LENGTH: u8 = 8;
/// Expected turn length after Maxwell: `16`.
pub const MAXWELL_TURN_LENGTH: u8 = 16;

/// Default block interval prior to Lorentz: `3_000` ms (3 seconds).
pub const DEFAULT_BLOCK_INTERVAL_MS: u64 = 3_000;
/// Lorentz block interval: `1_500` ms (1.5 seconds).
pub const LORENTZ_BLOCK_INTERVAL_MS: u64 = 1_500;
/// Maxwell block interval: `750` ms.
pub const MAXWELL_BLOCK_INTERVAL_MS: u64 = 750;
/// Fermi+ block interval: `450` ms.
pub const FERMI_BLOCK_INTERVAL_MS: u64 = 450;

/// Initial out-of-turn backoff base before Lorentz: `1_000` ms.
pub const BACKOFF_TIME_OF_INITIAL_MS: u64 = 1_000;
/// Initial out-of-turn backoff base from Lorentz+: `2_000` ms.
pub const LORENTZ_BACKOFF_TIME_OF_INITIAL_MS: u64 = 2_000;
/// Per-rank out-of-turn wiggle step: `1_000` ms (`500` ms pre-Ramanujan random bound, `1_000` ms deterministic Planck+).
pub const BACKOFF_TIME_OF_WIGGLE_MS: u64 = 1_000;
/// Pre-Planck random wiggle unit: `500` ms.
pub const WIGGLE_TIME_BEFORE_PLANCK_MS: u64 = 500;
/// Pre-Ramanujan fixed initial backoff: `500` ms (`wiggleTime = 500ms`).
pub const FIXED_BACKOFF_BEFORE_RAMANUJAN_MS: u64 = 200;

/// Gas limit set on trailing Parlia system transactions (`u64::MAX / 2 == i64::MAX as u64 == 0x7fff_ffff_ffff_ffff`,
/// matching `go-bsc` `math.MaxInt64` and `reth-bsc` `u64::MAX / 2`).
pub const SYSTEM_TX_GAS_LIMIT: u64 = u64::MAX / 2;
/// Producer gas reserve set aside for Parlia post-execution system transactions.
pub const SYSTEM_GAS_RESERVE: u64 = 1_000_000;

/// Fast Finality reward distribution interval (`200` blocks, independent of epoch length!).
pub const FINALITY_REWARD_INTERVAL: u64 = 200;
/// Breathe-block UTC day interval in seconds (`86_400` seconds on Mainnet/Chapel).
pub const BREATHE_BLOCK_INTERVAL_SECS: u64 = 86_400;

/// Maximum ancestor generation depth for BLS VoteAttestation pre-Fermi (`1` = direct parent only).
pub const K_ANCESTOR_GENERATION_DEPTH_DEFAULT: u64 = 1;
/// Maximum ancestor generation depth for BLS VoteAttestation from Fermi+ (`3`).
pub const K_ANCESTOR_GENERATION_DEPTH_FERMI: u64 = 3;

/// Maximum future block timestamp drift allowed on import (`15` seconds pre-Lorentz, `3` seconds Lorentz+).
pub const ALLOWED_FUTURE_BLOCK_TIME_SECS: u64 = 15;
pub const LORENTZ_ALLOWED_FUTURE_BLOCK_TIME_MS: u64 = 3_000;

/// BLS12-381 Fast Finality domain separation tag (`BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_`).
pub const BLST_DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

/// Maximum cached votes in `VotePool`.
pub const MAX_VOTE_POOL_CAPACITY: usize = 16_384;
/// Horizon (in blocks ahead of canonical head) accepted as future votes in `VotePool`.
pub const FUTURE_VOTE_BLOCK_HORIZON: u64 = 256;

/// `keccak256(rlp([]))` — empty uncle / ommers hash required on every Parlia header.
pub const EMPTY_OMMERS_HASH: H256 = H256([
    0x1d, 0xcc, 0x4d, 0xe8, 0xde, 0xc7, 0x5d, 0x7a, 0xab, 0x85, 0xb5, 0x67, 0xb6, 0xcc, 0xd4, 0x1a,
    0xd3, 0x12, 0x45, 0x1b, 0x94, 0x8a, 0x74, 0x13, 0xf0, 0xa1, 0x42, 0xfd, 0x40, 0xd4, 0x93, 0x47,
]);

/// Empty trie root (`keccak256(0x80)`), required for `header.withdrawals_root` from Cancun+.
pub const EMPTY_WITHDRAWALS_HASH: H256 = H256([
    0x56, 0xe8, 0x1f, 0x17, 0x1b, 0xcc, 0x55, 0xa6, 0xff, 0x83, 0x45, 0xe6, 0x92, 0xc0, 0xf8, 0x6e,
    0x5b, 0x48, 0xe0, 0x1b, 0x99, 0x6c, 0xad, 0xc0, 0x01, 0x62, 0x2f, 0xb5, 0xe3, 0x63, 0xb4, 0x21,
]);

/// `sha256(b"")` — empty EIP-7685 execution requests hash.
pub const EMPTY_REQUESTS_HASH: H256 = H256([
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
]);
