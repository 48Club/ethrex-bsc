//! BNB Smart Chain EVM execution engine, Nano security blacklist, historical HertzFix storage
//! patches, and fork-gated BSC custom precompiles (`0x64..0x69`, `0x70`, Haber `0x100`).

pub mod blacklist;
pub mod diff_index;
pub mod executor;
pub mod patch;
pub mod precompiles;

pub use diff_index::{
    BlockDiffRecord, BscDiffManager, DEFAULT_DIFF_BLOCK_RETENTION, SignedBalanceDelta,
    TxBalanceDiff,
};
pub use executor::{
    AssembledBlockOutcome, BscBlockExecutor, BscChainExtension, BscExecutionMode,
    bsc_opcode_44_prev_randao, evm_config_for_bsc_header, sign_legacy_system_tx,
    system_tx_signing_hash,
};
pub use precompiles::BscCustomPrecompiles;
