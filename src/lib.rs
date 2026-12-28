//! `ethrex-bsc`: BNB Smart Chain (BSC) execution and Parlia PoSA consensus client built on `ethrex`.

#![recursion_limit = "256"]

pub mod chainspec;
pub mod cli;
pub mod consensus;
pub mod evm;
pub mod hardforks;
pub mod node;
pub mod rpc;
pub mod shared;
pub mod system_contracts;
