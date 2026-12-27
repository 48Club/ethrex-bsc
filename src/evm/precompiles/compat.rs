//! Lightweight adapter mapping BSC precompile functions onto `ethrex-levm` (`CustomPrecompiles`)
//! without pulling in `revm`.

use std::borrow::Cow;

use alloy_primitives::{Address as AlloyAddress, B256, B512, Bytes as AlloyBytes};
use bytes::Bytes;
use ethrex_levm::errors::{ExceptionalHalt, PrecompileError as LevmPrecompileError, VMError};
use sha3::{Digest, Keccak256};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrecompileId {
    Custom(Cow<'static, str>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrecompileHalt {
    OutOfGas,
    Other(Cow<'static, str>),
}

impl PrecompileHalt {
    pub fn other(msg: impl Into<Cow<'static, str>>) -> Self {
        Self::Other(msg.into())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrecompileStatus {
    Success,
    Revert,
    Halt(PrecompileHalt),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrecompileOutput {
    pub gas_used: u64,
    pub bytes: AlloyBytes,
    pub reservoir: u64,
    pub status: PrecompileStatus,
}

impl PrecompileOutput {
    pub fn new(gas_used: u64, bytes: AlloyBytes, reservoir: u64) -> Self {
        Self {
            gas_used,
            bytes,
            reservoir,
            status: PrecompileStatus::Success,
        }
    }

    pub fn revert(gas_used: u64, bytes: AlloyBytes, reservoir: u64) -> Self {
        Self {
            gas_used,
            bytes,
            reservoir,
            status: PrecompileStatus::Revert,
        }
    }

    pub fn halt(reason: PrecompileHalt, reservoir: u64) -> Self {
        Self {
            gas_used: 0,
            bytes: AlloyBytes::new(),
            reservoir,
            status: PrecompileStatus::Halt(reason),
        }
    }

    pub fn is_success(&self) -> bool {
        matches!(self.status, PrecompileStatus::Success)
    }

    pub fn is_reverted(&self) -> bool {
        matches!(self.status, PrecompileStatus::Revert)
    }

    pub fn is_halted(&self) -> bool {
        matches!(self.status, PrecompileStatus::Halt(_))
    }

    pub fn is_halt(&self) -> bool {
        self.is_halted()
    }

    pub fn halt_reason(&self) -> Option<&PrecompileHalt> {
        match &self.status {
            PrecompileStatus::Halt(r) => Some(r),
            _ => None,
        }
    }
}

pub type PrecompileResult = Result<PrecompileOutput, PrecompileHalt>;
pub type PrecompileFn = fn(&[u8], u64, u64) -> PrecompileResult;

#[derive(Clone)]
pub struct Precompile {
    pub id: PrecompileId,
    pub address: AlloyAddress,
    pub fun: PrecompileFn,
}

impl Precompile {
    pub const fn new(id: PrecompileId, address: AlloyAddress, fun: PrecompileFn) -> Self {
        Self { id, address, fun }
    }

    pub fn precompile_id(&self) -> &PrecompileId {
        &self.id
    }

    pub fn address(&self) -> &AlloyAddress {
        &self.address
    }

    pub fn execute(&self, input: &[u8], gas_limit: u64, reservoir: u64) -> PrecompileResult {
        (self.fun)(input, gas_limit, reservoir)
    }
}

pub const fn u64_to_address(x: u64) -> AlloyAddress {
    let b = x.to_be_bytes();
    AlloyAddress::new([
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ])
}

/// Converts a [`PrecompileResult`] into `ethrex-levm`'s `(gas_remaining, Result<Bytes, VMError>)`.
pub fn into_levm_result(res: PrecompileResult, gas_remaining: &mut u64) -> Result<Bytes, VMError> {
    let out = match res {
        Ok(o) => o,
        Err(PrecompileHalt::OutOfGas) => {
            *gas_remaining = 0;
            return Err(ExceptionalHalt::from(LevmPrecompileError::NotEnoughGas).into());
        }
        Err(PrecompileHalt::Other(_)) => {
            *gas_remaining = 0;
            return Err(ExceptionalHalt::from(LevmPrecompileError::ParsingInputError).into());
        }
    };

    match out.status {
        PrecompileStatus::Success => {
            if out.gas_used > *gas_remaining {
                *gas_remaining = 0;
                return Err(ExceptionalHalt::from(LevmPrecompileError::NotEnoughGas).into());
            }
            *gas_remaining -= out.gas_used;
            Ok(Bytes::from(out.bytes.to_vec()))
        }
        PrecompileStatus::Revert => {
            if out.gas_used > *gas_remaining {
                *gas_remaining = 0;
                return Err(ExceptionalHalt::from(LevmPrecompileError::NotEnoughGas).into());
            }
            *gas_remaining -= out.gas_used;
            Err(VMError::RevertOpcode)
        }
        PrecompileStatus::Halt(PrecompileHalt::OutOfGas) => {
            *gas_remaining = 0;
            Err(ExceptionalHalt::from(LevmPrecompileError::NotEnoughGas).into())
        }
        PrecompileStatus::Halt(PrecompileHalt::Other(_)) => {
            *gas_remaining = 0;
            Err(ExceptionalHalt::from(LevmPrecompileError::ParsingInputError).into())
        }
    }
}

pub mod secp256k1 {
    use super::*;
    use ::secp256k1::{
        Message, SECP256K1,
        ecdsa::{RecoverableSignature, RecoveryId},
    };

    /// Recovers a 32-byte left-padded Ethereum signer word `[0u8; 12] || address[20]` matching
    /// Go's `crypto.Ecrecover` / revm's `secp256k1::ecrecover` (`rec_id` in `0..=3`).
    pub fn ecrecover(sig: &B512, rec_id: u8, msg_hash: &B256) -> Result<B256, ::secp256k1::Error> {
        let rid = RecoveryId::try_from(rec_id as i32)?;
        let rsig = RecoverableSignature::from_compact(sig.as_slice(), rid)?;
        let msg = Message::from_digest(msg_hash.0);
        let pubkey = SECP256K1.recover_ecdsa(&msg, &rsig)?;
        let uncompressed = pubkey.serialize_uncompressed();
        let digest = Keccak256::digest(&uncompressed[1..]);
        let mut word = [0u8; 32];
        word[12..32].copy_from_slice(&digest[12..32]);
        Ok(B256::from(word))
    }
}
