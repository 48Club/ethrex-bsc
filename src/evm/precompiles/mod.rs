//! BNB Smart Chain custom precompile registry (`BscCustomPrecompiles`) implementing
//! [`ethrex_vm::CustomPrecompiles`] across all BSC hardforks (Genesis .. Pasteur / Jenner).
//!
//! Addresses managed:
//! - `0x64` (`100`): Tendermint header validation (Genesis..Planck, suspended in Nano, Moran..Mendel, deprecated in Pasteur+)
//! - `0x65` (`101`): IAVL Merkle proof validation (Genesis..Planck, suspended in Nano, Moran..Mendel, deprecated in Pasteur+)
//! - `0x66` (`102`): Cross-chain BLS12-381 aggregate signature validation (Luban+)
//! - `0x67` (`103`): CometBFT light-block validation (Luban..Planck pre-Hertz, Hertz..Mendel, Pasteur+ per-byte gas & dedup)
//! - `0x68` (`104`): Double-sign evidence validation (Feynman..Pasteur flat 10k gas, Jenner+ `+16 gas/byte`)
//! - `0x69` (`105`): Tendermint secp256k1 signature recovery (Feynman+)
//! - `0x70` (`112`): BEP-706 `MILLI_TIMESTAMP` (`20` gas, Jenner+)
//! - `0x100` (`256`): EIP-7212 `P256VERIFY` at `3_450` gas on Haber..pre-Osaka (Osaka+ defers to
//!   standard EIP-7951 `6_900` gas in `ethrex-levm`).

pub mod bls;
pub mod cas20;
pub mod cometbft;
pub mod compat;
pub mod dedup;
pub mod double_sign;
pub mod error;
pub mod iavl;
pub mod milli_timestamp;
pub mod tendermint;
pub mod tm_secp256k1;

use bytes::Bytes;
use ethereum_types::{Address, H160};
use ethrex_crypto::{Crypto, NativeCrypto};
use ethrex_levm::errors::{ExceptionalHalt, PrecompileError, VMError};
use ethrex_vm::{
    CustomPrecompiles, StatefulPrecompileHost, StatefulPrecompileInput, StatefulPrecompileOutcome,
};

use crate::{
    chainspec::BscChainSpec,
    hardforks::{BscHardfork, bsc::active_bsc_hardfork_at},
};

use self::compat::{PrecompileFn, into_levm_result};

const fn precompile_addr(n: u16) -> Address {
    let hi = (n >> 8) as u8;
    let lo = (n & 0xff) as u8;
    H160([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, hi, lo])
}

pub const ADDR_TENDERMINT_HEADER: Address = precompile_addr(0x64);
pub const ADDR_IAVL_PROOF: Address = precompile_addr(0x65);
pub const ADDR_BLS_VERIFY: Address = precompile_addr(0x66);
pub const ADDR_COMETBFT: Address = precompile_addr(0x67);
pub const ADDR_DOUBLE_SIGN: Address = precompile_addr(0x68);
pub const ADDR_TM_SECP256K1: Address = precompile_addr(0x69);
pub const ADDR_MILLI_TIMESTAMP: Address = precompile_addr(0x70);
pub const ADDR_P256VERIFY: Address = precompile_addr(0x0100);

/// EIP-7212 `P256VERIFY` gas cost active on BSC from Haber until Osaka/Mendel (`3_450` gas).
/// From Osaka/Mendel+, EIP-7951 (`6_900` gas) is handled natively by `ethrex-levm`.
pub const HABER_P256VERIFY_GAS: u64 = 3_450;

/// Fork-resolved BSC custom precompile set for a specific block header.
#[derive(Debug, Clone)]
pub struct BscCustomPrecompiles {
    spec: BscHardfork,
    milli_timestamp: u64,
    timestamp_secs: u64,
    warm_list: Vec<Address>,
}

impl BscCustomPrecompiles {
    /// Builds the active [`BscCustomPrecompiles`] for `(block_number, timestamp, milli_timestamp)`.
    pub fn for_block(
        chain_spec: &BscChainSpec,
        block_number: u64,
        timestamp_secs: u64,
        milli_timestamp: u64,
    ) -> Self {
        let spec = active_bsc_hardfork_at(chain_spec, timestamp_secs, block_number);
        Self::new(spec, timestamp_secs, milli_timestamp)
    }

    pub fn new(spec: BscHardfork, timestamp_secs: u64, milli_timestamp: u64) -> Self {
        let mut warm_list = Vec::with_capacity(8);
        // 0x64 & 0x65 remain registered precompile addresses across all forks (halting when
        // suspended in Nano or deprecated in Pasteur+, so they are still pre-warmed under EIP-2929).
        warm_list.push(ADDR_TENDERMINT_HEADER);
        warm_list.push(ADDR_IAVL_PROOF);

        if spec >= BscHardfork::Luban {
            warm_list.push(ADDR_BLS_VERIFY);
            warm_list.push(ADDR_COMETBFT);
        }
        if spec >= BscHardfork::Feynman {
            warm_list.push(ADDR_DOUBLE_SIGN);
            warm_list.push(ADDR_TM_SECP256K1);
        }
        if spec >= BscHardfork::Jenner {
            warm_list.push(ADDR_MILLI_TIMESTAMP);
        }
        if spec >= BscHardfork::Haber && spec < BscHardfork::Osaka {
            warm_list.push(ADDR_P256VERIFY);
        }

        Self {
            spec,
            milli_timestamp,
            timestamp_secs,
            warm_list,
        }
    }

    fn resolve_revm_fn(&self, address: Address) -> Option<PrecompileFn> {
        if address == ADDR_TENDERMINT_HEADER {
            let p = if self.spec >= BscHardfork::Pasteur {
                tendermint::TENDERMINT_HEADER_VALIDATION_DEPRECATED
            } else if self.spec == BscHardfork::Nano {
                tendermint::TENDERMINT_HEADER_VALIDATION_NANO
            } else {
                tendermint::TENDERMINT_HEADER_VALIDATION
            };
            return Some(p.fun);
        }

        if address == ADDR_IAVL_PROOF {
            let p = if self.spec >= BscHardfork::Pasteur {
                iavl::IAVL_PROOF_VALIDATION_DEPRECATED
            } else if self.spec >= BscHardfork::Plato {
                iavl::IAVL_PROOF_VALIDATION_PLATO
            } else if self.spec >= BscHardfork::Planck {
                iavl::IAVL_PROOF_VALIDATION_PLANCK
            } else if self.spec >= BscHardfork::Moran {
                iavl::IAVL_PROOF_VALIDATION_MORAN
            } else if self.spec == BscHardfork::Nano {
                iavl::IAVL_PROOF_VALIDATION_NANO
            } else {
                iavl::IAVL_PROOF_VALIDATION
            };
            return Some(p.fun);
        }

        if address == ADDR_BLS_VERIFY && self.spec >= BscHardfork::Luban {
            return Some(bls::BLS_SIGNATURE_VALIDATION.fun);
        }

        if address == ADDR_COMETBFT && self.spec >= BscHardfork::Luban {
            let p = if self.spec >= BscHardfork::Pasteur {
                cometbft::COMETBFT_LIGHT_BLOCK_VALIDATION_PASTEUR
            } else if self.spec >= BscHardfork::Hertz {
                cometbft::COMETBFT_LIGHT_BLOCK_VALIDATION
            } else {
                cometbft::COMETBFT_LIGHT_BLOCK_VALIDATION_BEFORE_HERTZ
            };
            return Some(p.fun);
        }

        if address == ADDR_DOUBLE_SIGN && self.spec >= BscHardfork::Feynman {
            let p = if self.spec >= BscHardfork::Jenner {
                double_sign::DOUBLE_SIGN_EVIDENCE_VALIDATION_JENNER
            } else {
                double_sign::DOUBLE_SIGN_EVIDENCE_VALIDATION
            };
            return Some(p.fun);
        }

        if address == ADDR_TM_SECP256K1 && self.spec >= BscHardfork::Feynman {
            return Some(tm_secp256k1::TM_SECP256K1_SIGNATURE_RECOVER.fun);
        }

        None
    }

    fn execute_haber_p256verify(
        calldata: &[u8],
        gas_remaining: &mut u64,
    ) -> Result<Bytes, VMError> {
        if *gas_remaining < HABER_P256VERIFY_GAS {
            *gas_remaining = 0;
            return Err(ExceptionalHalt::from(PrecompileError::NotEnoughGas).into());
        }
        *gas_remaining -= HABER_P256VERIFY_GAS;
        if calldata.len() != 160 {
            return Ok(Bytes::new());
        }
        let msg: &[u8; 32] = calldata[0..32].try_into().unwrap();
        let sig: &[u8; 64] = calldata[32..96].try_into().unwrap();
        let pk: &[u8; 64] = calldata[96..160].try_into().unwrap();
        let valid = NativeCrypto.secp256r1_verify(msg, sig, pk);
        if valid {
            let mut res = [0u8; 32];
            res[31] = 1;
            Ok(Bytes::copy_from_slice(&res))
        } else {
            Ok(Bytes::new())
        }
    }
}

impl CustomPrecompiles for BscCustomPrecompiles {
    fn is_precompile(&self, address: &Address) -> Option<bool> {
        if *address == ADDR_TENDERMINT_HEADER || *address == ADDR_IAVL_PROOF {
            return Some(true);
        }
        if *address == ADDR_BLS_VERIFY || *address == ADDR_COMETBFT {
            return Some(self.spec >= BscHardfork::Luban);
        }
        if *address == ADDR_DOUBLE_SIGN || *address == ADDR_TM_SECP256K1 {
            return Some(self.spec >= BscHardfork::Feynman);
        }
        if *address == ADDR_MILLI_TIMESTAMP {
            return Some(self.spec >= BscHardfork::Jenner);
        }
        if *address == ADDR_P256VERIFY && self.spec >= BscHardfork::Haber && self.spec < BscHardfork::Osaka {
            return Some(true);
        }
        if cas20::is_cas20_precompile_h160(address) {
            return Some(self.spec >= BscHardfork::Jenner);
        }
        None
    }

    fn warm_addresses(&self) -> &[Address] {
        &self.warm_list
    }

    fn is_stateful(&self, address: &Address) -> bool {
        self.spec >= BscHardfork::Jenner && cas20::is_cas20_precompile_h160(address)
    }

    fn is_suppressed_only_on_code_override(&self, address: &Address) -> bool {
        self.spec >= BscHardfork::Jenner && cas20::is_cas20_precompile_h160(address)
    }

    fn execute(
        &self,
        address: Address,
        calldata: &[u8],
        gas_remaining: &mut u64,
    ) -> Option<Result<Bytes, VMError>> {
        if address == ADDR_MILLI_TIMESTAMP && self.spec >= BscHardfork::Jenner {
            return Some(milli_timestamp::execute_milli_timestamp(
                self.milli_timestamp,
                self.timestamp_secs,
                calldata,
                gas_remaining,
            ));
        }

        if address == ADDR_P256VERIFY
            && self.spec >= BscHardfork::Haber
            && self.spec < BscHardfork::Osaka
        {
            return Some(Self::execute_haber_p256verify(calldata, gas_remaining));
        }

        let fun = self.resolve_revm_fn(address)?;
        let res = fun(calldata, *gas_remaining, 0);
        Some(into_levm_result(res, gas_remaining))
    }

    fn execute_stateful(
        &self,
        input: StatefulPrecompileInput<'_>,
        host: &mut dyn StatefulPrecompileHost,
    ) -> Option<StatefulPrecompileOutcome> {
        if self.spec < BscHardfork::Jenner {
            return None;
        }
        cas20::execute_cas20_stateful(input, host)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fork_gated_custom_precompile_activation() {
        let pre_luban = BscCustomPrecompiles::new(BscHardfork::Planck, 1_680_000_000, 0);
        assert_eq!(pre_luban.is_precompile(&ADDR_TENDERMINT_HEADER), Some(true));
        assert_eq!(pre_luban.is_precompile(&ADDR_BLS_VERIFY), Some(false));
        assert_eq!(pre_luban.is_precompile(&ADDR_DOUBLE_SIGN), Some(false));
        assert_eq!(pre_luban.is_precompile(&ADDR_MILLI_TIMESTAMP), Some(false));

        let haber = BscCustomPrecompiles::new(BscHardfork::Haber, 1_720_000_000, 0);
        assert_eq!(haber.is_precompile(&ADDR_P256VERIFY), Some(true));
        let mut gas = 4_000;
        let out = haber.execute(ADDR_P256VERIFY, &[0u8; 10], &mut gas).unwrap().unwrap();
        assert!(out.is_empty());
        assert_eq!(gas, 4_000 - HABER_P256VERIFY_GAS);

        let jenner = BscCustomPrecompiles::new(BscHardfork::Jenner, 1_790_000_000, 1_790_000_000_450);
        assert_eq!(jenner.is_precompile(&ADDR_MILLI_TIMESTAMP), Some(true));
        // On Osaka/Jenner+, 0x100 defers (`None`) to standard EIP-7951 6900-gas P256VERIFY in LEVM
        assert_eq!(jenner.is_precompile(&ADDR_P256VERIFY), None);

        // Pasteur+ deprecates 0x64 & 0x65 (burns gas via PrecompileFault)
        let mut gas = 10_000;
        let res = jenner.execute(ADDR_TENDERMINT_HEADER, &[], &mut gas).unwrap();
        assert!(res.is_err());
        assert_eq!(gas, 0);
    }
}
