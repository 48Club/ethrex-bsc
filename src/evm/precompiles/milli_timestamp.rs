//! BEP-706 `MILLI_TIMESTAMP` precompile at `0x0000000000000000000000000000000000000070` (Jenner+).
//!
//! Charges flat `20` gas, ignores calldata completely, and returns the 32-byte big-endian
//! millisecond block timestamp (degrading to `timestamp_secs.wrapping_mul(1000)` if `milli_ts == 0`).

use bytes::Bytes;
use ethrex_levm::errors::{ExceptionalHalt, PrecompileError, VMError};

/// Flat gas cost of `0x70` (`MILLI_TIMESTAMP`).
pub const MILLI_TIMESTAMP_GAS: u64 = 20;

/// Evaluates BEP-706 `0x70` (`MILLI_TIMESTAMP`).
#[inline]
pub fn execute_milli_timestamp(
    milli_timestamp: u64,
    timestamp_secs: u64,
    _calldata: &[u8],
    gas_remaining: &mut u64,
) -> Result<Bytes, VMError> {
    if *gas_remaining < MILLI_TIMESTAMP_GAS {
        *gas_remaining = 0;
        return Err(ExceptionalHalt::from(PrecompileError::NotEnoughGas).into());
    }
    *gas_remaining -= MILLI_TIMESTAMP_GAS;

    let effective_ms = if milli_timestamp == 0 {
        timestamp_secs.wrapping_mul(1_000)
    } else {
        milli_timestamp
    };
    let mut out = [0u8; 32];
    out[24..32].copy_from_slice(&effective_ms.to_be_bytes());
    Ok(Bytes::copy_from_slice(&out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_milli_timestamp_gas_output_and_zero_fallback() {
        let mut gas = 19;
        assert!(execute_milli_timestamp(1_790_000_000_750, 1_790_000_000, &[], &mut gas).is_err());
        assert_eq!(gas, 0);

        let mut gas = 100;
        let out =
            execute_milli_timestamp(1_790_000_000_750, 1_790_000_000, &[0xde, 0xad], &mut gas)
                .unwrap();
        assert_eq!(gas, 80);
        assert_eq!(out.len(), 32);
        assert_eq!(
            u64::from_be_bytes(out[24..32].try_into().unwrap()),
            1_790_000_000_750
        );

        // Zero milli_timestamp falls back to `timestamp_secs.wrapping_mul(1000)`
        let mut gas = 20;
        let fallback = execute_milli_timestamp(0, u64::MAX, &[], &mut gas).unwrap();
        assert_eq!(
            u64::from_be_bytes(fallback[24..32].try_into().unwrap()),
            u64::MAX.wrapping_mul(1_000)
        );
    }
}
