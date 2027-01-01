//! BSC EIP-4844 blob gas rules, including BEP-657 (Mendel `% 5` blob-eligible blocks).

use ethrex_common::types::ForkBlobSchedule;

use crate::{chainspec::BscChainSpec, hardforks::BscHardforks};

/// BEP-657 (Mendel): only blocks with `block_number % 5 == 0` may include blob transactions.
pub const BLOB_ELIGIBLE_BLOCK_INTERVAL: u64 = 5;

/// EIP-4844 `DATA_GAS_PER_BLOB` (`2^17 = 131_072`).
pub const DATA_GAS_PER_BLOB: u64 = 131_072;

/// Minimum blob base fee (`1` wei).
pub const MIN_BLOB_GASPRICE: u128 = 1;

/// Returns `true` if `block_number` is allowed to carry EIP-4844 blob transactions.
///
/// - Pre-Cancun: `false`
/// - Cancun .. pre-Mendel: `true` for every block
/// - Mendel+: `block_number.is_multiple_of(BLOB_ELIGIBLE_BLOCK_INTERVAL)` (BEP-657)
#[inline]
pub fn is_blob_eligible_block(
    spec: &BscChainSpec,
    block_number: u64,
    timestamp: u64,
) -> bool {
    if !spec.is_cancun_active_at_timestamp(block_number, timestamp) {
        return false;
    }
    if !spec.is_mendel_active_at_timestamp(block_number, timestamp) {
        return true;
    }
    block_number.is_multiple_of(BLOB_ELIGIBLE_BLOCK_INTERVAL)
}

/// Returns `true` if `excess_blob_gas` must be recalculated for a child block at
/// `(child_number, child_timestamp)` building on `parent_number`.
///
/// Under BEP-657 (Mendel+), checked against the **child** block timestamp (`config.IsMendel(..., headTimestamp)`
/// in `go-bsc`), non-eligible parent blocks (`parent_number % 5 != 0`) freeze `excess_blob_gas`
/// across their immediate child rather than decaying it.
#[inline]
pub fn should_recalculate_excess_blob_gas(
    spec: &BscChainSpec,
    parent_number: u64,
    child_number: u64,
    child_timestamp: u64,
) -> bool {
    if !spec.is_mendel_active_at_timestamp(child_number, child_timestamp) {
        return true;
    }
    parent_number.is_multiple_of(BLOB_ELIGIBLE_BLOCK_INTERVAL)
}

/// Computes the expected `excess_blob_gas` for a child block on BSC.
///
/// Returns `None` prior to Cancun.
pub fn next_block_excess_blob_gas_with_mendel(
    spec: &BscChainSpec,
    parent_number: u64,
    parent_timestamp: u64,
    parent_excess_blob_gas: Option<u64>,
    parent_blob_gas_used: Option<u64>,
    child_number: u64,
    child_timestamp: u64,
) -> Option<u64> {
    let blob_params = spec.blob_params_at(child_number, child_timestamp)?;
    if !spec.is_cancun_active_at_timestamp(parent_number, parent_timestamp) {
        return Some(0);
    }

    let parent_excess = parent_excess_blob_gas.unwrap_or(0);
    if !should_recalculate_excess_blob_gas(spec, parent_number, child_number, child_timestamp) {
        return Some(parent_excess);
    }

    let parent_used = parent_blob_gas_used.unwrap_or(0);
    let target_blob_gas = (blob_params.target as u64).saturating_mul(DATA_GAS_PER_BLOB);
    Some(parent_excess.saturating_add(parent_used).saturating_sub(target_blob_gas))
}

/// Computes the EIP-4844 blob gas price (in wei) from `excess_blob_gas` and `blob_params`.
#[inline]
pub fn calc_blob_fee(blob_params: ForkBlobSchedule, excess_blob_gas: u64) -> u128 {
    fake_exponential(
        MIN_BLOB_GASPRICE,
        excess_blob_gas as u128,
        blob_params.base_fee_update_fraction as u128,
    )
}

/// Standard EIP-4844 `fake_exponential(factor, numerator, denominator)`.
pub fn fake_exponential(factor: u128, numerator: u128, denominator: u128) -> u128 {
    assert!(denominator != 0, "fake_exponential denominator must be non-zero");
    let mut i = 1u128;
    let mut output = 0u128;
    let mut numerator_accum = factor.saturating_mul(denominator);
    while numerator_accum > 0 {
        output = output.saturating_add(numerator_accum);
        numerator_accum = (numerator_accum.saturating_mul(numerator))
            / (denominator.saturating_mul(i));
        i += 1;
    }
    output / denominator
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chainspec::bsc_testnet;

    #[test]
    fn test_mendel_blob_eligibility_and_excess_gas_freeze() {
        let spec = bsc_testnet();
        let mendel_ts = 1_774_319_400; // Chapel Mendel/Osaka activation
        let pre_mendel_ts = 1_750_000_000; // Post-Cancun, pre-Mendel

        // Pre-Mendel: every block is eligible and recalculates excess_blob_gas
        assert!(is_blob_eligible_block(&spec, 40_000_001, pre_mendel_ts));
        assert!(should_recalculate_excess_blob_gas(
            &spec,
            40_000_001,
            40_000_002,
            pre_mendel_ts
        ));

        // Exact Mendel transition block (parent < mendel_ts <= child, parent % 5 != 0):
        // BEP-657 checks child_timestamp, so excess_blob_gas must freeze unchanged.
        let frozen_at_transition = next_block_excess_blob_gas_with_mendel(
            &spec,
            50_000_001,
            mendel_ts - 1,
            Some(DATA_GAS_PER_BLOB * 3),
            Some(0),
            50_000_002,
            mendel_ts,
        )
        .unwrap();
        assert_eq!(frozen_at_transition, DATA_GAS_PER_BLOB * 3);

        // Mendel+: only multiples of 5 are eligible
        assert!(is_blob_eligible_block(&spec, 50_000_000, mendel_ts));
        assert!(!is_blob_eligible_block(&spec, 50_000_001, mendel_ts));
        assert!(!is_blob_eligible_block(&spec, 50_000_004, mendel_ts));
        assert!(is_blob_eligible_block(&spec, 50_000_005, mendel_ts));

        // Eligible parent (50_000_000) with 6 blobs decays excess_blob_gas by 3 target blobs -> +3 blobs
        let next_after_eligible = next_block_excess_blob_gas_with_mendel(
            &spec,
            50_000_000,
            mendel_ts,
            Some(DATA_GAS_PER_BLOB * 2),
            Some(DATA_GAS_PER_BLOB * 6),
            50_000_001,
            mendel_ts + 1,
        )
        .unwrap();
        assert_eq!(next_after_eligible, DATA_GAS_PER_BLOB * 5);

        // Non-eligible parent (50_000_001) freezes excess_blob_gas unchanged
        let next_after_ineligible = next_block_excess_blob_gas_with_mendel(
            &spec,
            50_000_001,
            mendel_ts + 1,
            Some(next_after_eligible),
            Some(0),
            50_000_002,
            mendel_ts + 2,
        )
        .unwrap();
        assert_eq!(next_after_ineligible, next_after_eligible);
    }

    #[test]
    fn test_calc_blob_fee_minimum_and_growth() {
        let params = ForkBlobSchedule {
            base_fee_update_fraction: 3_338_477,
            target: 3,
            max: 6,
        };
        assert_eq!(calc_blob_fee(params, 0), 1);
        assert!(calc_blob_fee(params, 10_000_000) > 1);
    }
}
