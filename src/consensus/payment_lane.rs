//! BEP-703 Payment Lane reservation rules and metadata loader (Jenner+).
//!
//! When a block's **parent** has Jenner active, `PaymentLaneConfig` (`0x...2007`) is queried on the
//! parent post-state via `getPaymentLaneRatio()` and paginated `getPaymentContracts(offset, 128)`.
//! A configurable fraction (`0 <= ratio <= 1_000` out of `10_000`, i.e. up to 10%) of block
//! `gas_limit` is reserved exclusively for payment transactions (non-system type `0x00..=0x02`
//! calls either to a listed payment contract or with non-zero BNB value to an account with empty
//! runtime code).

use std::{
    collections::HashSet,
    num::NonZeroUsize,
    sync::{Arc, LazyLock},
};
use parking_lot::Mutex;

use alloy_dyn_abi::{DynSolValue, FunctionExt, JsonAbiExt};
use alloy_json_abi::JsonAbi;
use alloy_primitives::{Address as AlloyAddress, U256 as AlloyU256};
use bytes::Bytes;
use ethereum_types::{Address, H256, U256};
use ethrex_common::types::{Transaction, TxKind};
use lru::LruCache;

pub use crate::system_contracts::PAYMENT_LANE_CONTRACT;

/// Ratio denominator (`10_000` = 100%).
pub const RATIO_DENOM: u64 = 10_000;
/// Maximum permitted governance ratio (`1_000` = 10%).
pub const MAX_RATIO: u64 = 1_000;
/// Pagination page size for `getPaymentContracts(offset, limit)`.
pub const PAGE_SIZE: u64 = 128;
/// Hard ceiling on total listed payment contracts.
pub const MAX_LISTED_CONTRACTS: u64 = 1_024;
/// Read-only gas budget for each `0x2007` getter call (matches `go-bsc` `getterGasLimit = 50_000_000`).
pub const GETTER_GAS_LIMIT: u64 = 50_000_000;

const PAYMENT_LANE_ABI_JSON: &str = r#"[
  {
    "type": "function",
    "name": "getPaymentLaneRatio",
    "inputs": [],
    "outputs": [{"name": "", "type": "uint256"}],
    "stateMutability": "view"
  },
  {
    "type": "function",
    "name": "getPaymentContracts",
    "inputs": [
      {"name": "offset", "type": "uint256"},
      {"name": "limit", "type": "uint256"}
    ],
    "outputs": [
      {"name": "paymentContracts", "type": "address[]"},
      {"name": "totalLength", "type": "uint256"}
    ],
    "stateMutability": "view"
  }
]"#;

static PAYMENT_LANE_ABI: LazyLock<JsonAbi> =
    LazyLock::new(|| serde_json::from_str(PAYMENT_LANE_ABI_JSON).expect("valid payment lane ABI"));

static META_CACHE: LazyLock<Mutex<LruCache<H256, LaneMeta>>> =
    LazyLock::new(|| Mutex::new(LruCache::new(NonZeroUsize::new(256).unwrap())));

/// BEP-703 Payment Lane classification for a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LaneType {
    #[default]
    GeneralLane,
    PaymentLane,
}

/// Errors produced while loading BEP-703 metadata or validating block gas reservation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LaneError {
    #[error("payment lane getter call failed: {0}")]
    CallFailed(String),
    #[error("corrupt payment lane config on 0x2007: {0}")]
    CorruptConfig(String),
    #[error("live code read failed for {address:?}: {reason}")]
    LiveStateRead { address: Address, reason: String },
    #[error(
        "BEP-703 payment lane reservation violated: gas_used={gas_used} + idle_lane={idle_lane} > gas_limit={gas_limit}"
    )]
    ReservationViolated {
        gas_limit: u64,
        gas_used: u64,
        idle_lane: u64,
    },
}

/// Parent-state governance metadata read from `0x2007`.
#[derive(Debug, Clone)]
pub struct LaneMeta {
    pub ratio: u64,
    pub listed: Arc<HashSet<Address>>,
}

impl Default for LaneMeta {
    fn default() -> Self {
        Self {
            ratio: 0,
            listed: Arc::new(HashSet::new()),
        }
    }
}

/// Per-block BEP-703 gas accounting budget.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Budget {
    pub payment_lane_quota: u64,
    pub payment_lane_used: u64,
}

impl Budget {
    /// Unused reserved payment-lane gas that general transactions cannot consume.
    #[inline]
    pub fn idle_lane(&self) -> u64 {
        self.payment_lane_quota.saturating_sub(self.payment_lane_used)
    }

    /// Checks whether a producer pool with `shared_remaining` gas admits a transaction declaring
    /// `tx_gas_limit` in `lane`.
    #[inline]
    pub fn admits(&self, shared_remaining: u64, lane: LaneType, tx_gas_limit: u64) -> bool {
        match lane {
            LaneType::PaymentLane => tx_gas_limit <= shared_remaining,
            LaneType::GeneralLane => {
                tx_gas_limit.saturating_add(self.idle_lane()) <= shared_remaining
            }
        }
    }

    /// Records actual gas consumed by an executed transaction.
    #[inline]
    pub fn record_used(&mut self, lane: LaneType, gas_used: u64) {
        if lane == LaneType::PaymentLane {
            self.payment_lane_used = self.payment_lane_used.saturating_add(gas_used);
        }
    }

    /// Verifies total block `gas_used` (including system txs counted as general gas) leaves at
    /// least `idle_lane()` unconsumed out of `gas_limit`.
    #[inline]
    pub fn verify(&self, gas_limit: u64, gas_used: u64) -> Result<(), LaneError> {
        let idle = self.idle_lane();
        if gas_used.saturating_add(idle) > gas_limit {
            return Err(LaneError::ReservationViolated {
                gas_limit,
                gas_used,
                idle_lane: idle,
            });
        }
        Ok(())
    }
}

/// Read-only access to the parent block's post-state at `0x2007`.
pub trait LaneParentState {
    fn call_payment_lane_getter(&mut self, calldata: Bytes) -> Result<Bytes, LaneError>;
}

/// Live code check during transaction execution in the current block.
pub trait LaneLiveState {
    fn lane_code_is_empty(&mut self, addr: Address) -> Result<bool, LaneError>;
}

/// Computes reserved payment-lane gas quota `gas_limit * ratio / 10_000`.
#[inline]
pub fn quota(ratio: u64, gas_limit: u64) -> u64 {
    ((gas_limit as u128).saturating_mul(ratio as u128) / (RATIO_DENOM as u128)) as u64
}

/// Classifies a transaction into [`LaneType::PaymentLane`] or [`LaneType::GeneralLane`].
///
/// BEP-703 rules:
/// 1. System transactions are always `GeneralLane`.
/// 2. Only tx types `0x00` (Legacy), `0x01` (EIP-2930), and `0x02` (EIP-1559) qualify;
///    EIP-4844 (`0x03`) and EIP-7702 (`0x04`) are always `GeneralLane`.
/// 3. Contract creation (`TxKind::Create`) is always `GeneralLane`.
/// 4. `TxKind::Call(to)` is `PaymentLane` if `to` is in `listed`, OR if `tx.value() > 0` and
///    `to` currently has empty runtime code.
pub fn classify_tx<F>(
    is_system: bool,
    tx: &Transaction,
    listed: &HashSet<Address>,
    mut code_is_empty: F,
) -> Result<LaneType, LaneError>
where
    F: FnMut(Address) -> Result<bool, LaneError>,
{
    if is_system {
        return Ok(LaneType::GeneralLane);
    }
    let tx_type_byte = tx.tx_type() as u8;
    if tx_type_byte > 0x02 {
        return Ok(LaneType::GeneralLane);
    }
    let TxKind::Call(to) = tx.to() else {
        return Ok(LaneType::GeneralLane);
    };
    if listed.contains(&to) {
        return Ok(LaneType::PaymentLane);
    }
    if tx.value() > U256::zero() && code_is_empty(to)? {
        return Ok(LaneType::PaymentLane);
    }
    Ok(LaneType::GeneralLane)
}

/// Loads `LaneMeta` from `parent_state_root` cache or queries `0x2007` via `access`.
pub fn load_meta(
    access: &mut impl LaneParentState,
    parent_state_root: H256,
) -> Result<LaneMeta, LaneError> {
    if !parent_state_root.is_zero()
        && let Some(cached) = META_CACHE.lock().get(&parent_state_root).cloned()
    {
        return Ok(cached);
    }

    let ratio_fn = &PAYMENT_LANE_ABI.functions["getPaymentLaneRatio"][0];
    let ratio_data: Bytes = ratio_fn
        .abi_encode_input(&[])
        .map_err(|e| LaneError::CorruptConfig(format!("encode getPaymentLaneRatio: {e}")))?
        .into();
    let ratio_ret = access.call_payment_lane_getter(ratio_data)?;
    let ratio_out = ratio_fn
        .abi_decode_output(&ratio_ret)
        .map_err(|e| LaneError::CorruptConfig(format!("getPaymentLaneRatio decode: {e}")))?;
    let Some(&DynSolValue::Uint(raw_ratio, _)) = ratio_out.first() else {
        return Err(LaneError::CorruptConfig(
            "unexpected getPaymentLaneRatio return type".into(),
        ));
    };
    let ratio = u64::try_from(raw_ratio).map_err(|_| {
        LaneError::CorruptConfig(format!("payment lane ratio overflows u64: {raw_ratio}"))
    })?;
    if ratio > MAX_RATIO {
        return Err(LaneError::CorruptConfig(format!(
            "payment lane ratio {ratio} exceeds MAX_RATIO {MAX_RATIO}"
        )));
    }

    let mut listed = HashSet::new();
    let contracts_fn = &PAYMENT_LANE_ABI.functions["getPaymentContracts"][0];
    // Always validate `getPaymentContracts` pagination even when `ratio == 0` (matching `go-bsc`).
    let mut expected_total: Option<u64> = None;
    let mut offset = 0u64;
    loop {
        let page_data: Bytes = contracts_fn
            .abi_encode_input(&[
                DynSolValue::Uint(AlloyU256::from(offset), 256),
                DynSolValue::Uint(AlloyU256::from(PAGE_SIZE), 256),
            ])
            .map_err(|e| LaneError::CorruptConfig(format!("encode getPaymentContracts: {e}")))?
            .into();
        let ret = access.call_payment_lane_getter(page_data)?;
        let out = contracts_fn
            .abi_decode_output(&ret)
            .map_err(|e| LaneError::CorruptConfig(format!("getPaymentContracts decode: {e}")))?;
        if out.len() != 2 {
            return Err(LaneError::CorruptConfig(
                "getPaymentContracts output arity != 2".into(),
            ));
        }
        let (DynSolValue::Array(items), DynSolValue::Uint(raw_total, _)) = (&out[0], &out[1])
        else {
            return Err(LaneError::CorruptConfig(
                "getPaymentContracts output types mismatch".into(),
            ));
        };
        let total = u64::try_from(*raw_total).map_err(|_| {
            LaneError::CorruptConfig(format!("totalLength overflows u64: {raw_total}"))
        })?;
        if total > MAX_LISTED_CONTRACTS {
            return Err(LaneError::CorruptConfig(format!(
                "payment contract count {total} exceeds {MAX_LISTED_CONTRACTS}"
            )));
        }
        if let Some(prev) = expected_total {
            if prev != total {
                return Err(LaneError::CorruptConfig(format!(
                    "totalLength changed mid-walk: {prev} -> {total}"
                )));
            }
        } else {
            expected_total = Some(total);
        }
        if total == 0 {
            break;
        }
        let page_len = items.len() as u64;
        if page_len == 0 || page_len > PAGE_SIZE || offset.saturating_add(page_len) > total {
            return Err(LaneError::CorruptConfig(format!(
                "invalid payment contract page len={page_len} at offset={offset} total={total}"
            )));
        }
        for item in items {
            let DynSolValue::Address(addr) = item else {
                return Err(LaneError::CorruptConfig(
                    "non-address in paymentContracts array".into(),
                ));
            };
            let h160 = Address::from_slice(addr.as_slice());
            if !listed.insert(h160) {
                return Err(LaneError::CorruptConfig(format!(
                    "duplicate payment contract {h160:?}"
                )));
            }
        }
        offset += page_len;
        if offset == total {
            break;
        }
    }

    let meta = LaneMeta {
        ratio,
        listed: Arc::new(listed),
    };
    if !parent_state_root.is_zero() {
        META_CACHE.lock().put(parent_state_root, meta.clone());
    }
    Ok(meta)
}

/// Stores `meta` directly in the cache for `state_root` (when `0x2007` was untouched by the block).
pub fn cache_inherit(state_root: H256, meta: &LaneMeta) {
    if !state_root.is_zero() {
        META_CACHE.lock().put(state_root, meta.clone());
    }
}

/// Per-block BEP-703 Payment Lane state machine.
#[derive(Debug, Clone, Default)]
pub struct LaneState(Option<ActiveLane>);

#[derive(Debug, Clone)]
struct ActiveLane {
    meta: LaneMeta,
    budget: Budget,
    gas_limit: u64,
}

impl LaneState {
    pub const fn off() -> Self {
        Self(None)
    }

    pub fn resolve(
        access: &mut impl LaneParentState,
        parent_state_root: H256,
        gas_limit: u64,
    ) -> Result<Self, LaneError> {
        let meta = load_meta(access, parent_state_root)?;
        let payment_lane_quota = quota(meta.ratio, gas_limit);
        Ok(Self(Some(ActiveLane {
            meta,
            budget: Budget {
                payment_lane_quota,
                payment_lane_used: 0,
            },
            gas_limit,
        })))
    }

    pub fn from_meta(meta: LaneMeta, gas_limit: u64) -> Self {
        let payment_lane_quota = quota(meta.ratio, gas_limit);
        Self(Some(ActiveLane {
            meta,
            budget: Budget {
                payment_lane_quota,
                payment_lane_used: 0,
            },
            gas_limit,
        }))
    }

    pub fn is_on(&self) -> bool {
        self.0.is_some()
    }

    pub fn classify(
        &self,
        live: &mut impl LaneLiveState,
        is_system: bool,
        tx: &Transaction,
    ) -> Result<LaneType, LaneError> {
        let Some(active) = self.0.as_ref() else {
            return Ok(LaneType::GeneralLane);
        };
        if active.budget.payment_lane_quota == 0 {
            return Ok(LaneType::GeneralLane);
        }
        classify_tx(is_system, tx, &active.meta.listed, |addr| {
            live.lane_code_is_empty(addr)
        })
    }

    pub fn admits(&self, shared_remaining: u64, lane: LaneType, tx_gas_limit: u64) -> bool {
        self.0
            .as_ref()
            .is_none_or(|a| a.budget.admits(shared_remaining, lane, tx_gas_limit))
    }

    pub fn record_used(&mut self, lane: LaneType, gas_used: u64) {
        if let Some(active) = self.0.as_mut() {
            active.budget.record_used(lane, gas_used);
        }
    }

    pub fn verify(&self, gas_used: u64) -> Result<(), LaneError> {
        match self.0.as_ref() {
            Some(a) => a.budget.verify(a.gas_limit, gas_used),
            None => Ok(()),
        }
    }

    pub fn inherit_to(&self, next_state_root: H256) {
        if let Some(a) = self.0.as_ref() {
            cache_inherit(next_state_root, &a.meta);
        }
    }

    pub fn quota(&self) -> u64 {
        self.0.as_ref().map_or(0, |a| a.budget.payment_lane_quota)
    }

    pub fn used(&self) -> u64 {
        self.0.as_ref().map_or(0, |a| a.budget.payment_lane_used)
    }

    pub fn idle_lane(&self) -> u64 {
        self.0.as_ref().map_or(0, |a| a.budget.idle_lane())
    }
}

#[allow(dead_code)]
fn _assert_alloy_addr_size() {
    let _ = AlloyAddress::ZERO;
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethrex_common::types::LegacyTransaction;

    #[test]
    fn test_payment_lane_classification_and_budget() {
        let token = Address::repeat_byte(0xaa);
        let eoa = Address::repeat_byte(0xbb);
        let contract = Address::repeat_byte(0xcc);

        let mut listed = HashSet::new();
        listed.insert(token);
        let meta = LaneMeta {
            ratio: 500, // 5%
            listed: Arc::new(listed),
        };
        let mut lane = LaneState::from_meta(meta, 100_000_000);
        assert_eq!(lane.quota(), 5_000_000);

        struct MockLive {
            contract: Address,
        }
        impl LaneLiveState for MockLive {
            fn lane_code_is_empty(&mut self, addr: Address) -> Result<bool, LaneError> {
                Ok(addr != self.contract)
            }
        }
        let mut live = MockLive { contract };

        // 1. Call to listed token (even 0 value) -> PaymentLane
        let tx_token = Transaction::LegacyTransaction(LegacyTransaction {
            to: TxKind::Call(token),
            value: U256::zero(),
            gas: 60_000,
            ..Default::default()
        });
        assert_eq!(
            lane.classify(&mut live, false, &tx_token).unwrap(),
            LaneType::PaymentLane
        );

        // 2. Non-zero value transfer to EOA -> PaymentLane
        let tx_eoa = Transaction::LegacyTransaction(LegacyTransaction {
            to: TxKind::Call(eoa),
            value: U256::one(),
            gas: 21_000,
            ..Default::default()
        });
        assert_eq!(
            lane.classify(&mut live, false, &tx_eoa).unwrap(),
            LaneType::PaymentLane
        );

        // 3. Non-zero value call to unlisted contract -> GeneralLane
        let tx_unlisted_contract = Transaction::LegacyTransaction(LegacyTransaction {
            to: TxKind::Call(contract),
            value: U256::one(),
            gas: 100_000,
            ..Default::default()
        });
        assert_eq!(
            lane.classify(&mut live, false, &tx_unlisted_contract).unwrap(),
            LaneType::GeneralLane
        );

        // Record 1M payment gas -> 4M idle reservation remains
        lane.record_used(LaneType::PaymentLane, 1_000_000);
        assert_eq!(lane.idle_lane(), 4_000_000);

        // Total block gas 96M + 4M idle <= 100M -> valid
        assert!(lane.verify(96_000_000).is_ok());
        // Total block gas 96_000_001 + 4M idle > 100M -> rejected
        assert!(lane.verify(96_000_001).is_err());
    }

    #[test]
    fn test_payment_lane_resolve_preserves_call_failed_vs_corrupt_config() {
        struct FailingGetter;
        impl LaneParentState for FailingGetter {
            fn call_payment_lane_getter(&mut self, _calldata: Bytes) -> Result<Bytes, LaneError> {
                Err(LaneError::CallFailed("transient".into()))
            }
        }
        struct CorruptGetter;
        impl LaneParentState for CorruptGetter {
            fn call_payment_lane_getter(&mut self, _calldata: Bytes) -> Result<Bytes, LaneError> {
                Ok(Bytes::from_static(&[0x01, 0x02]))
            }
        }

        let err_call = LaneState::resolve(&mut FailingGetter, H256::repeat_byte(0x01), 100_000)
            .unwrap_err();
        assert!(matches!(err_call, LaneError::CallFailed(_)));

        let err_corrupt = LaneState::resolve(&mut CorruptGetter, H256::repeat_byte(0x02), 100_000)
            .unwrap_err();
        assert!(matches!(err_corrupt, LaneError::CorruptConfig(_)));
    }
}
