//! BSC GasPrice Oracle (`BscGasPriceOracle`), replicating `go-bsc v1.8.3`
//! (`eth/gasprice/gasprice.go` + `eth/ethconfig/config.go` `FullNodeGPO`).
//!
//! Key `go-bsc` semantics:
//! - Default `FullNodeGPO`: `blocks = 20`, `percentile = 60`, `max_price = 100 Gwei`,
//!   `ignore_price = 4 wei`, `oracle_threshold = 1000`, `default_price = 0.05 Gwei` (`50_000_000` wei).
//! - Per block, transactions are sorted ascending by effective priority fee (`EffectiveGasTip`);
//!   transactions with `tip < ignore_price` or `sender == header.coinbase` (which excludes all
//!   `0`-gasPrice Parlia system transactions as well as validator self-included txs) are skipped,
//!   and up to `SAMPLE_NUMBER` (`3`) lowest-tip transactions are collected.
//! - Empty / validator-only blocks contribute `[last_price]`; when a block yields `<= 1` sample and
//!   fewer than `2 * blocks` samples are pending/collected, the backward walk extends up to `2 * blocks`.
//! - Only when `results.len() > oracle_threshold` does the percentile sample replace `last_price`,
//!   after which `price` is clamped into `[default_price, max_price]` and cached by `head_hash`.

use ethereum_types::{H256, U256};
use ethrex_common::types::{BlockHeader, Transaction};
use ethrex_crypto::NativeCrypto;
use ethrex_storage::Store;
use parking_lot::RwLock;
use tokio::sync::Mutex as AsyncMutex;

use crate::shared::BscNodeContext;

/// Number of lowest-tip transactions sampled per block (`sampleNumber = 3` in `go-bsc`).
pub const GPO_SAMPLE_NUMBER: usize = 3;
/// Default `FullNodeGPO.Blocks` (`20`).
pub const DEFAULT_GPO_BLOCKS: usize = 20;
/// Default `FullNodeGPO.Percentile` (`60`).
pub const DEFAULT_GPO_PERCENTILE: usize = 60;
/// Default `FullNodeGPO.MaxPrice` (`100 Gwei`).
pub const DEFAULT_GPO_MAX_PRICE_WEI: u64 = 100_000_000_000;
/// Default `FullNodeGPO.IgnorePrice` (`4 wei`).
pub const DEFAULT_GPO_IGNORE_PRICE_WEI: u64 = 4;
/// Default `FullNodeGPO.OracleThreshold` (`1000`).
pub const DEFAULT_GPO_ORACLE_THRESHOLD: usize = 1_000;
/// Default `Miner.GasPrice` / GPO floor on BSC Mainnet (`56`) and Chapel (`97`): `0.05 Gwei` (`50_000_000` wei).
pub const DEFAULT_BSC_MIN_GAS_PRICE_WEI: u64 = 50_000_000;

/// Configuration for [`BscGasPriceOracle`].
#[derive(Debug, Clone)]
pub struct BscGpoConfig {
    pub blocks: usize,
    pub percentile: usize,
    pub max_price: U256,
    pub ignore_price: U256,
    pub oracle_threshold: usize,
    pub default_price: U256,
}

impl Default for BscGpoConfig {
    fn default() -> Self {
        Self {
            blocks: DEFAULT_GPO_BLOCKS,
            percentile: DEFAULT_GPO_PERCENTILE,
            max_price: U256::from(DEFAULT_GPO_MAX_PRICE_WEI),
            ignore_price: U256::from(DEFAULT_GPO_IGNORE_PRICE_WEI),
            oracle_threshold: DEFAULT_GPO_ORACLE_THRESHOLD,
            default_price: U256::from(DEFAULT_BSC_MIN_GAS_PRICE_WEI),
        }
    }
}

impl BscGpoConfig {
    pub fn sanitized(mut self) -> Self {
        if self.blocks == 0 {
            self.blocks = 1;
        }
        if self.percentile > 100 {
            self.percentile = 100;
        }
        if self.max_price.is_zero() {
            self.max_price = U256::from(DEFAULT_GPO_MAX_PRICE_WEI);
        }
        if self.ignore_price.is_zero() {
            self.ignore_price = U256::from(DEFAULT_GPO_IGNORE_PRICE_WEI);
        }
        self
    }
}

#[derive(Debug)]
struct GpoCacheState {
    last_head: H256,
    last_price: U256,
}

/// Head-cached BSC GasPrice Oracle implementing `eth_gasPrice` and `eth_maxPriorityFeePerGas`.
#[derive(Debug)]
pub struct BscGasPriceOracle {
    cfg: BscGpoConfig,
    cache: RwLock<GpoCacheState>,
    fetch_lock: AsyncMutex<()>,
}

impl BscGasPriceOracle {
    pub fn new(cfg: BscGpoConfig) -> Self {
        let cfg = cfg.sanitized();
        let start_price = cfg.default_price;
        Self {
            cfg,
            cache: RwLock::new(GpoCacheState {
                last_head: H256::zero(),
                last_price: start_price,
            }),
            fetch_lock: AsyncMutex::new(()),
        }
    }

    /// Resolves the active floor (`defaultPrice` in `go-bsc`), honoring live `miner_setGasPrice`
    /// updates when non-zero while preserving `cfg.default_price` (`0.05 Gwei`) on read-only nodes.
    #[inline]
    fn effective_default_price(&self, bsc_ctx: &BscNodeContext) -> U256 {
        let live = bsc_ctx.mining.min_gas_price();
        if live.is_zero() {
            self.cfg.default_price
        } else {
            live
        }
    }

    /// Implements `Oracle.SuggestTipCap` (`eth_maxPriorityFeePerGas`).
    pub async fn suggest_tip_cap(&self, bsc_ctx: &BscNodeContext) -> Result<U256, String> {
        let head = latest_header(&bsc_ctx.store)?;
        let head_hash = head.hash();
        let default_price = self.effective_default_price(bsc_ctx);

        {
            let guard = self.cache.read();
            if guard.last_head == head_hash {
                return Ok(guard.last_price.max(default_price).min(self.cfg.max_price));
            }
        }

        let _fetch_guard = self.fetch_lock.lock().await;
        // Re-read head after acquiring `fetch_lock` so a concurrent Parlia micro-reorg never
        // pairs the old `head_hash` cache key with the new fork's blocks.
        let head = latest_header(&bsc_ctx.store)?;
        let head_hash = head.hash();
        let last_price = {
            let guard = self.cache.read();
            if guard.last_head == head_hash {
                return Ok(guard.last_price.max(default_price).min(self.cfg.max_price));
            }
            guard.last_price.max(default_price)
        };

        let store = bsc_ctx.store.clone();
        let check_blocks = self.cfg.blocks;
        let percentile = self.cfg.percentile;
        let ignore_price = self.cfg.ignore_price;
        let max_price = self.cfg.max_price;
        let threshold = self.cfg.oracle_threshold;

        let price = tokio::task::spawn_blocking(move || {
            compute_suggested_tip_cap_from_hash(
                &store,
                head_hash,
                last_price,
                default_price,
                max_price,
                ignore_price,
                check_blocks,
                percentile,
                threshold,
            )
        })
        .await
        .map_err(|e| format!("GPO task join error: {e}"))??;

        {
            let mut guard = self.cache.write();
            guard.last_head = head_hash;
            guard.last_price = price;
        }
        Ok(price)
    }

    /// Implements `EthereumAPI.GasPrice` (`eth_gasPrice` = `SuggestTipCap + head.BaseFee`).
    pub async fn suggest_gas_price(&self, bsc_ctx: &BscNodeContext) -> Result<U256, String> {
        let head = latest_header(&bsc_ctx.store)?;
        let tip = self.suggest_tip_cap(bsc_ctx).await?;
        let base_fee = U256::from(head.base_fee_per_gas.unwrap_or(0));
        Ok(tip.saturating_add(base_fee))
    }
}

fn latest_header(store: &Store) -> Result<std::sync::Arc<BlockHeader>, String> {
    if let Ok(hdr) = store.try_get_latest_block_header() {
        return Ok(hdr);
    }
    let num = store
        .get_latest_block_number()
        .map_err(|e| format!("failed to query latest block number: {e}"))?;
    store
        .get_block_header(num)
        .map_err(|e| format!("failed to query latest block header: {e}"))?
        .map(std::sync::Arc::new)
        .ok_or_else(|| "missing latest block header".to_string())
}

#[allow(clippy::too_many_arguments)]
pub fn compute_suggested_tip_cap(
    store: &Store,
    head_number: u64,
    last_price: U256,
    default_price: U256,
    max_price: U256,
    ignore_price: U256,
    check_blocks: usize,
    percentile: usize,
    sample_tx_threshold: usize,
) -> Result<U256, String> {
    let Some(head_hash) = store
        .get_canonical_block_hash_sync(head_number)
        .map_err(|e| e.to_string())?
    else {
        return Ok(last_price.max(default_price).min(max_price));
    };
    compute_suggested_tip_cap_from_hash(
        store,
        head_hash,
        last_price,
        default_price,
        max_price,
        ignore_price,
        check_blocks,
        percentile,
        sample_tx_threshold,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn compute_suggested_tip_cap_from_hash(
    store: &Store,
    head_hash: ethereum_types::H256,
    last_price: U256,
    default_price: U256,
    max_price: U256,
    ignore_price: U256,
    check_blocks: usize,
    percentile: usize,
    sample_tx_threshold: usize,
) -> Result<U256, String> {
    let mut results: Vec<U256> = Vec::with_capacity(check_blocks * GPO_SAMPLE_NUMBER);
    let mut cursor_hash = head_hash;
    let mut sent = 0usize;
    let mut target_blocks = check_blocks;

    while sent < target_blocks && !cursor_hash.is_zero() {
        let Some((parent_hash, number, mut block_values)) =
            get_block_values_by_hash(store, cursor_hash, GPO_SAMPLE_NUMBER, ignore_price)?
        else {
            break;
        };
        if number == 0 {
            break;
        }
        sent += 1;
        cursor_hash = parent_hash;

        let remaining_planned = target_blocks.saturating_sub(sent);
        if block_values.is_empty() {
            block_values.push(last_price);
        }
        if block_values.len() == 1
            && results.len() + 1 + remaining_planned < check_blocks * 2
            && target_blocks < check_blocks * 2
            && number > 0
        {
            target_blocks += 1;
        }
        results.extend(block_values);
    }

    let mut price = last_price;
    if results.len() > sample_tx_threshold {
        results.sort_unstable();
        let idx = (results.len() - 1) * percentile / 100;
        price = results[idx];
    }
    price = price.max(default_price).min(max_price);
    Ok(price)
}

/// Samples up to `limit` lowest effective-tip user transactions from block `hash`,
/// returning `(parent_hash, block_number, tips)` so backward walks stay strictly on one fork.
fn get_block_values_by_hash(
    store: &Store,
    hash: ethereum_types::H256,
    limit: usize,
    ignore_under: U256,
) -> Result<Option<(ethereum_types::H256, u64, Vec<U256>)>, String> {
    let Some(header) = store
        .get_block_header_by_hash(hash)
        .map_err(|e| e.to_string())?
    else {
        return Ok(None);
    };
    if header.number == 0 {
        return Ok(Some((header.parent_hash, 0, Vec::new())));
    }
    let Some(body) = store
        .get_block_body_by_hash_sync(hash)
        .map_err(|e| e.to_string())?
    else {
        return Ok(Some((header.parent_hash, header.number, Vec::new())));
    };

    let base_fee = U256::from(header.base_fee_per_gas.unwrap_or(0));
    let mut txs_with_tip: Vec<(U256, &Transaction)> = body
        .transactions
        .iter()
        .filter_map(|tx| effective_gas_tip(tx, base_fee).map(|tip| (tip, tx)))
        .collect();
    txs_with_tip.sort_by_key(|(tip, _)| *tip);

    let mut prices = Vec::with_capacity(limit);
    for (tip, tx) in txs_with_tip {
        if tip < ignore_under {
            continue;
        }
        if let Ok(sender) = tx.sender(&NativeCrypto)
            && sender != header.coinbase
        {
            prices.push(tip);
            if prices.len() >= limit {
                break;
            }
        }
    }
    Ok(Some((header.parent_hash, header.number, prices)))
}

/// Computes `tx.EffectiveGasTip(baseFee)`: returns `None` when `gas_fee_cap < base_fee`
/// (matching `ErrGasFeeCapTooLow`, though on BSC `base_fee == 0`).
#[inline]
fn effective_gas_tip(tx: &Transaction, base_fee: U256) -> Option<U256> {
    let fee_cap = tx.gas_fee_cap();
    if fee_cap < base_fee {
        return None;
    }
    Some(tx.gas_tip_cap().min(fee_cap - base_fee))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethrex_common::types::{Block, BlockBody};
    use ethrex_storage::EngineType;

    #[tokio::test]
    async fn empty_blocks_clamp_to_default_floor_price() {
        let store = Store::new("", EngineType::InMemory).unwrap();
        let hdr = BlockHeader {
            number: 0,
            timestamp: 100,
            ..Default::default()
        };
        let hash = hdr.hash();
        store
            .add_block(Block::new(hdr, BlockBody::default()))
            .await
            .unwrap();

        let default_price = U256::from(DEFAULT_BSC_MIN_GAS_PRICE_WEI);
        let max_price = U256::from(DEFAULT_GPO_MAX_PRICE_WEI);
        let price = compute_suggested_tip_cap_from_hash(
            &store,
            hash,
            U256::zero(),
            default_price,
            max_price,
            U256::from(DEFAULT_GPO_IGNORE_PRICE_WEI),
            DEFAULT_GPO_BLOCKS,
            DEFAULT_GPO_PERCENTILE,
            DEFAULT_GPO_ORACLE_THRESHOLD,
        )
        .unwrap();
        assert_eq!(price, default_price);
    }
}
