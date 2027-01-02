//! Opt-in (`--diffblock`) JSON-RPC handlers for `eth_getDiffAccounts` and
//! `eth_getDiffAccountsWithScope`, matching `go-bsc` schemas and behavior.

use std::collections::{BTreeMap, HashMap, HashSet};

use bytes::Bytes;
use ethereum_types::{Address, H256, U256};
use ethrex_common::types::{Block, TxKind};
use ethrex_crypto::NativeCrypto;
use ethrex_rpc::{RpcErr, utils::RpcRequest};
use serde::Serialize;
use serde_json::value::RawValue;

use crate::{evm::diff_index::BlockDiffRecord, shared::BscNodeContext};

const DIFF_DISABLED_MSG: &str =
    "blockchain does not support get diff accounts (enable with --diffblock)";

/// Parses a `rpc.BlockNumber` parameter (hex block number, JSON uint, or tag).
fn parse_block_number_param(
    raw: &RawValue,
    bsc_ctx: &BscNodeContext,
) -> Result<(u64, H256), RpcErr> {
    let trimmed = raw.get().trim();
    let num = if let Ok(s) = serde_json::from_str::<String>(trimmed) {
        match s.as_str() {
            "latest" | "pending" => bsc_ctx.store.get_latest_block_number().unwrap_or(0),
            "earliest" => 0,
            "safe" => bsc_ctx
                .store
                .get_safe_block_number_sync()
                .ok()
                .flatten()
                .unwrap_or(0),
            "finalized" => bsc_ctx
                .store
                .get_finalized_block_number_sync()
                .ok()
                .flatten()
                .unwrap_or(0),
            hex_num => {
                let digits = hex_num
                    .strip_prefix("0x")
                    .or_else(|| hex_num.strip_prefix("0X"))
                    .ok_or_else(|| RpcErr::BadParams(format!("invalid block number: {s}")))?;
                if digits.is_empty() || digits.len() > 16 {
                    return Err(RpcErr::BadParams(format!("invalid block number: {s}")));
                }
                u64::from_str_radix(digits, 16)
                    .map_err(|_| RpcErr::BadParams(format!("invalid block number: {s}")))?
            }
        }
    } else if let Ok(n) = serde_json::from_str::<u64>(trimmed) {
        n
    } else {
        return Err(RpcErr::BadParams(format!(
            "invalid block number parameter: {trimmed}"
        )));
    };

    let hash = bsc_ctx
        .store
        .get_canonical_block_hash_sync(num)
        .map_err(|e| RpcErr::Internal(e.to_string()))?
        .ok_or_else(|| RpcErr::ServerError(format!("block not found for block number {num}")))?;
    Ok((num, hash))
}

fn load_block(bsc_ctx: &BscNodeContext, block_hash: H256, num: u64) -> Result<Block, RpcErr> {
    let header = bsc_ctx
        .store
        .get_block_header_by_hash(block_hash)
        .map_err(|e| RpcErr::Internal(e.to_string()))?
        .ok_or_else(|| RpcErr::ServerError(format!("block not found for block number {num}")))?;
    let body = bsc_ctx
        .store
        .get_block_body_by_hash_sync(block_hash)
        .map_err(|e| RpcErr::Internal(e.to_string()))?
        .ok_or_else(|| RpcErr::ServerError(format!("block not found for block number {num}")))?;
    Ok(Block::new(header, body))
}

/// Fast balance equation check mirroring `go-bsc`'s `needToReplay` (`api.go:1268-1335`).
fn need_to_replay(
    bsc_ctx: &BscNodeContext,
    block: &Block,
    accounts: &[Address],
) -> Result<bool, RpcErr> {
    if accounts.is_empty() {
        return Ok(false);
    }
    let block_hash = block.header.hash();
    let receipts = bsc_ctx
        .store
        .get_receipts_for_block_sync(&block_hash)
        .map_err(|e| RpcErr::Internal(e.to_string()))?;
    if receipts.len() != block.body.transactions.len() {
        return Err(RpcErr::ServerError(format!(
            "receipt incorrect for block number ({})",
            block.header.number
        )));
    }

    let account_set: HashSet<Address> = accounts.iter().copied().collect();
    let mut spend: HashMap<Address, U256> = HashMap::with_capacity(accounts.len());
    let mut receive: HashMap<Address, U256> = HashMap::with_capacity(accounts.len());
    for &acc in accounts {
        spend.insert(acc, U256::zero());
        receive.insert(acc, U256::zero());
    }

    let mut prev_cum_gas = 0u64;
    for (tx, receipt) in block.body.transactions.iter().zip(receipts.iter()) {
        let gas_used = receipt.cumulative_gas_used.saturating_sub(prev_cum_gas);
        prev_cum_gas = receipt.cumulative_gas_used;

        let from = tx
            .sender(&NativeCrypto)
            .map_err(|e| RpcErr::Internal(format!("get sender for tx failed: {e}")))?;
        if account_set.contains(&from) {
            let eff_price = match (tx.max_fee_per_gas(), tx.max_priority_fee()) {
                (Some(max_fee), Some(tip)) => max_fee.min(tip),
                _ => tx.gas_price(),
            };
            let gas_cost = U256::from(gas_used).saturating_mul(eff_price);
            let s = spend.entry(from).or_default();
            *s = s.saturating_add(gas_cost);
            if receipt.succeeded {
                *s = s.saturating_add(tx.value());
            }
        }
        if let TxKind::Call(to) = tx.to()
            && account_set.contains(&to)
            && receipt.succeeded
        {
            let r = receive.entry(to).or_default();
            *r = r.saturating_add(tx.value());
        }
    }

    let parent_hdr = bsc_ctx
        .store
        .get_block_header_by_hash(block.header.parent_hash)
        .map_err(|e| RpcErr::Internal(e.to_string()))?
        .ok_or_else(|| {
            RpcErr::ServerError(format!(
                "block not found for block number {}",
                block.header.number.saturating_sub(1)
            ))
        })?;

    for &acc in accounts {
        let parent_bal = bsc_ctx
            .store
            .get_account_state_by_root(parent_hdr.state_root, acc)
            .map_err(|e| RpcErr::Internal(e.to_string()))?
            .map(|s| s.balance)
            .unwrap_or_default();
        let cur_bal = bsc_ctx
            .store
            .get_account_state_by_root(block.header.state_root, acc)
            .map_err(|e| RpcErr::Internal(e.to_string()))?
            .map(|s| s.balance)
            .unwrap_or_default();
        // Check `parent_bal + receive - spend == cur_bal` without signed overflow.
        let expected = parent_bal.saturating_add(receive[&acc]);
        if expected != cur_bal.saturating_add(spend[&acc]) {
            return Ok(true);
        }
    }
    Ok(false)
}

#[derive(Serialize)]
#[allow(non_snake_case)]
struct DiffAccountsInTxRaw {
    TxHash: String,
    Accounts: BTreeMap<String, Box<RawValue>>,
}

#[derive(Serialize)]
#[allow(non_snake_case)]
struct DiffAccountsInBlockRaw {
    Number: u64,
    BlockHash: String,
    Transactions: Vec<DiffAccountsInTxRaw>,
}

fn format_diff_accounts_in_block_raw(
    record: &BlockDiffRecord,
    accounts: &[Address],
) -> Result<Bytes, RpcErr> {
    let account_set: HashSet<Address> = accounts.iter().copied().collect();
    let mut txs_out: Vec<DiffAccountsInTxRaw> = Vec::new();

    for tx_diff in &record.tx_balance_diffs {
        if let Some(to) = tx_diff.tx_to
            && account_set.contains(&to)
        {
            continue;
        }
        let mut accounts_map = BTreeMap::new();
        for (addr, delta) in &tx_diff.deltas {
            if account_set.contains(addr) {
                let raw = RawValue::from_string(delta.to_json_decimal_string())
                    .map_err(|e| RpcErr::Internal(e.to_string()))?;
                accounts_map.insert(format!("{addr:#x}"), raw);
            }
        }
        if !accounts_map.is_empty() {
            txs_out.push(DiffAccountsInTxRaw {
                TxHash: format!("{:#x}", tx_diff.tx_hash),
                Accounts: accounts_map,
            });
        }
    }

    let root = DiffAccountsInBlockRaw {
        Number: record.block_number,
        BlockHash: format!("{:#x}", record.block_hash),
        Transactions: txs_out,
    };
    serde_json::to_vec(&root)
        .map(Bytes::from)
        .map_err(|e| RpcErr::Internal(e.to_string()))
}

fn check_retention_window(
    bsc_ctx: &BscNodeContext,
    block_number: u64,
    retention: u64,
) -> Result<(), RpcErr> {
    let head = bsc_ctx.store.get_latest_block_number().unwrap_or(0);
    if head.saturating_sub(block_number) > retention {
        return Err(RpcErr::ServerError(format!(
            "diff accounts for block {block_number} exceeds --diffblock retention ({retention})"
        )));
    }
    Ok(())
}

/// `eth_getDiffAccounts(blockNr)` serialized directly to raw JSON bytes.
pub fn handle_get_diff_accounts_raw(
    req: &RpcRequest,
    bsc_ctx: &BscNodeContext,
) -> Result<Bytes, RpcErr> {
    let Some(retention) = bsc_ctx.diff_manager.retention_blocks() else {
        return Err(RpcErr::ServerError(DIFF_DISABLED_MSG.to_string()));
    };
    let params = req
        .params
        .as_deref()
        .ok_or_else(|| RpcErr::BadParams("missing block number parameter".into()))?;
    if params.len() != 1 {
        return Err(RpcErr::BadParams(format!(
            "Expected 1 param and {} were provided",
            params.len()
        )));
    }
    let (block_number, block_hash) = parse_block_number_param(&params[0], bsc_ctx)?;

    let record = if let Some(hit) = bsc_ctx.diff_manager.get(&bsc_ctx.store, block_hash) {
        hit
    } else {
        check_retention_window(bsc_ctx, block_number, retention)?;
        let block = load_block(bsc_ctx, block_hash, block_number)?;
        let replayed = bsc_ctx
            .executor
            .replay_block_diff(&block)
            .map_err(|e| RpcErr::Internal(format!("diff replay failed: {e}")))?;
        let arc = std::sync::Arc::new(replayed);
        bsc_ctx.diff_manager.record_block((*arc).clone());
        arc
    };

    let out: Vec<String> = record
        .dirty_accounts
        .iter()
        .map(|a| format!("{a:#x}"))
        .collect();
    serde_json::to_vec(&out)
        .map(Bytes::from)
        .map_err(|e| RpcErr::Internal(e.to_string()))
}

/// `eth_getDiffAccountsWithScope(blockNr, accounts)` serialized directly to raw JSON bytes so
/// signed 257-bit balance deltas remain bare exact decimal integers without `i64`/`u64` truncation.
pub fn handle_get_diff_accounts_with_scope_raw(
    req: &RpcRequest,
    bsc_ctx: &BscNodeContext,
) -> Result<Bytes, RpcErr> {
    let Some(retention) = bsc_ctx.diff_manager.retention_blocks() else {
        return Err(RpcErr::ServerError(DIFF_DISABLED_MSG.to_string()));
    };
    let params = req
        .params
        .as_deref()
        .ok_or_else(|| RpcErr::BadParams("missing parameters".into()))?;
    if params.len() != 2 {
        return Err(RpcErr::BadParams(format!(
            "Expected 2 params and {} were provided",
            params.len()
        )));
    }
    let (block_number, block_hash) = parse_block_number_param(&params[0], bsc_ctx)?;
    let accounts: Vec<Address> = serde_json::from_str(params[1].get())
        .map_err(|e| RpcErr::BadParams(format!("invalid accounts parameter: {e}")))?;

    if let Some(hit) = bsc_ctx.diff_manager.get(&bsc_ctx.store, block_hash) {
        return format_diff_accounts_in_block_raw(&hit, &accounts);
    }

    check_retention_window(bsc_ctx, block_number, retention)?;
    let block = load_block(bsc_ctx, block_hash, block_number)?;
    if !need_to_replay(bsc_ctx, &block, &accounts)? {
        let root = DiffAccountsInBlockRaw {
            Number: block_number,
            BlockHash: format!("{block_hash:#x}"),
            Transactions: Vec::new(),
        };
        return serde_json::to_vec(&root)
            .map(Bytes::from)
            .map_err(|e| RpcErr::Internal(e.to_string()));
    }

    let replayed = bsc_ctx
        .executor
        .replay_block_diff(&block)
        .map_err(|e| RpcErr::Internal(format!("diff replay failed: {e}")))?;
    let out = format_diff_accounts_in_block_raw(&replayed, &accounts)?;
    bsc_ctx.diff_manager.record_block(replayed);
    Ok(out)
}
