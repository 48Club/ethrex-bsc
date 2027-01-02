//! `eth_getDiffAccounts` and `eth_getDiffAccountsWithScope` aligned with `go-bsc v1.8.3`
//! (`internal/ethapi/api.go:1251-1474`).

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    str::FromStr,
    sync::Arc,
};

use ethereum_types::{Address, U256};
use ethrex_blockchain::vm::StoreVmDatabase;
use ethrex_common::types::{Block, TxKind};
use ethrex_crypto::NativeCrypto;
use ethrex_rpc::{
    RpcErr,
    types::block_identifier::{BlockIdentifier, BlockTag},
    utils::RpcRequest,
};
use serde_json::{Value, json, value::RawValue};

use crate::{
    evm::executor::bsc_opcode_44_prev_randao,
    hardforks::BscHardforks,
    shared::BscNodeContext,
    system_contracts::SYSTEM_ADDRESS,
};

/// Signed 256-bit integer helper (`neg: true` means negative, magnitude > 0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SignedU256 {
    neg: bool,
    mag: U256,
}

impl SignedU256 {
    fn is_zero(self) -> bool {
        self.mag.is_zero()
    }

    fn diff(after: U256, before: U256) -> Self {
        if after >= before {
            Self {
                neg: false,
                mag: after - before,
            }
        } else {
            Self {
                neg: true,
                mag: before - after,
            }
        }
    }

    fn to_raw_decimal(self) -> Box<RawValue> {
        let s = if self.neg && !self.mag.is_zero() {
            format!("-{}", self.mag)
        } else {
            format!("{}", self.mag)
        };
        RawValue::from_string(s).expect("decimal integer is always valid JSON")
    }
}

async fn parse_block_number_param(
    req: &RpcRequest,
    ctx: &BscNodeContext,
) -> Result<(u64, Option<Block>), RpcErr> {
    let params = req.params.as_deref().unwrap_or(&[]);
    let raw = params
        .first()
        .ok_or_else(|| RpcErr::BadParams("missing block number parameter".to_string()))?;
    let id = BlockIdentifier::parse(serde_json::from_str::<Value>(raw.get())?, 0)?;

    let latest = ctx.store.get_latest_block_number().unwrap_or(0);
    let number = match id {
        BlockIdentifier::Tag(BlockTag::Earliest) => 0,
        BlockIdentifier::Tag(BlockTag::Latest | BlockTag::Pending) => latest,
        BlockIdentifier::Tag(BlockTag::Safe) => ctx
            .store
            .get_safe_block_number()
            .await
            .ok()
            .flatten()
            .unwrap_or(latest),
        BlockIdentifier::Tag(BlockTag::Finalized) => ctx
            .store
            .get_finalized_block_number()
            .await
            .ok()
            .flatten()
            .unwrap_or(latest),
        BlockIdentifier::Number(n) => n,
    };

    let block = ctx
        .store
        .get_block_by_number(number)
        .await
        .map_err(|e| RpcErr::Internal(e.to_string()))?;
    Ok((number, block))
}

fn parse_accounts_param(req: &RpcRequest) -> Result<Vec<Address>, RpcErr> {
    let params = req.params.as_deref().unwrap_or(&[]);
    let raw = params
        .get(1)
        .ok_or_else(|| RpcErr::BadParams("missing accounts parameter".to_string()))?;
    let strs: Vec<String> = serde_json::from_str(raw.get())
        .map_err(|e| RpcErr::BadParams(format!("invalid accounts parameter: {e}")))?;
    let mut out = Vec::with_capacity(strs.len());
    for s in strs {
        let addr = Address::from_str(s.trim().trim_start_matches("0x"))
            .map_err(|e| RpcErr::BadParams(format!("invalid address {s}: {e}")))?;
        out.push(addr);
    }
    Ok(out)
}

/// Handles `eth_getDiffAccounts(blockNr)`.
pub async fn handle_get_diff_accounts(
    req: &RpcRequest,
    ctx: &BscNodeContext,
) -> Result<Value, RpcErr> {
    if !ctx.diff_block {
        return Err(RpcErr::ServerError(
            "blockchain does not support get diff accounts".to_string(),
        ));
    }

    let (block_nr, maybe_block) = parse_block_number_param(req, ctx).await?;
    let Some(block) = maybe_block else {
        return Err(RpcErr::ServerError(format!(
            "block not found for block number {block_nr}"
        )));
    };
    if block.header.number == 0 {
        return Ok(json!([]));
    }
    let block_hash = block.header.hash();
    if let Some(cached) = ctx.diff_accounts_cache.lock().get(&block_hash).cloned() {
        let addrs: Vec<String> = cached.iter().map(|a| format!("{a:#x}")).collect();
        return Ok(json!(addrs));
    }

    let parent_header = ctx
        .store
        .get_block_header_by_hash(block.header.parent_hash)
        .map_err(|e| RpcErr::Internal(e.to_string()))?
        .ok_or_else(|| {
            RpcErr::ServerError(format!(
                "block not found for block number {}",
                block.header.number.saturating_sub(1)
            ))
        })?;

    let vm_db = StoreVmDatabase::new_with_state_view(ctx.store.clone(), parent_header.clone())
        .map_err(|e| {
            RpcErr::ServerError(format!(
                "state not found for block number ({}): {e}",
                parent_header.number
            ))
        })?;
    let mut evm = ctx
        .blockchain
        .new_evm_for_header(vm_db, &block.header)
        .map_err(|e| RpcErr::ServerError(format!("evm init failed: {e}")))?;
    let _exec_result = ctx
        .executor
        .execute_imported_block(&block, &parent_header, &mut evm.db, &NativeCrypto)
        .map_err(|e| RpcErr::ServerError(format!("replay failed for block {block_nr}: {e}")))?;

    let updates = evm
        .db
        .get_state_transitions()
        .map_err(|e| RpcErr::ServerError(format!("state transitions failed: {e}")))?;
    let mut addrs: Vec<Address> = updates.into_iter().map(|u| u.address).collect();
    addrs.sort_unstable();
    addrs.dedup();
    let arc_addrs = Arc::new(addrs);
    ctx.diff_accounts_cache
        .lock()
        .put(block_hash, Arc::clone(&arc_addrs));

    let formatted: Vec<String> = arc_addrs.iter().map(|a| format!("{a:#x}")).collect();
    Ok(json!(formatted))
}

async fn need_to_replay(
    ctx: &BscNodeContext,
    block: &Block,
    accounts: &[Address],
) -> Result<bool, RpcErr> {
    if accounts.is_empty() {
        return Ok(false);
    }
    let block_hash = block.header.hash();
    let receipts = ctx
        .store
        .get_receipts_for_block(&block_hash)
        .await
        .map_err(|e| {
            RpcErr::ServerError(format!(
                "receipt incorrect for block number ({}): {e}",
                block.header.number
            ))
        })?;
    if receipts.len() != block.body.transactions.len() {
        return Err(RpcErr::ServerError(format!(
            "receipt incorrect for block number ({}): count mismatch",
            block.header.number
        )));
    }

    let account_set: HashSet<Address> = accounts.iter().copied().collect();
    let mut spend: HashMap<Address, U256> = accounts.iter().map(|&a| (a, U256::zero())).collect();
    let mut receive: HashMap<Address, U256> = accounts.iter().map(|&a| (a, U256::zero())).collect();
    let mut prev_cum_gas = 0u64;

    for (tx, receipt) in block.body.transactions.iter().zip(receipts.iter()) {
        let tx_gas_used = receipt.cumulative_gas_used.saturating_sub(prev_cum_gas);
        prev_cum_gas = receipt.cumulative_gas_used;

        let from = tx
            .sender(&NativeCrypto)
            .map_err(|e| RpcErr::ServerError(format!("get sender for tx failed: {e}")))?;
        if account_set.contains(&from) {
            let eff_price = tx
                .effective_gas_price(block.header.base_fee_per_gas)
                .unwrap_or(tx.gas_price());
            let gas_cost = U256::from(tx_gas_used).saturating_mul(U256::from(eff_price));
            let entry = spend.entry(from).or_default();
            *entry = entry.saturating_add(gas_cost);
            if receipt.succeeded {
                *entry = entry.saturating_add(tx.value());
            }
        }
        if let TxKind::Call(to) = tx.to()
            && account_set.contains(&to)
            && receipt.succeeded
        {
            let entry = receive.entry(to).or_default();
            *entry = entry.saturating_add(tx.value());
        }
    }

    let parent_header = ctx
        .store
        .get_block_header_by_hash(block.header.parent_hash)
        .map_err(|e| RpcErr::Internal(e.to_string()))?
        .ok_or_else(|| {
            RpcErr::ServerError(format!(
                "block not found for block number {}",
                block.header.number.saturating_sub(1)
            ))
        })?;

    for &account in accounts {
        let parent_bal = ctx
            .store
            .get_account_info(parent_header.number, account)
            .await
            .map_err(|e| RpcErr::Internal(e.to_string()))?
            .map(|a| a.balance)
            .unwrap_or_default();
        let current_bal = ctx
            .store
            .get_account_info(block.header.number, account)
            .await
            .map_err(|e| RpcErr::Internal(e.to_string()))?
            .map(|a| a.balance)
            .unwrap_or_default();
        let theory = SignedU256::diff(receive[&account], spend[&account]);
        let actual = SignedU256::diff(current_bal, parent_bal);
        if theory != actual {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Handles `eth_getDiffAccountsWithScope(blockNr, accounts)`.
pub async fn handle_get_diff_accounts_with_scope(
    req: &RpcRequest,
    ctx: &BscNodeContext,
) -> Result<Value, RpcErr> {
    if !ctx.diff_block {
        return Err(RpcErr::ServerError(
            "blockchain not support get diff accounts".to_string(),
        ));
    }

    let (block_nr, maybe_block) = parse_block_number_param(req, ctx).await?;
    let accounts = parse_accounts_param(req)?;
    let Some(block) = maybe_block else {
        return Err(RpcErr::ServerError(format!(
            "block not found for block number {block_nr}"
        )));
    };
    let block_hash = block.header.hash();

    if block.header.number == 0 || !need_to_replay(ctx, &block, &accounts).await? {
        return Ok(json!({
            "Number": block.header.number,
            "BlockHash": format!("{block_hash:#x}"),
            "Transactions": [],
        }));
    }

    let parent_header = ctx
        .store
        .get_block_header_by_hash(block.header.parent_hash)
        .map_err(|e| RpcErr::Internal(e.to_string()))?
        .ok_or_else(|| {
            RpcErr::ServerError(format!(
                "block not found for block number {}",
                block.header.number.saturating_sub(1)
            ))
        })?;

    let vm_db = StoreVmDatabase::new_with_state_view(ctx.store.clone(), parent_header.clone())
        .map_err(|e| {
            RpcErr::ServerError(format!(
                "state not found for block number ({}): {e}",
                parent_header.number
            ))
        })?;
    let mut evm = ctx
        .blockchain
        .new_evm_for_header(vm_db, &block.header)
        .map_err(|e| RpcErr::ServerError(format!("evm init failed: {e}")))?;
    let db = &mut evm.db;
    let account_set: HashSet<Address> = accounts.iter().copied().collect();
    let (evm_cfg, base_blob_fee) =
        crate::evm::executor::evm_config_for_bsc_header(&ctx.chain_spec, &block.header);

    // Block-level pre-execution upgrades and EIP-2935 ring-buffer write, matching
    // `core.StateProcessor.Process` / `bsc/internal/ethapi/api.go:1368-1378`.
    ctx.executor
        .apply_builtin_contract_upgrades(&block.header, &parent_header, true, db, &NativeCrypto)
        .map_err(|e| RpcErr::ServerError(format!("pre-upgrade failed: {e}")))?;
    if ctx
        .chain_spec
        .is_pascal_active_at_timestamp(block.header.number, block.header.timestamp)
    {
        ethrex_vm::backends::levm::LEVM::process_block_hash_history(
            &block.header,
            db,
            ethrex_levm::vm::VMType::L1,
            &NativeCrypto,
        )
        .map_err(|e| RpcErr::ServerError(format!("EIP-2935 replay failed: {e}")))?;
    }

    let mut txs_json: Vec<Value> = Vec::new();
    let mut before_system_tx = true;
    for tx in &block.body.transactions {
        let skip = tx.data().is_empty()
            || matches!(tx.to(), TxKind::Call(to) if account_set.contains(&to));

        // Record account balances right before applying this transaction when not skipped.
        let mut before_balances: HashMap<Address, U256> = if skip {
            HashMap::new()
        } else {
            let mut m = HashMap::with_capacity(accounts.len());
            for &acct in &accounts {
                let bal = db
                    .get_account(acct)
                    .map(|a| a.info.balance)
                    .unwrap_or_default();
                m.insert(acct, bal);
            }
            m
        };

        let origin = tx
            .sender(&NativeCrypto)
            .map_err(|e| RpcErr::ServerError(format!("get sender for tx failed: {e}")))?;
        let is_system =
            crate::system_contracts::is_system_transaction(tx, origin, block.header.coinbase);
        if is_system {
            if let Ok(sys_acc) = db.get_account_mut(SYSTEM_ADDRESS)
                && !sys_acc.info.balance.is_zero()
            {
                let bal = sys_acc.info.balance;
                sys_acc.info.balance = U256::zero();
                if let Ok(cb_acc) = db.get_account_mut(block.header.coinbase) {
                    cb_acc.info.balance = cb_acc.info.balance.saturating_add(bal);
                }
            }
            if before_system_tx {
                ctx.executor
                    .apply_builtin_contract_upgrades(
                        &block.header,
                        &parent_header,
                        false,
                        db,
                        &NativeCrypto,
                    )
                    .map_err(|e| RpcErr::ServerError(format!("post-upgrade failed: {e}")))?;
                before_system_tx = false;
            }
        }

        let mut env = ethrex_vm::backends::levm::LEVM::setup_tx_env(
            tx,
            origin,
            &block.header,
            evm_cfg,
            ctx.chain_spec.chain_id,
            ethrex_levm::vm::VMType::L1,
            base_blob_fee,
        )
        .map_err(|e| RpcErr::ServerError(format!("tx env setup failed: {e}")))?;
        env.prev_randao = Some(bsc_opcode_44_prev_randao(block.header.difficulty));
        env.disable_nonce_check = is_system;
        env.disable_balance_check = is_system;
        if is_system && tx.gas_price().is_zero() {
            env.gas_price = U256::zero();
        }

        let mut vm = ethrex_levm::vm::VM::new(
            env,
            db,
            tx,
            ethrex_levm::tracing::LevmCallTracer::disabled(),
            ethrex_levm::vm::VMType::L1,
            &NativeCrypto,
            None,
        )
        .map_err(|e| RpcErr::ServerError(format!("vm init failed: {e}")))?;
        vm.execute().map_err(|e| {
            RpcErr::ServerError(format!(
                "transaction {:#x} failed: {e}",
                tx.hash(&NativeCrypto)
            ))
        })?;
        let _ = db.get_state_transitions_tx();

        if !skip {
            let mut diffs: BTreeMap<String, Box<RawValue>> = BTreeMap::new();
            for &acct in &accounts {
                let before = before_balances.remove(&acct).unwrap_or_default();
                let after = db
                    .get_account(acct)
                    .map(|a| a.info.balance)
                    .unwrap_or_default();
                let delta = SignedU256::diff(after, before);
                if !delta.is_zero() {
                    diffs.insert(format!("{acct:#x}"), delta.to_raw_decimal());
                }
            }
            if !diffs.is_empty() {
                txs_json.push(json!({
                    "TxHash": format!("{:#x}", tx.hash(&NativeCrypto)),
                    "Accounts": diffs,
                }));
            }
        }
    }

    Ok(json!({
        "Number": block.header.number,
        "BlockHash": format!("{block_hash:#x}"),
        "Transactions": txs_json,
    }))
}
