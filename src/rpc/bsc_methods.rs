//! Additional `go-bsc v1.8.3` public `eth_*` extension RPC handlers:
//! - `eth_getBlockMevInfo` (BEP-675 `header.requests_hash` `v1`/`v2` builder attribution)
//! - `eth_getTransactionsByBlockNumber`
//! - `eth_getTransactionReceiptsByBlockNumber`
//! - `eth_getTransactionDataAndReceipt`
//! - `eth_sendRawTransactionSync` (EIP-7966)
//! - `eth_sendRawTransactionConditional`
//! - `eth_fillTransaction`

use std::{
    collections::HashMap,
    time::Duration,
};

use bytes::Bytes;
use ethereum_types::{Address, H256, U256};
use ethrex_common::types::{
    AccessListItem, AuthorizationTuple, EIP1559Transaction, EIP2930Transaction, EIP4844Transaction,
    EIP7702Transaction, LegacyTransaction, Transaction, TxKind, WrappedEIP4844Transaction,
};
use ethrex_crypto::{
    NativeCrypto,
    kzg::{blob_to_kzg_commitment_and_proof, verify_blob_kzg_proof},
};
use ethrex_rlp::decode::RLPDecode;
use ethrex_rpc::{RpcApiContext, RpcErr, dispatch_builtin_request_value, utils::RpcRequest};
use serde::Deserialize;
use serde_json::{Map, Value, json, value::RawValue};

use crate::{
    consensus::eip4844::calc_blob_fee,
    shared::BscNodeContext,
};

use super::{
    blob_sidecars::{
        BYTES_PER_BLOB, BYTES_PER_COMMITMENT, BYTES_PER_PROOF, kzg_commitment_to_versioned_hash,
    },
    gpo::BscGasPriceOracle,
    parlia::{parse_strict_block_number, resolve_block_param_hash},
};

/// Maximum total entries allowed across `knownAccounts` in `eth_sendRawTransactionConditional`.
pub const MAX_CONDITIONAL_KNOWN_ACCOUNT_ENTRIES: usize = 1_000;
/// Maximum blobs per EIP-4844 transaction on BSC.
const MAX_BLOBS_PER_TX: usize = 6;
/// Error code for EIP-7966 `eth_sendRawTransactionSync` timeout (`errCodeTxSyncTimeout = 4` in `go-bsc`).
const ERR_CODE_TX_SYNC_TIMEOUT: i32 = 4;

fn make_builtin_req(method: &str, params: Vec<Value>) -> RpcRequest {
    let raw_params: Vec<Box<RawValue>> = params
        .into_iter()
        .map(|v| RawValue::from_string(v.to_string()).expect("valid serialized JSON value"))
        .collect();
    RpcRequest {
        id: ethrex_rpc::utils::RpcRequestId::Number(0),
        jsonrpc: "2.0".to_string(),
        method: method.to_string(),
        params: Some(raw_params),
    }
}

fn parse_u64_qty(raw: &RawValue, field: &str) -> Result<u64, RpcErr> {
    let trimmed = raw.get().trim();
    if let Ok(n) = serde_json::from_str::<u64>(trimmed) {
        return Ok(n);
    }
    if let Ok(s) = serde_json::from_str::<String>(trimmed)
        && let Some(hex_digits) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))
        && !hex_digits.is_empty()
        && hex_digits.len() <= 16
        && let Ok(n) = u64::from_str_radix(hex_digits, 16)
    {
        return Ok(n);
    }
    Err(RpcErr::BadParams(format!("invalid {field}: {trimmed}")))
}

fn parse_opt_u64_val(v: Option<&Value>, field: &str) -> Result<Option<u64>, RpcErr> {
    let Some(v) = v.filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    if let Some(n) = v.as_u64() {
        return Ok(Some(n));
    }
    if let Some(s) = v.as_str()
        && let Some(hex_digits) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))
        && !hex_digits.is_empty()
        && hex_digits.len() <= 16
        && let Ok(n) = u64::from_str_radix(hex_digits, 16)
    {
        return Ok(Some(n));
    }
    Err(RpcErr::BadParams(format!("invalid {field}: {v}")))
}

fn parse_opt_u256_val(v: Option<&Value>, field: &str) -> Result<Option<U256>, RpcErr> {
    let Some(v) = v.filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    if let Some(n) = v.as_u64() {
        return Ok(Some(U256::from(n)));
    }
    if let Some(s) = v.as_str()
        && let Some(hex_digits) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))
        && !hex_digits.is_empty()
        && hex_digits.len() <= 64
        && let Ok(u) = U256::from_str_radix(hex_digits, 16)
    {
        return Ok(Some(u));
    }
    Err(RpcErr::BadParams(format!("invalid {field}: {v}")))
}

fn parse_hex_bytes_str(s: &str, field: &str) -> Result<Bytes, RpcErr> {
    let stripped = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if !stripped.len().is_multiple_of(2) {
        return Err(RpcErr::BadParams(format!("odd-length hex in {field}")));
    }
    hex::decode(stripped)
        .map(Bytes::from)
        .map_err(|e| RpcErr::BadParams(format!("invalid hex in {field}: {e}")))
}

/// Formats an Ethereum address using EIP-55 mixed-case checksumming (`common.Address.Hex()`).
pub fn format_eip55_address(addr: Address) -> String {
    let lower = hex::encode(addr.as_bytes());
    let hash = ethrex_crypto::keccak::keccak_hash(lower.as_bytes());
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (i, ch) in lower.chars().enumerate() {
        let nibble = if i % 2 == 0 {
            hash[i / 2] >> 4
        } else {
            hash[i / 2] & 0x0f
        };
        if ch.is_ascii_alphabetic() && nibble >= 8 {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push(ch);
        }
    }
    out
}

/// Decodes BEP-675 MEV builder attribution from `header.requests_hash` (`core/types/builder/block_mev_info.go`).
pub fn decode_block_mev_info(requests_hash: H256) -> Option<(&'static str, Address)> {
    let b = requests_hash.as_bytes();
    if b[..11] != [0u8; 11] {
        return None;
    }
    let version = match b[11] {
        1 => "v1",
        2 => "v2",
        _ => return None,
    };
    let builder = Address::from_slice(&b[12..32]);
    if builder.is_zero() {
        return None;
    }
    Some((version, builder))
}

/// `eth_getBlockMevInfo(blockNrOrHash)`.
pub fn handle_get_block_mev_info(
    req: &RpcRequest,
    bsc_ctx: &BscNodeContext,
) -> Result<Value, RpcErr> {
    let params = req
        .params
        .as_deref()
        .ok_or_else(|| RpcErr::BadParams("missing block parameter".into()))?;
    if params.len() != 1 {
        return Err(RpcErr::BadParams(format!(
            "Expected 1 param and {} were provided",
            params.len()
        )));
    }
    let block_hash = match resolve_block_param_hash(req, 0, bsc_ctx) {
        Ok(h) => h,
        Err(RpcErr::ResourceNotFound(_)) => {
            return Err(RpcErr::ServerError("block not found".to_string()));
        }
        Err(err) => return Err(err),
    };
    let Some(header) = bsc_ctx
        .store
        .get_block_header_by_hash(block_hash)
        .map_err(|e| RpcErr::Internal(e.to_string()))?
    else {
        return Err(RpcErr::ServerError("block not found".to_string()));
    };

    let mut obj = Map::new();
    obj.insert("blockNumber".to_string(), json!(format!("{:#x}", header.number)));
    obj.insert("blockHash".to_string(), json!(format!("{block_hash:#x}")));
    obj.insert("miner".to_string(), json!(format!("{:#x}", header.coinbase)));
    if let Some(req_hash) = header.requests_hash
        && let Some((version, builder)) = decode_block_mev_info(req_hash)
    {
        obj.insert("version".to_string(), json!(version));
        obj.insert("builder".to_string(), json!(format!("{builder:#x}")));
    }
    Ok(Value::Object(obj))
}

/// `eth_getTransactionsByBlockNumber(blockNr)`.
pub async fn handle_get_transactions_by_block_number(
    req: &RpcRequest,
    api_ctx: &RpcApiContext,
    bsc_ctx: &BscNodeContext,
) -> Result<Value, RpcErr> {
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
    let (_tag, block_number) = parse_strict_block_number(&params[0], bsc_ctx)?;
    let block_req = make_builtin_req(
        "eth_getBlockByNumber",
        vec![json!(format!("{block_number:#x}")), json!(true)],
    );
    match dispatch_builtin_request_value(&block_req, api_ctx).await {
        Ok(Value::Null) => Ok(Value::Null),
        Ok(Value::Object(mut map)) => Ok(map.remove("transactions").unwrap_or_else(|| json!([]))),
        Ok(_) => Ok(Value::Null),
        Err(RpcErr::PrunedHistoryUnavailable(_)) => Ok(Value::Null),
        Err(err) => Err(err),
    }
}

/// `eth_getTransactionReceiptsByBlockNumber(blockNr)`.
pub async fn handle_get_transaction_receipts_by_block_number(
    req: &RpcRequest,
    api_ctx: &RpcApiContext,
    bsc_ctx: &BscNodeContext,
) -> Result<Value, RpcErr> {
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
    let (_tag, block_number) = parse_strict_block_number(&params[0], bsc_ctx)?;
    let Some(block_hash) = bsc_ctx
        .store
        .get_canonical_block_hash_sync(block_number)
        .map_err(|e| RpcErr::Internal(e.to_string()))?
    else {
        return Err(RpcErr::ServerError(format!(
            "block {block_number} receipts not found"
        )));
    };

    let receipts_req = make_builtin_req("eth_getBlockReceipts", vec![json!(format!("{block_hash:#x}"))]);
    let val = dispatch_builtin_request_value(&receipts_req, api_ctx).await?;
    let Value::Array(mut receipts) = val else {
        return Err(RpcErr::ServerError(format!(
            "block {block_number} receipts not found"
        )));
    };
    // Strip EIP-4844 blob fee fields to match `go-bsc` `GetTransactionReceiptsByBlockNumber` (`api.go:2131-2158`).
    for r in &mut receipts {
        if let Some(obj) = r.as_object_mut() {
            obj.remove("blobGasUsed");
            obj.remove("blobGasPrice");
        }
    }
    Ok(Value::Array(receipts))
}

/// `eth_getTransactionDataAndReceipt(txHash)`.
pub async fn handle_get_transaction_data_and_receipt(
    req: &RpcRequest,
    api_ctx: &RpcApiContext,
    bsc_ctx: &BscNodeContext,
) -> Result<Value, RpcErr> {
    let params = req
        .params
        .as_deref()
        .ok_or_else(|| RpcErr::BadParams("missing transaction hash parameter".into()))?;
    if params.len() != 1 {
        return Err(RpcErr::BadParams(format!(
            "Expected 1 param and {} were provided",
            params.len()
        )));
    }
    let tx_hash: H256 = serde_json::from_str(params[0].get())
        .map_err(|e| RpcErr::BadParams(format!("invalid transaction hash: {e}")))?;

    let store_clone = bsc_ctx.store.clone();
    let tx_info = tokio::task::spawn_blocking(move || -> Result<Option<_>, RpcErr> {
        let Some((block_number, block_hash, tx_index)) = store_clone
            .get_transaction_location_sync(tx_hash)
            .map_err(|e| RpcErr::Internal(e.to_string()))?
        else {
            return Ok(None);
        };
        let canonical_hash = store_clone
            .get_canonical_block_hash_sync(block_number)
            .map_err(|e| RpcErr::Internal(e.to_string()))?;
        if canonical_hash != Some(block_hash) {
            return Ok(None);
        }
        let Some(body) = store_clone
            .get_block_body_by_hash_sync(block_hash)
            .map_err(|e| RpcErr::Internal(e.to_string()))?
        else {
            return Ok(None);
        };
        let Some(tx) = body.transactions.get(tx_index as usize) else {
            return Ok(None);
        };
        let from = tx
            .sender(&NativeCrypto)
            .map_err(|e| RpcErr::Internal(format!("sender recovery failed: {e}")))?;
        Ok(Some((block_number, block_hash, tx_index, tx.clone(), from)))
    })
    .await
    .map_err(|e| RpcErr::Internal(format!("tx lookup task join error: {e}")))??;
    let Some((block_number, block_hash, tx_index, tx, from)) = tx_info else {
        return Ok(Value::Null);
    };

    let receipt_req = make_builtin_req("eth_getTransactionReceipt", vec![json!(format!("{tx_hash:#x}"))]);
    let receipt = dispatch_builtin_request_value(&receipt_req, api_ctx).await?;
    if receipt.is_null() {
        return Ok(Value::Null);
    }

    // `go-bsc` `api.go:2190` passes `baseFee = nil` to `newRPCTransaction`, so dynamic-fee txs
    // report `maxFeePerGas` in `txData.gasPrice`.
    let gas_price = tx.max_fee_per_gas().unwrap_or_else(|| tx.gas_price());
    let to_val = match tx.to() {
        TxKind::Call(addr) => json!(format_eip55_address(addr)),
        TxKind::Create => Value::Null,
    };
    let (v, r, s) = match &tx {
        Transaction::LegacyTransaction(t) => (t.v, t.r, t.s),
        Transaction::EIP2930Transaction(t) => (t.signature_y_parity, t.signature_r, t.signature_s),
        Transaction::EIP1559Transaction(t) => (t.signature_y_parity, t.signature_r, t.signature_s),
        Transaction::EIP4844Transaction(t) => (t.signature_y_parity, t.signature_r, t.signature_s),
        Transaction::EIP7702Transaction(t) => (t.signature_y_parity, t.signature_r, t.signature_s),
        _ => (U256::zero(), U256::zero(), U256::zero()),
    };

    let tx_data = json!({
        "blockHash": format!("{block_hash:#x}"),
        "blockNumber": format!("{block_number:#x}"),
        "from": format_eip55_address(from),
        "gas": format!("{:#x}", tx.gas_limit()),
        "gasPrice": format!("{gas_price:#x}"),
        "hash": format!("{tx_hash:#x}"),
        "input": format!("0x{}", hex::encode(tx.data())),
        "nonce": format!("{:#x}", tx.nonce()),
        "to": to_val,
        "transactionIndex": format!("{tx_index:#x}"),
        "value": format!("{:#x}", tx.value()),
        "v": format!("{v:#x}"),
        "r": format!("{r:#x}"),
        "s": format!("{s:#x}"),
    });

    Ok(json!({
        "txData": tx_data,
        "receipt": receipt,
    }))
}

/// `eth_sendRawTransactionSync(rawTx, timeoutMs?)` (EIP-7966).
pub async fn handle_send_raw_transaction_sync(
    req: &RpcRequest,
    api_ctx: &RpcApiContext,
    bsc_ctx: &BscNodeContext,
    default_timeout: Duration,
    max_timeout: Duration,
) -> Result<Value, RpcErr> {
    let params = req
        .params
        .as_deref()
        .ok_or_else(|| RpcErr::BadParams("missing raw transaction parameter".into()))?;
    if params.is_empty() || params.len() > 2 {
        return Err(RpcErr::BadParams(format!(
            "Expected 1 or 2 params and {} were provided",
            params.len()
        )));
    }
    let raw_tx_hex: String = serde_json::from_str(params[0].get())
        .map_err(|e| RpcErr::BadParams(format!("invalid raw transaction hex: {e}")))?;
    let timeout = match params.get(1) {
        None => default_timeout,
        Some(raw) if raw.get().trim() == "null" => default_timeout,
        Some(raw) => {
            let ms = parse_u64_qty(raw, "timeoutMs")?;
            if ms == 0 {
                default_timeout
            } else {
                Duration::from_millis(ms).min(max_timeout)
            }
        }
    };

    // Subscribe BEFORE submitting to avoid missing a fast inclusion.
    let mut receipts_rx = bsc_ctx.events.subscribe_block_receipts();

    let send_req = make_builtin_req("eth_sendRawTransaction", vec![json!(raw_tx_hex)]);
    let hash_val = dispatch_builtin_request_value(&send_req, api_ctx).await?;
    let tx_hash: H256 = serde_json::from_value(hash_val)
        .map_err(|e| RpcErr::Internal(format!("invalid tx hash from sendRawTransaction: {e}")))?;
    let hash_str = format!("{tx_hash:#x}");

    let receipt_req = make_builtin_req("eth_getTransactionReceipt", vec![json!(hash_str)]);
    if let Ok(r) = dispatch_builtin_request_value(&receipt_req, api_ctx).await
        && !r.is_null()
    {
        return Ok(r);
    }

    let deadline = tokio::time::Instant::now() + timeout;

    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => {
                return Err(RpcErr::MethodError {
                    code: ERR_CODE_TX_SYNC_TIMEOUT,
                    message: format!(
                        "The transaction was added to the transaction pool but wasn't processed in {timeout:?}"
                    ),
                    data: Some(hash_str),
                });
            }
            ev = receipts_rx.recv() => match ev {
                Ok(ev) => {
                    if ev.tx_hashes.contains(&tx_hash)
                        && let Ok(r) = dispatch_builtin_request_value(&receipt_req, api_ctx).await
                        && !r.is_null()
                    {
                        return Ok(r);
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    if let Ok(r) = dispatch_builtin_request_value(&receipt_req, api_ctx).await
                        && !r.is_null()
                    {
                        return Ok(r);
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    return Err(RpcErr::ServerError("event hub closed while waiting for tx receipt".into()));
                }
            }
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum KnownAccountMatch {
    StorageRoot(H256),
    StorageSlots(HashMap<H256, H256>),
}

/// `eth_sendRawTransactionConditional(rawTx, opts)`.
pub async fn handle_send_raw_transaction_conditional(
    req: &RpcRequest,
    api_ctx: &RpcApiContext,
    bsc_ctx: &BscNodeContext,
) -> Result<Value, RpcErr> {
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
    let raw_tx_hex: String = serde_json::from_str(params[0].get())
        .map_err(|e| RpcErr::BadParams(format!("invalid raw transaction hex: {e}")))?;
    let raw_bytes = parse_hex_bytes_str(&raw_tx_hex, "rawTx")?;
    if raw_bytes.first() == Some(&0x03) {
        WrappedEIP4844Transaction::decode(&raw_bytes[1..])
            .map_err(|e| RpcErr::ServerError(format!("invalid raw blob transaction: {e}")))?;
    } else {
        Transaction::decode_canonical(&raw_bytes)
            .map_err(|e| RpcErr::ServerError(format!("invalid raw transaction: {e}")))?;
    }

    let opts_val: Value = serde_json::from_str(params[1].get())
        .map_err(|e| RpcErr::BadParams(format!("invalid transaction options: {e}")))?;
    let Some(opts_obj) = opts_val.as_object() else {
        return Err(RpcErr::BadParams("transaction options must be an object".into()));
    };

    let block_min = parse_opt_u64_val(opts_obj.get("blockNumberMin"), "blockNumberMin")?;
    let block_max = parse_opt_u64_val(opts_obj.get("blockNumberMax"), "blockNumberMax")?;
    let ts_min = parse_opt_u64_val(opts_obj.get("timestampMin"), "timestampMin")?;
    let ts_max = parse_opt_u64_val(opts_obj.get("timestampMax"), "timestampMax")?;
    let known_accounts: HashMap<Address, KnownAccountMatch> = match opts_obj.get("knownAccounts") {
        None | Some(Value::Null) => HashMap::new(),
        Some(v) => serde_json::from_value(v.clone())
            .map_err(|e| RpcErr::BadParams(format!("invalid knownAccounts: {e}")))?,
    };

    if let (Some(min), Some(max)) = (block_min, block_max)
        && min > max
    {
        return Err(RpcErr::ServerError(
            "BlockNumberMin cannot be greater than BlockNumberMax".into(),
        ));
    }
    if let (Some(min), Some(max)) = (ts_min, ts_max)
        && min > max
    {
        return Err(RpcErr::ServerError(
            "TimestampMin cannot be greater than TimestampMax".into(),
        ));
    }

    let mut total_entries = 0usize;
    for cond in known_accounts.values() {
        total_entries += match cond {
            KnownAccountMatch::StorageRoot(_) => 1,
            KnownAccountMatch::StorageSlots(slots) => slots.len(),
        };
    }
    if total_entries > MAX_CONDITIONAL_KNOWN_ACCOUNT_ENTRIES {
        return Err(RpcErr::ServerError("knownAccounts too large".into()));
    }

    let store_clone = bsc_ctx.store.clone();
    tokio::task::spawn_blocking(move || {
        let head = store_clone
            .try_get_latest_block_header()
            .map_err(|e| RpcErr::Internal(e.to_string()))?;

        if let Some(min) = block_min
            && head.number < min
        {
            return Err(RpcErr::ServerError("BlockNumberMin condition not met".into()));
        }
        if let Some(max) = block_max
            && head.number > max
        {
            return Err(RpcErr::ServerError("BlockNumberMax condition not met".into()));
        }
        if let Some(min) = ts_min
            && head.timestamp < min
        {
            return Err(RpcErr::ServerError("TimestampMin condition not met".into()));
        }
        if let Some(max) = ts_max
            && head.timestamp > max
        {
            return Err(RpcErr::ServerError("TimestampMax condition not met".into()));
        }

        if known_accounts.is_empty() {
            return Ok(());
        }

        let view = store_clone
            .state_view(head.state_root)
            .map_err(|e| RpcErr::ServerError(format!("missing head state view: {e}")))?
            .ok_or_else(|| RpcErr::ServerError("head state unavailable".into()))?;

        for (addr, cond) in known_accounts {
            let acc_state = view
                .account_state(addr)
                .map_err(|e| RpcErr::Internal(e.to_string()))?;
            match cond {
                KnownAccountMatch::StorageRoot(expected) => {
                    let actual = acc_state.map(|s| s.storage_root).unwrap_or_else(H256::zero);
                    if actual != expected {
                        return Err(RpcErr::ServerError(
                            "storage root hash condition not met".into(),
                        ));
                    }
                }
                KnownAccountMatch::StorageSlots(slots) => {
                    if slots.is_empty() {
                        continue;
                    }
                    let storage_root = acc_state.map(|s| s.storage_root).unwrap_or_else(H256::zero);
                    for (slot, expected) in slots {
                        let stored = if storage_root.is_zero() {
                            U256::zero()
                        } else {
                            view.storage_at(addr, slot)
                                .map_err(|e| RpcErr::Internal(e.to_string()))?
                                .unwrap_or(U256::zero())
                        };
                        let actual = H256::from(stored.to_big_endian());
                        if actual != expected {
                            return Err(RpcErr::ServerError(
                                "storage slot value condition not met".into(),
                            ));
                        }
                    }
                }
            }
        }
        Ok(())
    })
    .await
    .map_err(|e| RpcErr::Internal(format!("conditional check task failed: {e}")))??;

    let send_req = make_builtin_req("eth_sendRawTransaction", vec![json!(raw_tx_hex)]);
    dispatch_builtin_request_value(&send_req, api_ctx).await
}

/// Parses a bounded array of fixed-length hex byte strings, rejecting oversized arrays BEFORE
/// hex-decoding any element.
fn parse_bounded_fixed_hex_array(
    val: Option<&Value>,
    field: &str,
    max_items: usize,
    expected_len: usize,
    singular: &str,
    too_many_server_err: Option<&str>,
) -> Result<Option<Vec<Bytes>>, RpcErr> {
    let Some(v) = val.filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let arr = v
        .as_array()
        .ok_or_else(|| RpcErr::BadParams(format!("{field} must be an array")))?;
    if arr.len() > max_items {
        if let Some(msg) = too_many_server_err {
            return Err(RpcErr::ServerError(msg.replace("{n}", &arr.len().to_string())));
        }
        return Err(RpcErr::ServerError(format!(
            "{field} length does not match blobs length"
        )));
    }
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| RpcErr::BadParams(format!("{singular} entry must be hex string")))?;
        let bytes = parse_hex_bytes_str(s, field)?;
        if bytes.len() != expected_len {
            return Err(RpcErr::BadParams(format!(
                "invalid {singular} byte length {} (expected {expected_len})",
                bytes.len()
            )));
        }
        out.push(bytes);
    }
    Ok(Some(out))
}

/// `eth_fillTransaction(txArgs)`.
pub async fn handle_fill_transaction(
    req: &RpcRequest,
    api_ctx: &RpcApiContext,
    bsc_ctx: &BscNodeContext,
    gpo: &BscGasPriceOracle,
    kzg_semaphore: &std::sync::Arc<tokio::sync::Semaphore>,
) -> Result<Value, RpcErr> {
    let params = req
        .params
        .as_deref()
        .ok_or_else(|| RpcErr::BadParams("missing transaction arguments".into()))?;
    if params.len() != 1 {
        return Err(RpcErr::BadParams(format!(
            "Expected 1 param and {} were provided",
            params.len()
        )));
    }
    let args_val: Value = serde_json::from_str(params[0].get())
        .map_err(|e| RpcErr::BadParams(format!("invalid transaction args: {e}")))?;
    let Some(obj) = args_val.as_object() else {
        return Err(RpcErr::BadParams("transaction args must be an object".into()));
    };

    let from: Address = match obj.get("from").filter(|v| !v.is_null()) {
        Some(v) => serde_json::from_value(v.clone())
            .map_err(|e| RpcErr::BadParams(format!("invalid from: {e}")))?,
        None => Address::zero(),
    };
    let to: Option<Address> = match obj.get("to").filter(|v| !v.is_null()) {
        Some(v) => Some(
            serde_json::from_value(v.clone())
                .map_err(|e| RpcErr::BadParams(format!("invalid to: {e}")))?,
        ),
        None => None,
    };

    let data_bytes = match obj.get("data").filter(|v| !v.is_null()) {
        Some(v) => Some(parse_hex_bytes_str(
            v.as_str()
                .ok_or_else(|| RpcErr::BadParams("data must be hex string".into()))?,
            "data",
        )?),
        None => None,
    };
    let input_bytes = match obj.get("input").filter(|v| !v.is_null()) {
        Some(v) => Some(parse_hex_bytes_str(
            v.as_str()
                .ok_or_else(|| RpcErr::BadParams("input must be hex string".into()))?,
            "input",
        )?),
        None => None,
    };
    if let (Some(d), Some(i)) = (&data_bytes, &input_bytes)
        && d != i
    {
        return Err(RpcErr::ServerError(
            r#"both "data" and "input" are set and not equal. Please use "input" to pass transaction call data"#.into(),
        ));
    }
    let calldata = input_bytes.or(data_bytes).unwrap_or_default();

    let gas_price = parse_opt_u256_val(obj.get("gasPrice"), "gasPrice")?;
    let mut max_fee_per_gas = parse_opt_u256_val(obj.get("maxFeePerGas"), "maxFeePerGas")?;
    let mut max_priority_fee_per_gas =
        parse_opt_u256_val(obj.get("maxPriorityFeePerGas"), "maxPriorityFeePerGas")?;
    let mut blob_fee_cap = parse_opt_u256_val(obj.get("maxFeePerBlobGas"), "maxFeePerBlobGas")?;
    let mut blob_hashes: Option<Vec<H256>> =
        match obj.get("blobVersionedHashes").filter(|v| !v.is_null()) {
            Some(v) => Some(
                serde_json::from_value(v.clone())
                    .map_err(|e| RpcErr::BadParams(format!("invalid blobVersionedHashes: {e}")))?,
            ),
            None => None,
        };
    let blobs_input = parse_bounded_fixed_hex_array(
        obj.get("blobs"),
        "blobs",
        MAX_BLOBS_PER_TX,
        BYTES_PER_BLOB,
        "blob",
        Some(&format!(
            "too many blobs in transaction (have={{n}}, max={MAX_BLOBS_PER_TX})"
        )),
    )?;
    let commitments_input = parse_bounded_fixed_hex_array(
        obj.get("commitments"),
        "commitments",
        MAX_BLOBS_PER_TX,
        BYTES_PER_COMMITMENT,
        "commitment",
        None,
    )?;
    let proofs_input = parse_bounded_fixed_hex_array(
        obj.get("proofs"),
        "proofs",
        MAX_BLOBS_PER_TX,
        BYTES_PER_PROOF,
        "proof",
        None,
    )?;
    let value = parse_opt_u256_val(obj.get("value"), "value")?.unwrap_or_default();

    let mut derived_sidecar: Option<(Vec<Bytes>, Vec<Bytes>, Vec<Bytes>)> = None;
    if let Some(blobs) = blobs_input {
        if blobs.is_empty() {
            return Err(RpcErr::ServerError(
                "need at least 1 blob for a blob transaction".into(),
            ));
        }
        if to.is_none() {
            return Err(RpcErr::ServerError(
                r#"missing "to" in blob transaction"#.into(),
            ));
        }
        if commitments_input.is_some() != proofs_input.is_some() {
            return Err(RpcErr::ServerError(
                "must provide both commitments and proofs or neither".into(),
            ));
        }
        if let Some(ref user_c) = commitments_input
            && user_c.len() != blobs.len()
        {
            return Err(RpcErr::ServerError(
                "commitments length does not match blobs length".into(),
            ));
        }
        if let Some(ref user_p) = proofs_input
            && user_p.len() != blobs.len()
        {
            return Err(RpcErr::ServerError(
                "proofs length does not match blobs length".into(),
            ));
        }
        let permit = match tokio::time::timeout(
            Duration::from_secs(5),
            kzg_semaphore.clone().acquire_owned(),
        )
        .await
        {
            Ok(Ok(p)) => p,
            Ok(Err(_)) => return Err(RpcErr::Internal("KZG queue closed".into())),
            Err(_) => {
                return Err(RpcErr::ServerError(
                    "too many concurrent KZG requests".into(),
                ));
            }
        };
        type KzgDerivedSidecar = (Vec<Bytes>, Vec<Bytes>, Vec<Bytes>, Vec<H256>);
        let (blobs, commitments, proofs, derived_hashes) = tokio::task::spawn_blocking(
            move || -> Result<KzgDerivedSidecar, RpcErr> {
                let _permit = permit;
                let mut commitments = Vec::with_capacity(blobs.len());
                let mut proofs = Vec::with_capacity(blobs.len());
                let mut derived_hashes = Vec::with_capacity(blobs.len());
                for (i, b) in blobs.iter().enumerate() {
                    let blob_arr: Box<[u8; BYTES_PER_BLOB]> = b
                        .as_ref()
                        .try_into()
                        .map_err(|_| RpcErr::BadParams("invalid blob length".into()))
                        .map(Box::new)?;
                    let (comm_bytes, proof_bytes) = if let (Some(uc), Some(up)) =
                        (commitments_input.as_ref(), proofs_input.as_ref())
                    {
                        let c_arr: [u8; BYTES_PER_COMMITMENT] = uc[i]
                            .as_ref()
                            .try_into()
                            .map_err(|_| RpcErr::BadParams("invalid commitment length".into()))?;
                        let p_arr: [u8; BYTES_PER_PROOF] = up[i]
                            .as_ref()
                            .try_into()
                            .map_err(|_| RpcErr::BadParams("invalid proof length".into()))?;
                        verify_blob_kzg_proof(*blob_arr, c_arr, p_arr).map_err(|e| {
                            RpcErr::ServerError(format!("invalid blob {i} KZG proof: {e:?}"))
                        })?;
                        (uc[i].clone(), up[i].clone())
                    } else {
                        let (c_arr, p_arr) =
                            blob_to_kzg_commitment_and_proof(&blob_arr).map_err(|e| {
                                RpcErr::ServerError(format!("failed to compute KZG proof: {e:?}"))
                            })?;
                        (Bytes::copy_from_slice(&c_arr), Bytes::copy_from_slice(&p_arr))
                    };
                    derived_hashes.push(kzg_commitment_to_versioned_hash(&comm_bytes));
                    commitments.push(comm_bytes);
                    proofs.push(proof_bytes);
                }
                Ok((blobs, commitments, proofs, derived_hashes))
            },
        )
        .await
        .map_err(|e| RpcErr::Internal(format!("KZG task join error: {e}")))??;
        if let Some(ref existing) = blob_hashes
            && existing != &derived_hashes
        {
            return Err(RpcErr::ServerError(
                "blobVersionedHashes do not match commitments derived from blobs".into(),
            ));
        }
        blob_hashes = Some(derived_hashes);
        derived_sidecar = Some((blobs, commitments, proofs));
    }

    if gas_price.is_some() && (max_fee_per_gas.is_some() || max_priority_fee_per_gas.is_some()) {
        return Err(RpcErr::ServerError(
            "both gasPrice and (maxFeePerGas or maxPriorityFeePerGas) specified".into(),
        ));
    }
    if blob_fee_cap == Some(U256::zero()) {
        return Err(RpcErr::ServerError(
            "maxFeePerBlobGas, if specified, must be non-zero".into(),
        ));
    }
    if let Some(hashes) = &blob_hashes {
        if hashes.is_empty() {
            return Err(RpcErr::ServerError(
                "need at least 1 blob for a blob transaction".into(),
            ));
        }
        if hashes.len() > MAX_BLOBS_PER_TX {
            return Err(RpcErr::ServerError(format!(
                "too many blobs in transaction (have={}, max={MAX_BLOBS_PER_TX})",
                hashes.len()
            )));
        }
        if to.is_none() {
            return Err(RpcErr::ServerError(
                r#"missing "to" in blob transaction"#.into(),
            ));
        }
    }
    if to.is_none() && calldata.is_empty() {
        return Err(RpcErr::ServerError(
            "contract creation without any data provided".into(),
        ));
    }

    let head = bsc_ctx
        .store
        .try_get_latest_block_header()
        .map_err(|e| RpcErr::Internal(e.to_string()))?;

    if blob_hashes.is_some() && blob_fee_cap.is_none() {
        let base_blob_fee = bsc_ctx
            .chain_spec
            .blob_params_at(head.number, head.timestamp)
            .map(|p| calc_blob_fee(p, head.excess_blob_gas.unwrap_or(0)))
            .unwrap_or(1);
        blob_fee_cap = Some(U256::from(base_blob_fee.saturating_mul(2)));
    }

    if gas_price.is_none() {
        if max_priority_fee_per_gas.is_none() {
            let tip = gpo
                .suggest_tip_cap(bsc_ctx)
                .await
                .map_err(RpcErr::Internal)?;
            max_priority_fee_per_gas = Some(tip);
        }
        if max_fee_per_gas.is_none() {
            let tip = max_priority_fee_per_gas.unwrap_or_default();
            let base_fee = U256::from(head.base_fee_per_gas.unwrap_or(0));
            max_fee_per_gas = Some(tip.saturating_add(base_fee.saturating_mul(U256::from(2u64))));
        }
        if max_fee_per_gas.unwrap_or_default() < max_priority_fee_per_gas.unwrap_or_default() {
            return Err(RpcErr::ServerError(format!(
                "maxFeePerGas ({}) < maxPriorityFeePerGas ({})",
                max_fee_per_gas.unwrap_or_default(),
                max_priority_fee_per_gas.unwrap_or_default()
            )));
        }
    }

    let want_chain_id = U256::from(bsc_ctx.chain_spec.chain_id);
    if let Some(have_chain_id) = parse_opt_u256_val(obj.get("chainId"), "chainId")?
        && have_chain_id != want_chain_id
    {
        return Err(RpcErr::ServerError(format!(
            "chainId does not match node's (have={have_chain_id}, want={want_chain_id})"
        )));
    }

    let nonce = match parse_opt_u64_val(obj.get("nonce"), "nonce")? {
        Some(n) => n,
        None => {
            let nonce_req = make_builtin_req(
                "eth_getTransactionCount",
                vec![json!(format!("{from:#x}")), json!("pending")],
            );
            let n_val = dispatch_builtin_request_value(&nonce_req, api_ctx).await?;
            let n_str = n_val
                .as_str()
                .ok_or_else(|| RpcErr::Internal("invalid nonce response".into()))?;
            u64::from_str_radix(n_str.trim_start_matches("0x"), 16)
                .map_err(|e| RpcErr::Internal(e.to_string()))?
        }
    };

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct RpcAccessListEntry {
        address: Address,
        #[serde(default)]
        storage_keys: Vec<H256>,
    }

    let access_list: Vec<AccessListItem> = match obj.get("accessList").filter(|v| !v.is_null()) {
        Some(v) => {
            let entries: Vec<RpcAccessListEntry> = serde_json::from_value(v.clone())
                .map_err(|e| RpcErr::BadParams(format!("invalid accessList: {e}")))?;
            entries
                .into_iter()
                .map(|e| (e.address, e.storage_keys))
                .collect()
        }
        None => Vec::new(),
    };
    let access_list_json = Value::Array(
        access_list
            .iter()
            .map(|(addr, keys)| {
                json!({
                    "address": format!("{addr:#x}"),
                    "storageKeys": keys.iter().map(|k| format!("{k:#x}")).collect::<Vec<_>>(),
                })
            })
            .collect(),
    );
    let auth_list: Option<Vec<AuthorizationTuple>> =
        match obj.get("authorizationList").filter(|v| !v.is_null()) {
            Some(v) => Some(
                serde_json::from_value(v.clone())
                    .map_err(|e| RpcErr::BadParams(format!("invalid authorizationList: {e}")))?,
            ),
            None => None,
        };
    let auth_list_json = auth_list.as_ref().map(|al| {
        Value::Array(
            al.iter()
                .map(|a| {
                    json!({
                        "chainId": format!("{:#x}", a.chain_id),
                        "address": format!("{:#x}", a.address),
                        "nonce": format!("{:#x}", a.nonce),
                        "yParity": format!("{:#x}", a.y_parity),
                        "r": format!("{:#x}", a.r_signature),
                        "s": format!("{:#x}", a.s_signature),
                    })
                })
                .collect(),
        )
    });
    if auth_list.is_some() && to.is_none() {
        return Err(RpcErr::ServerError(
            "contract creation does not allow authorization list".into(),
        ));
    }

    let gas = match parse_opt_u64_val(obj.get("gas"), "gas")? {
        Some(g) => g,
        None => {
            let mut est_obj = Map::new();
            if obj.contains_key("from") && !obj["from"].is_null() {
                est_obj.insert("from".to_string(), json!(format!("{from:#x}")));
            }
            if let Some(t) = to {
                est_obj.insert("to".to_string(), json!(format!("{t:#x}")));
            }
            if let Some(gp) = gas_price {
                est_obj.insert("gasPrice".to_string(), json!(format!("{gp:#x}")));
            }
            if let Some(mf) = max_fee_per_gas {
                est_obj.insert("maxFeePerGas".to_string(), json!(format!("{mf:#x}")));
            }
            if let Some(mpf) = max_priority_fee_per_gas {
                est_obj.insert("maxPriorityFeePerGas".to_string(), json!(format!("{mpf:#x}")));
            }
            est_obj.insert("value".to_string(), json!(format!("{value:#x}")));
            if !calldata.is_empty() {
                est_obj.insert(
                    "data".to_string(),
                    json!(format!("0x{}", hex::encode(&calldata))),
                );
            }
            if !access_list.is_empty() {
                est_obj.insert("accessList".to_string(), access_list_json.clone());
            }
            if let Some(bf) = blob_fee_cap {
                est_obj.insert("maxFeePerBlobGas".to_string(), json!(format!("{bf:#x}")));
            }
            if let Some(bh) = &blob_hashes {
                est_obj.insert("blobVersionedHashes".to_string(), json!(bh));
            }
            if let Some(al_json) = &auth_list_json {
                est_obj.insert("authorizationList".to_string(), al_json.clone());
            }
            let est_req = make_builtin_req(
                "eth_estimateGas",
                vec![Value::Object(est_obj), json!("latest")],
            );
            let g_val = dispatch_builtin_request_value(&est_req, api_ctx).await?;
            let g_str = g_val
                .as_str()
                .ok_or_else(|| RpcErr::Internal("invalid estimateGas response".into()))?;
            u64::from_str_radix(g_str.trim_start_matches("0x"), 16)
                .map_err(|e| RpcErr::Internal(e.to_string()))?
        }
    };

    let tx_kind = match to {
        Some(a) => TxKind::Call(a),
        None => TxKind::Create,
    };
    let chain_id = bsc_ctx.chain_spec.chain_id;

    // Match `go-bsc` `ToTransaction(DynamicFeeTxType)` (`transaction_args.go:473-555`) and
    // `types.Transaction.MarshalJSON()` (`core/types/transaction_marshalling.go:53-170`).
    let is_london = head.base_fee_per_gas.is_some();
    let use_legacy = gas_price.is_some() || (!is_london && blob_hashes.is_none() && auth_list.is_none());
    let tx = if use_legacy {
        Transaction::LegacyTransaction(LegacyTransaction {
            nonce,
            gas_price: gas_price.or(max_fee_per_gas).unwrap_or_default(),
            gas,
            to: tx_kind,
            value,
            data: calldata.clone(),
            v: U256::zero(),
            r: U256::zero(),
            s: U256::zero(),
            ..Default::default()
        })
    } else if !access_list.is_empty() && blob_hashes.is_none() && auth_list.is_none() && max_fee_per_gas.is_none() {
        Transaction::EIP2930Transaction(EIP2930Transaction {
            chain_id,
            nonce,
            gas_price: gas_price.or(max_fee_per_gas).unwrap_or_default(),
            gas_limit: gas,
            to: tx_kind,
            value,
            data: calldata.clone(),
            access_list: access_list.clone(),
            signature_y_parity: U256::zero(),
            signature_r: U256::zero(),
            signature_s: U256::zero(),
            ..Default::default()
        })
    } else if let Some(al) = auth_list.clone() {
        let dest = to.ok_or_else(|| RpcErr::ServerError("missing \"to\" in EIP-7702 tx".into()))?;
        Transaction::EIP7702Transaction(EIP7702Transaction {
            chain_id,
            nonce,
            max_priority_fee_per_gas: max_priority_fee_per_gas.unwrap_or_default(),
            max_fee_per_gas: max_fee_per_gas.unwrap_or_default(),
            gas_limit: gas,
            to: dest,
            value,
            data: calldata.clone(),
            access_list: access_list.clone(),
            authorization_list: al,
            signature_y_parity: U256::zero(),
            signature_r: U256::zero(),
            signature_s: U256::zero(),
            ..Default::default()
        })
    } else if let Some(hashes) = blob_hashes.clone() {
        let dest = to.ok_or_else(|| RpcErr::ServerError("missing \"to\" in blob tx".into()))?;
        Transaction::EIP4844Transaction(EIP4844Transaction {
            chain_id,
            nonce,
            max_priority_fee_per_gas: max_priority_fee_per_gas.unwrap_or_default(),
            max_fee_per_gas: max_fee_per_gas.unwrap_or_default(),
            gas,
            to: dest,
            value,
            data: calldata.clone(),
            access_list: access_list.clone(),
            max_fee_per_blob_gas: blob_fee_cap.unwrap_or_default(),
            blob_versioned_hashes: hashes,
            signature_y_parity: U256::zero(),
            signature_r: U256::zero(),
            signature_s: U256::zero(),
            ..Default::default()
        })
    } else {
        Transaction::EIP1559Transaction(EIP1559Transaction {
            chain_id,
            nonce,
            max_priority_fee_per_gas: max_priority_fee_per_gas.unwrap_or_default(),
            max_fee_per_gas: max_fee_per_gas.unwrap_or_default(),
            gas_limit: gas,
            to: tx_kind,
            value,
            data: calldata.clone(),
            access_list: access_list.clone(),
            signature_y_parity: U256::zero(),
            signature_r: U256::zero(),
            signature_s: U256::zero(),
            ..Default::default()
        })
    };

    let raw_bytes = if let (Transaction::EIP4844Transaction(blob_tx), Some((blobs, commitments, proofs))) =
        (&tx, &derived_sidecar)
    {
        let mut inner = Vec::new();
        ethrex_rlp::structs::Encoder::new(&mut inner)
            .encode_field(blob_tx)
            .encode_field(blobs)
            .encode_field(commitments)
            .encode_field(proofs)
            .finish();
        let mut framed = Vec::with_capacity(1 + inner.len());
        framed.push(0x03);
        framed.extend_from_slice(&inner);
        framed
    } else {
        tx.encode_canonical_to_vec()
    };
    let tx_hash = tx.hash(&NativeCrypto);
    let tx_type = tx.tx_type() as u8;

    let mut tx_obj = Map::new();
    tx_obj.insert("type".to_string(), json!(format!("{tx_type:#x}")));
    tx_obj.insert(
        "to".to_string(),
        match to {
            Some(a) => json!(format!("{a:#x}")),
            None => Value::Null,
        },
    );
    tx_obj.insert("nonce".to_string(), json!(format!("{nonce:#x}")));
    tx_obj.insert("gas".to_string(), json!(format!("{gas:#x}")));
    tx_obj.insert("value".to_string(), json!(format!("{value:#x}")));
    tx_obj.insert(
        "input".to_string(),
        json!(format!("0x{}", hex::encode(&calldata))),
    );
    tx_obj.insert("hash".to_string(), json!(format!("{tx_hash:#x}")));
    tx_obj.insert("v".to_string(), json!("0x0"));
    tx_obj.insert("r".to_string(), json!("0x0"));
    tx_obj.insert("s".to_string(), json!("0x0"));
    if tx_type == 0 || tx_type == 1 {
        tx_obj.insert(
            "gasPrice".to_string(),
            json!(format!("{:#x}", gas_price.or(max_fee_per_gas).unwrap_or_default())),
        );
    }
    if tx_type != 0 {
        tx_obj.insert("chainId".to_string(), json!(format!("{chain_id:#x}")));
        tx_obj.insert("accessList".to_string(), access_list_json);
        tx_obj.insert("yParity".to_string(), json!("0x0"));
    }
    if tx_type >= 2 {
        tx_obj.insert(
            "maxFeePerGas".to_string(),
            json!(format!("{:#x}", max_fee_per_gas.unwrap_or_default())),
        );
        tx_obj.insert(
            "maxPriorityFeePerGas".to_string(),
            json!(format!("{:#x}", max_priority_fee_per_gas.unwrap_or_default())),
        );
    }
    if tx_type == 3
        && let Some(hashes) = blob_hashes
    {
        tx_obj.insert("blobVersionedHashes".to_string(), json!(hashes));
        tx_obj.insert(
            "maxFeePerBlobGas".to_string(),
            json!(format!("{:#x}", blob_fee_cap.unwrap_or_default())),
        );
        if let Some((blobs, commitments, proofs)) = derived_sidecar {
            tx_obj.insert(
                "blobs".to_string(),
                json!(blobs.iter().map(|b| format!("0x{}", hex::encode(b))).collect::<Vec<_>>()),
            );
            tx_obj.insert(
                "commitments".to_string(),
                json!(commitments.iter().map(|c| format!("0x{}", hex::encode(c))).collect::<Vec<_>>()),
            );
            tx_obj.insert(
                "proofs".to_string(),
                json!(proofs.iter().map(|p| format!("0x{}", hex::encode(p))).collect::<Vec<_>>()),
            );
        }
    }
    if tx_type == 4
        && let Some(al_json) = auth_list_json
    {
        tx_obj.insert("authorizationList".to_string(), al_json);
    }

    Ok(json!({
        "raw": format!("0x{}", hex::encode(&raw_bytes)),
        "tx": Value::Object(tx_obj),
    }))
}
