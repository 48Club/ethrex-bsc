//! Additional `go-bsc v1.8.3` `eth_*` RPC handlers aligned with `internal/ethapi/api.go`
//! and `eth/filters/api.go`.

use std::{
    collections::{BTreeMap, HashMap},
    str::FromStr,
    time::{Duration, Instant},
};

use ethereum_types::{Address, BigEndianHash, H256};
use ethrex_common::types::BlockHeader;
use ethrex_rpc::{
    RpcApiContext, RpcErr, dispatch_builtin_request_value,
    types::block_identifier::{BlockIdentifier, BlockIdentifierOrHash, BlockTag},
    utils::RpcRequest,
};
use parking_lot::Mutex;
use serde::Deserialize;
use serde_json::{Value, json, value::RawValue};

use crate::shared::BscNodeContext;

use super::parlia::resolve_block_param_hash;

const FILTER_TTL: Duration = Duration::from_secs(300);

/// Lightweight in-memory filter registry for BSC-specific `eth_newFinalizedHeaderFilter`
/// and `eth_newVotesFilter` with 5-minute idle TTL eviction.
#[derive(Debug, Default)]
pub struct BscFilterRegistry {
    next_id: Mutex<u64>,
    finalized: Mutex<HashMap<String, (tokio::sync::broadcast::Receiver<BlockHeader>, Instant)>>,
    votes: Mutex<
        HashMap<
            String,
            (
                tokio::sync::broadcast::Receiver<crate::consensus::parlia::VoteEnvelope>,
                Instant,
            ),
        >,
    >,
}

impl BscFilterRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    fn alloc_id(&self) -> String {
        let mut g = self.next_id.lock();
        *g += 1;
        // Prefix distinct from ethrex's built-in filter IDs (`0xb5c...` -> valid hex).
        format!("0xb5c{:x}", *g)
    }

    fn prune_expired(&self) {
        let now = Instant::now();
        self.finalized
            .lock()
            .retain(|_, (_, last)| now.duration_since(*last) < FILTER_TTL);
        self.votes
            .lock()
            .retain(|_, (_, last)| now.duration_since(*last) < FILTER_TTL);
    }

    pub fn new_finalized_filter(&self, ctx: &BscNodeContext) -> String {
        self.prune_expired();
        let id = self.alloc_id();
        self.finalized.lock().insert(
            id.clone(),
            (ctx.events.finalized_headers.subscribe(), Instant::now()),
        );
        id
    }

    pub fn new_votes_filter(&self, ctx: &BscNodeContext) -> String {
        self.prune_expired();
        let id = self.alloc_id();
        self.votes.lock().insert(
            id.clone(),
            (ctx.vote_pool.subscribe_new_votes(), Instant::now()),
        );
        id
    }

    pub fn handles_filter(&self, id: &str) -> bool {
        self.finalized.lock().contains_key(id) || self.votes.lock().contains_key(id)
    }

    pub fn poll_changes(&self, id: &str) -> Option<Value> {
        self.prune_expired();
        if let Some((rx, last)) = self.finalized.lock().get_mut(id) {
            *last = Instant::now();
            let mut out = Vec::new();
            while let Ok(hdr) = rx.try_recv() {
                out.push(json!(format!("{:#x}", hdr.hash())));
            }
            return Some(Value::Array(out));
        }
        if let Some((rx, last)) = self.votes.lock().get_mut(id) {
            *last = Instant::now();
            let mut out = Vec::new();
            while let Ok(vote) = rx.try_recv() {
                out.push(vote.to_go_bsc_json());
            }
            return Some(Value::Array(out));
        }
        None
    }

    pub fn uninstall(&self, id: &str) -> bool {
        self.finalized.lock().remove(id).is_some() || self.votes.lock().remove(id).is_some()
    }
}

/// Handles `eth_getBlockMevInfo(blockNrOrHash)`.
pub fn handle_get_block_mev_info(
    req: &RpcRequest,
    bsc_ctx: &BscNodeContext,
) -> Result<Value, RpcErr> {
    let hash = resolve_block_param_hash(req, 0, bsc_ctx)?;
    let Some(header) = bsc_ctx
        .store
        .get_block_header_by_hash(hash)
        .map_err(|e| RpcErr::Internal(e.to_string()))?
    else {
        return Err(RpcErr::ServerError("block not found".to_string()));
    };
    let mut obj = serde_json::Map::new();
    obj.insert("blockNumber".to_string(), json!(format!("0x{:x}", header.number)));
    obj.insert("blockHash".to_string(), json!(format!("{hash:#x}")));
    obj.insert("miner".to_string(), json!(format!("{:#x}", header.coinbase)));
    if let Some(req_hash) = header.requests_hash {
        let leading_zero = req_hash.0[..11].iter().all(|&b| b == 0);
        let version = req_hash.0[11];
        let builder = Address::from_slice(&req_hash.0[12..32]);
        if leading_zero && !builder.is_zero() && (version == 1 || version == 2) {
            obj.insert(
                "version".to_string(),
                json!(if version == 1 { "v1" } else { "v2" }),
            );
            obj.insert("builder".to_string(), json!(format!("{builder:#x}")));
        }
    }
    Ok(Value::Object(obj))
}

/// Validates and handles `eth_getBlobSidecars(blockNrOrHash, [fullBlob])`.
/// Returns `null` when valid and no sidecars are stored (matching `go-bsc v1.8.3`).
pub fn handle_get_blob_sidecars(req: &RpcRequest) -> Result<Value, RpcErr> {
    let params = req.params.as_deref().unwrap_or(&[]);
    if params.is_empty() || params.len() > 2 {
        return Err(RpcErr::InvalidParams(
            "expected 1 or 2 arguments".to_string(),
        ));
    }
    BlockIdentifierOrHash::parse_param(&params[0], 0)?;
    if let Some(full_blob) = params.get(1)
        && full_blob.get() != "null"
    {
        serde_json::from_str::<bool>(full_blob.get())
            .map_err(|e| RpcErr::InvalidParams(format!("invalid argument 1: {e}")))?;
    }
    Ok(Value::Null)
}

/// Validates and handles `eth_getBlobSidecarByTxHash(txHash, [fullBlob])`.
/// Returns `null` when valid and no sidecars are stored (matching `go-bsc v1.8.3`).
pub fn handle_get_blob_sidecar_by_tx_hash(req: &RpcRequest) -> Result<Value, RpcErr> {
    let params = req.params.as_deref().unwrap_or(&[]);
    if params.is_empty() || params.len() > 2 {
        return Err(RpcErr::InvalidParams(
            "expected 1 or 2 arguments".to_string(),
        ));
    }
    serde_json::from_str::<H256>(params[0].get())
        .map_err(|e| RpcErr::InvalidParams(format!("invalid argument 0: {e}")))?;
    if let Some(full_blob) = params.get(1)
        && full_blob.get() != "null"
    {
        serde_json::from_str::<bool>(full_blob.get())
            .map_err(|e| RpcErr::InvalidParams(format!("invalid argument 1: {e}")))?;
    }
    Ok(Value::Null)
}

/// Handles `eth_getTransactionsByBlockNumber(blockNr)` aligned with `go-bsc v1.8.3`
/// (`internal/ethapi/api.go:1999-2004`). Returns `null` when block does not exist.
pub async fn handle_get_transactions_by_block_number(
    req: &RpcRequest,
    api_ctx: &RpcApiContext,
) -> Result<Value, RpcErr> {
    let params = req.params.as_deref().unwrap_or(&[]);
    if params.len() != 1 {
        return Err(RpcErr::InvalidParams("expected 1 argument".to_string()));
    }
    let val_param: Value = serde_json::from_str(params[0].get())
        .map_err(|e| RpcErr::InvalidParams(format!("invalid argument 0: {e}")))?;
    let _ = BlockIdentifier::parse(val_param, 0)?;

    let full_tx = RawValue::from_string("true".to_string()).unwrap();
    let sub_req = RpcRequest {
        id: req.id.clone(),
        jsonrpc: req.jsonrpc.clone(),
        method: "eth_getBlockByNumber".to_string(),
        params: Some(vec![params[0].clone(), full_tx]),
    };
    let val = dispatch_builtin_request_value(&sub_req, api_ctx).await?;
    if val.is_null() {
        return Ok(Value::Null);
    }
    Ok(val.get("transactions").cloned().unwrap_or(Value::Null))
}

/// Handles `eth_getTransactionReceiptsByBlockNumber(blockNr)` aligned with `go-bsc v1.8.3`
/// (`internal/ethapi/api.go:2101-2164`).
pub async fn handle_get_transaction_receipts_by_block_number(
    req: &RpcRequest,
    api_ctx: &RpcApiContext,
    bsc_ctx: &BscNodeContext,
) -> Result<Value, RpcErr> {
    let params = req.params.as_deref().unwrap_or(&[]);
    if params.len() != 1 {
        return Err(RpcErr::InvalidParams("expected 1 argument".to_string()));
    }
    let val_param: Value = serde_json::from_str(params[0].get())
        .map_err(|e| RpcErr::InvalidParams(format!("invalid argument 0: {e}")))?;
    let id = BlockIdentifier::parse(val_param, 0)?;
    let latest = bsc_ctx.store.get_latest_block_number().unwrap_or(0);
    let block_number = match id {
        BlockIdentifier::Tag(BlockTag::Earliest) => 0,
        BlockIdentifier::Tag(BlockTag::Latest | BlockTag::Pending) => latest,
        BlockIdentifier::Tag(BlockTag::Safe) => bsc_ctx
            .store
            .get_safe_block_number()
            .await
            .ok()
            .flatten()
            .unwrap_or(0),
        BlockIdentifier::Tag(BlockTag::Finalized) => bsc_ctx
            .store
            .get_finalized_block_number()
            .await
            .ok()
            .flatten()
            .unwrap_or(0),
        BlockIdentifier::Number(n) => n,
    };
    if bsc_ctx
        .store
        .get_canonical_block_hash_sync(block_number)
        .map_err(|e| RpcErr::Internal(e.to_string()))?
        .is_none()
    {
        return Err(RpcErr::ServerError(format!(
            "block {block_number} receipts not found"
        )));
    }
    let hex_num = RawValue::from_string(format!("\"0x{block_number:x}\"")).unwrap();
    let sub_req = RpcRequest {
        id: req.id.clone(),
        jsonrpc: req.jsonrpc.clone(),
        method: "eth_getBlockReceipts".to_string(),
        params: Some(vec![hex_num]),
    };
    let res = dispatch_builtin_request_value(&sub_req, api_ctx).await?;
    if res.is_null() {
        return Err(RpcErr::ServerError(format!(
            "block {block_number} receipts not found"
        )));
    }
    Ok(res)
}

/// Handles `eth_getTransactionDataAndReceipt(txHash)` aligned with `go-bsc v1.8.3`
/// (`internal/ethapi/api.go:2167-2213`).
pub async fn handle_get_transaction_data_and_receipt(
    req: &RpcRequest,
    api_ctx: &RpcApiContext,
) -> Result<Value, RpcErr> {
    let params = req.params.as_deref().unwrap_or(&[]);
    if params.len() != 1 {
        return Err(RpcErr::InvalidParams("expected 1 argument".to_string()));
    }
    serde_json::from_str::<H256>(params[0].get())
        .map_err(|e| RpcErr::InvalidParams(format!("invalid argument 0: {e}")))?;

    let tx_req = RpcRequest {
        id: req.id.clone(),
        jsonrpc: req.jsonrpc.clone(),
        method: "eth_getTransactionByHash".to_string(),
        params: req.params.clone(),
    };
    let tx_val = dispatch_builtin_request_value(&tx_req, api_ctx).await?;
    if tx_val.is_null() || tx_val.get("blockHash").is_none_or(Value::is_null) {
        return Ok(Value::Null);
    }
    let receipt_req = RpcRequest {
        id: req.id.clone(),
        jsonrpc: req.jsonrpc.clone(),
        method: "eth_getTransactionReceipt".to_string(),
        params: req.params.clone(),
    };
    let receipt_val = dispatch_builtin_request_value(&receipt_req, api_ctx).await?;
    if receipt_val.is_null() {
        return Ok(Value::Null);
    }
    let gas_price = tx_val
        .get("maxFeePerGas")
        .or_else(|| tx_val.get("gasPrice"))
        .cloned()
        .unwrap_or(Value::Null);
    let tx_data = json!({
        "blockHash": tx_val.get("blockHash").cloned().unwrap_or(Value::Null),
        "blockNumber": tx_val.get("blockNumber").cloned().unwrap_or(Value::Null),
        "from": tx_val.get("from").cloned().unwrap_or(Value::Null),
        "gas": tx_val.get("gas").cloned().unwrap_or(Value::Null),
        "gasPrice": gas_price,
        "hash": tx_val.get("hash").cloned().unwrap_or(Value::Null),
        "input": tx_val.get("input").cloned().unwrap_or(Value::Null),
        "nonce": tx_val.get("nonce").cloned().unwrap_or(Value::Null),
        "to": tx_val.get("to").cloned().unwrap_or(Value::Null),
        "transactionIndex": tx_val.get("transactionIndex").cloned().unwrap_or(Value::Null),
        "value": tx_val.get("value").cloned().unwrap_or(Value::Null),
        "v": tx_val.get("v").cloned().unwrap_or(Value::Null),
        "r": tx_val.get("r").cloned().unwrap_or(Value::Null),
        "s": tx_val.get("s").cloned().unwrap_or(Value::Null),
    });
    Ok(json!({
        "txData": tx_data,
        "receipt": receipt_val,
    }))
}

/// Handles `eth_sendRawTransactionSync(rawTx, [timeoutMs])` aligned with `go-bsc v1.8.3`.
pub async fn handle_send_raw_transaction_sync(
    req: &RpcRequest,
    api_ctx: &RpcApiContext,
    bsc_ctx: &BscNodeContext,
) -> Result<Value, RpcErr> {
    let params = req.params.as_deref().unwrap_or(&[]);
    let raw_tx = params
        .first()
        .cloned()
        .ok_or_else(|| RpcErr::BadParams("missing raw transaction parameter".to_string()))?;
    let timeout_ms: Option<u64> = match params.get(1) {
        Some(v) if v.get() != "null" => serde_json::from_str(v.get())
            .map_err(|e| RpcErr::BadParams(format!("invalid timeoutMs: {e}")))?,
        _ => None,
    };

    let mut receipts_rx = bsc_ctx.events.block_receipts.subscribe();
    let send_req = RpcRequest {
        id: req.id.clone(),
        jsonrpc: req.jsonrpc.clone(),
        method: "eth_sendRawTransaction".to_string(),
        params: Some(vec![raw_tx]),
    };
    let tx_hash_val = dispatch_builtin_request_value(&send_req, api_ctx).await?;
    let tx_hash_str = tx_hash_val
        .as_str()
        .ok_or_else(|| RpcErr::Internal("invalid tx hash from eth_sendRawTransaction".into()))?
        .to_string();
    let tx_hash = H256::from_str(tx_hash_str.trim_start_matches("0x"))
        .map_err(|e| RpcErr::Internal(format!("invalid tx hash: {e}")))?;

    let default_timeout = api_ctx.rpc_tx_sync_default_timeout;
    let max_timeout = api_ctx.rpc_tx_sync_max_timeout;
    let timeout = match timeout_ms {
        Some(ms) if ms > 0 => Duration::from_millis(ms).min(max_timeout),
        _ => default_timeout,
    };

    // Fast path: check if already mined.
    let receipt_req = RpcRequest {
        id: req.id.clone(),
        jsonrpc: req.jsonrpc.clone(),
        method: "eth_getTransactionReceipt".to_string(),
        params: Some(vec![
            RawValue::from_string(format!("\"{tx_hash_str}\"")).unwrap(),
        ]),
    };
    if let Ok(r) = dispatch_builtin_request_value(&receipt_req, api_ctx).await
        && !r.is_null()
    {
        return Ok(r);
    }

    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        match tokio::time::timeout_at(deadline, receipts_rx.recv()).await {
            Ok(Ok(items)) => {
                for (h, json_str) in items {
                    if h == tx_hash
                        && let Ok(val) = serde_json::from_str::<Value>(&json_str)
                    {
                        return Ok(val);
                    }
                }
            }
            Ok(Err(_)) | Err(_) => {
                return Err(RpcErr::MethodError {
                    code: 4,
                    message: format!(
                        "The transaction was added to the transaction pool but wasn't processed in {timeout:?}"
                    ),
                    data: Some(tx_hash_str),
                });
            }
        }
    }
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct TransactionOpts {
    #[serde(default)]
    known_accounts: BTreeMap<String, Value>,
    #[serde(default, with = "ethrex_common::serde_utils::u64::hex_or_dec_opt")]
    block_number_min: Option<u64>,
    #[serde(default, with = "ethrex_common::serde_utils::u64::hex_or_dec_opt")]
    block_number_max: Option<u64>,
    #[serde(default, with = "ethrex_common::serde_utils::u64::hex_or_dec_opt")]
    timestamp_min: Option<u64>,
    #[serde(default, with = "ethrex_common::serde_utils::u64::hex_or_dec_opt")]
    timestamp_max: Option<u64>,
}

const MAX_KNOWN_ACCOUNT_ENTRIES: usize = 1000;

/// Handles `eth_sendRawTransactionConditional(rawTx, opts)` aligned with `go-bsc v1.8.3`
/// (`core/types/transaction_options.go` & `internal/ethapi/transaction_opts_utils.go`).
pub async fn handle_send_raw_transaction_conditional(
    req: &RpcRequest,
    api_ctx: &RpcApiContext,
    bsc_ctx: &BscNodeContext,
) -> Result<Value, RpcErr> {
    let params = req.params.as_deref().unwrap_or(&[]);
    let raw_tx = params
        .first()
        .cloned()
        .ok_or_else(|| RpcErr::BadParams("missing raw transaction parameter".to_string()))?;
    let opts: TransactionOpts = match params.get(1) {
        Some(v) => serde_json::from_str(v.get())
            .map_err(|e| RpcErr::BadParams(format!("invalid TransactionOpts: {e}")))?,
        None => TransactionOpts::default(),
    };

    let head_num = bsc_ctx.store.get_latest_block_number().unwrap_or(0);
    let head_hdr = bsc_ctx
        .store
        .get_block_header(head_num)
        .map_err(|e| RpcErr::Internal(e.to_string()))?
        .ok_or_else(|| RpcErr::Internal("missing head header".into()))?;

    if let Some(min) = opts.block_number_min
        && head_num < min
    {
        return Err(RpcErr::ServerError(
            "BlockNumberMin condition not met".to_string(),
        ));
    }
    if let Some(max) = opts.block_number_max
        && head_num > max
    {
        return Err(RpcErr::ServerError(
            "BlockNumberMax condition not met".to_string(),
        ));
    }
    if let Some(min) = opts.timestamp_min
        && head_hdr.timestamp < min
    {
        return Err(RpcErr::ServerError(
            "TimestampMin condition not met".to_string(),
        ));
    }
    if let Some(max) = opts.timestamp_max
        && head_hdr.timestamp > max
    {
        return Err(RpcErr::ServerError(
            "TimestampMax condition not met".to_string(),
        ));
    }

    let mut entry_count: usize = 0;
    for expected in opts.known_accounts.values() {
        match expected {
            Value::String(_) => entry_count = entry_count.saturating_add(1),
            Value::Object(m) => entry_count = entry_count.saturating_add(m.len()),
            _ => {
                return Err(RpcErr::BadParams(
                    "knownAccounts entry must be a storage root hash string or slot map".to_string(),
                ));
            }
        }
    }
    if entry_count > MAX_KNOWN_ACCOUNT_ENTRIES {
        return Err(RpcErr::ServerError("knownAccounts too large".to_string()));
    }

    for (addr_str, expected) in &opts.known_accounts {
        let addr = Address::from_str(addr_str.trim().trim_start_matches("0x")).map_err(|e| {
            RpcErr::BadParams(format!("invalid knownAccounts address {addr_str}: {e}"))
        })?;
        match expected {
            Value::String(root_str) => {
                let want_root = H256::from_str(root_str.trim().trim_start_matches("0x")).map_err(
                    |e| RpcErr::BadParams(format!("invalid storage root {root_str}: {e}")),
                )?;
                let actual_root = bsc_ctx
                    .store
                    .get_account_state(head_num, addr)
                    .await
                    .map_err(|e| RpcErr::Internal(e.to_string()))?
                    .map(|a| a.storage_root)
                    .unwrap_or(*ethrex_common::constants::EMPTY_TRIE_HASH);
                if actual_root != want_root {
                    return Err(RpcErr::ServerError(
                        "storage root hash condition not met".to_string(),
                    ));
                }
            }
            Value::Object(slot_map) => {
                for (slot_str, want_val) in slot_map {
                    let slot = H256::from_str(slot_str.trim().trim_start_matches("0x"))
                        .map_err(|e| RpcErr::BadParams(format!("invalid slot {slot_str}: {e}")))?;
                    let want_str = want_val.as_str().unwrap_or_default();
                    let want = H256::from_str(want_str.trim().trim_start_matches("0x")).map_err(
                        |e| RpcErr::BadParams(format!("invalid storage value {want_str}: {e}")),
                    )?;
                    let actual = bsc_ctx
                        .store
                        .get_storage_at(head_num, addr, slot)
                        .map_err(|e| RpcErr::Internal(e.to_string()))?
                        .map(|v| H256::from_uint(&v))
                        .unwrap_or_default();
                    if actual != want {
                        return Err(RpcErr::ServerError(
                            "storage slot value condition not met".to_string(),
                        ));
                    }
                }
            }
            _ => unreachable!("validated above"),
        }
    }

    let send_req = RpcRequest {
        id: req.id.clone(),
        jsonrpc: req.jsonrpc.clone(),
        method: "eth_sendRawTransaction".to_string(),
        params: Some(vec![raw_tx]),
    };
    dispatch_builtin_request_value(&send_req, api_ctx).await
}
