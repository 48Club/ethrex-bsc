//! BSC polling filters (`eth_newVotesFilter`, `eth_newFinalizedHeaderFilter`) and WebSocket
//! subscriptions (`newVotes`, `newFinalizedHeaders`, `transactionReceipts`).

use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use ethereum_types::H256;
use ethrex_common::types::BlockHeader;
use ethrex_rpc::{RpcApiContext, RpcErr, dispatch_builtin_request_value, utils::RpcRequest};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::{broadcast, mpsc};
use tokio_util::sync::CancellationToken;

use crate::{
    consensus::parlia::{VoteEnvelope, util::calculate_millisecond_timestamp},
    evm::executor::resolve_or_backfill_total_difficulty,
    shared::{BscNodeContext, CanonicalBlockReceiptsEvent},
};

const FILTER_TTL: Duration = Duration::from_secs(300);
const FILTER_MAX_HASHES: usize = 4_096;
/// Matches `maxTxHashes = 200` in `go-bsc` `eth/filters/api.go`.
pub const MAX_TX_RECEIPT_SUBSCRIPTION_HASHES: usize = 200;
const TX_RECEIPT_GRACE_PERIOD: Duration = Duration::from_secs(12);

static NEXT_BSC_ID: AtomicU64 = AtomicU64::new(1);

fn next_bsc_filter_id() -> String {
    let n = NEXT_BSC_ID.fetch_add(1, Ordering::Relaxed);
    format!("0xb5c0000000000000{n:016x}")
}

fn next_bsc_sub_id() -> String {
    let n = NEXT_BSC_ID.fetch_add(1, Ordering::Relaxed);
    format!("0xb5c1000000000000{n:016x}")
}

struct BscFilterEntry {
    hashes: Arc<Mutex<Vec<H256>>>,
    last_polled: Instant,
    cancel: CancellationToken,
}

/// Manages BSC-specific polling filters (`eth_newVotesFilter`, `eth_newFinalizedHeaderFilter`).
#[derive(Default, Clone)]
pub struct BscFilterRegistry {
    filters: Arc<Mutex<HashMap<String, BscFilterEntry>>>,
}

impl std::fmt::Debug for BscFilterRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BscFilterRegistry")
            .field("active_filters", &self.filters.lock().unwrap().len())
            .finish()
    }
}

impl BscFilterRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    fn prune_expired_locked(map: &mut HashMap<String, BscFilterEntry>) {
        let now = Instant::now();
        map.retain(|_, entry| {
            if now.duration_since(entry.last_polled) > FILTER_TTL {
                entry.cancel.cancel();
                false
            } else {
                true
            }
        });
    }

    pub fn new_votes_filter(&self, mut rx: broadcast::Receiver<VoteEnvelope>) -> String {
        let id = next_bsc_filter_id();
        let hashes = Arc::new(Mutex::new(Vec::new()));
        let cancel = CancellationToken::new();

        let task_hashes = hashes.clone();
        let task_cancel = cancel.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = task_cancel.cancelled() => break,
                    res = rx.recv() => match res {
                        Ok(vote) => {
                            let h = vote.hash();
                            let mut g = task_hashes.lock().unwrap();
                            if g.len() < FILTER_MAX_HASHES {
                                g.push(h);
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        });

        let mut map = self.filters.lock().unwrap();
        Self::prune_expired_locked(&mut map);
        map.insert(
            id.clone(),
            BscFilterEntry {
                hashes,
                last_polled: Instant::now(),
                cancel,
            },
        );
        id
    }

    pub fn new_finalized_header_filter(
        &self,
        mut rx: broadcast::Receiver<BlockHeader>,
    ) -> String {
        let id = next_bsc_filter_id();
        let hashes = Arc::new(Mutex::new(Vec::new()));
        let cancel = CancellationToken::new();

        let task_hashes = hashes.clone();
        let task_cancel = cancel.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = task_cancel.cancelled() => break,
                    res = rx.recv() => match res {
                        Ok(hdr) => {
                            let h = hdr.hash();
                            let mut g = task_hashes.lock().unwrap();
                            if g.len() < FILTER_MAX_HASHES {
                                g.push(h);
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        });

        let mut map = self.filters.lock().unwrap();
        Self::prune_expired_locked(&mut map);
        map.insert(
            id.clone(),
            BscFilterEntry {
                hashes,
                last_polled: Instant::now(),
                cancel,
            },
        );
        id
    }

    /// Returns `Some(Ok(changes))` if `id` is owned by this registry, or `None` to fall through.
    pub fn get_filter_changes(&self, id: &str) -> Option<Vec<H256>> {
        let mut map = self.filters.lock().unwrap();
        Self::prune_expired_locked(&mut map);
        let entry = map.get_mut(id)?;
        entry.last_polled = Instant::now();
        let mut g = entry.hashes.lock().unwrap();
        Some(std::mem::take(&mut *g))
    }

    /// Returns `true` if `id` was owned and uninstalled, or `false` to fall through.
    pub fn uninstall_filter(&self, id: &str) -> bool {
        let mut map = self.filters.lock().unwrap();
        Self::prune_expired_locked(&mut map);
        if let Some(entry) = map.remove(id) {
            entry.cancel.cancel();
            true
        } else {
            false
        }
    }
}

/// Manages active custom WebSocket subscriptions (`newVotes`, `newFinalizedHeaders`, `transactionReceipts`).
#[derive(Debug, Default, Clone)]
pub struct BscWsSubscriptionRegistry {
    subs: Arc<Mutex<HashMap<String, CancellationToken>>>,
}

impl BscWsSubscriptionRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, id: String, cancel: CancellationToken) {
        self.subs.lock().unwrap().insert(id, cancel);
    }

    pub fn unsubscribe(&self, id: &str) -> bool {
        if let Some(cancel) = self.subs.lock().unwrap().remove(id) {
            cancel.cancel();
            true
        } else {
            false
        }
    }
}

/// Formats a `VoteEnvelope` matching `go-bsc` `encoding/json` output for `eth_subscribe("newVotes")`.
pub fn format_vote_envelope_json(vote: &VoteEnvelope) -> Value {
    let vote_addr: Vec<u8> = vote.vote_address.as_slice().to_vec();
    let sig: Vec<u8> = vote.signature.as_slice().to_vec();
    json!({
        "VoteAddress": vote_addr,
        "Signature": sig,
        "Data": {
            "SourceNumber": vote.data.source_number,
            "SourceHash": format!("{:#x}", vote.data.source_hash),
            "TargetNumber": vote.data.target_number,
            "TargetHash": format!("{:#x}", vote.data.target_hash),
        }
    })
}

fn format_ws_notification(sub_id: &str, result: &Value) -> String {
    serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "method": "eth_subscription",
        "params": {
            "subscription": sub_id,
            "result": result,
        }
    }))
    .unwrap_or_default()
}

/// Formats a finalized `BlockHeader` using the built-in RPC header schema enriched with BSC
/// `milliTimestamp` and `totalDifficulty`.
async fn format_finalized_header_json(
    header: &BlockHeader,
    api_ctx: &RpcApiContext,
    bsc_ctx: &BscNodeContext,
) -> Value {
    let block_hash = header.hash();
    let hash_hex = format!("{block_hash:#x}");
    let req = RpcRequest {
        id: ethrex_rpc::utils::RpcRequestId::Number(0),
        jsonrpc: "2.0".to_string(),
        method: "eth_getHeaderByHash".to_string(),
        params: Some(vec![
            serde_json::value::RawValue::from_string(format!("\"{hash_hex}\"")).unwrap(),
        ]),
    };
    if let Ok(Value::Object(mut map)) = dispatch_builtin_request_value(&req, api_ctx).await {
        let td = resolve_or_backfill_total_difficulty(&bsc_ctx.store, header, block_hash);
        let ms = calculate_millisecond_timestamp(header);
        map.insert("totalDifficulty".to_string(), json!(format!("{td:#x}")));
        map.insert("milliTimestamp".to_string(), json!(format!("{ms:#x}")));
        return Value::Object(map);
    }

    // Fallback when header is formatted outside stored canonical view.
    let td = resolve_or_backfill_total_difficulty(&bsc_ctx.store, header, block_hash);
    let ms = calculate_millisecond_timestamp(header);
    json!({
        "number": format!("{:#x}", header.number),
        "hash": hash_hex,
        "parentHash": format!("{:#x}", header.parent_hash),
        "miner": format!("{:#x}", header.coinbase),
        "stateRoot": format!("{:#x}", header.state_root),
        "transactionsRoot": format!("{:#x}", header.transactions_root),
        "receiptsRoot": format!("{:#x}", header.receipts_root),
        "difficulty": format!("{:#x}", header.difficulty),
        "totalDifficulty": format!("{td:#x}"),
        "gasLimit": format!("{:#x}", header.gas_limit),
        "gasUsed": format!("{:#x}", header.gas_used),
        "timestamp": format!("{:#x}", header.timestamp),
        "milliTimestamp": format!("{ms:#x}"),
        "extraData": format!("0x{}", hex::encode(&header.extra_data)),
    })
}

#[derive(Debug, Default, Deserialize)]
struct TransactionReceiptsFilter {
    #[serde(rename = "transactionHashes", default)]
    transaction_hashes: Vec<H256>,
}

/// Handles `eth_subscribe` for BSC extension types (`"newVotes"`, `"newFinalizedHeaders"`,
/// `"transactionReceipts"`). Returns `None` for any non-BSC subscription type.
pub async fn handle_bsc_subscribe(
    sub_type: &str,
    extra_params: &[Box<serde_json::value::RawValue>],
    api_ctx: &RpcApiContext,
    bsc_ctx: &BscNodeContext,
    ws_subs: &BscWsSubscriptionRegistry,
    out_tx: mpsc::Sender<String>,
) -> Option<Result<Value, RpcErr>> {
    match sub_type {
        "newVotes" => {
            if !extra_params.is_empty() {
                return Some(Err(RpcErr::BadParams(
                    "newVotes subscription takes no arguments".into(),
                )));
            }
            let id = next_bsc_sub_id();
            let cancel = CancellationToken::new();
            ws_subs.insert(id.clone(), cancel.clone());
            let mut rx = bsc_ctx.events.subscribe_votes();
            let task_id = id.clone();
            let registry = ws_subs.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        res = rx.recv() => match res {
                            Ok(vote) => {
                                let payload = format_vote_envelope_json(&vote);
                                if out_tx.send(format_ws_notification(&task_id, &payload)).await.is_err() {
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
                registry.unsubscribe(&task_id);
            });
            Some(Ok(Value::String(id)))
        }
        "newFinalizedHeaders" => {
            if !extra_params.is_empty() {
                return Some(Err(RpcErr::BadParams(
                    "newFinalizedHeaders subscription takes no arguments".into(),
                )));
            }
            let id = next_bsc_sub_id();
            let cancel = CancellationToken::new();
            ws_subs.insert(id.clone(), cancel.clone());
            let mut rx = bsc_ctx.events.subscribe_finalized_headers();
            let task_id = id.clone();
            let api_ctx = api_ctx.clone();
            let bsc_ctx = bsc_ctx.clone();
            let registry = ws_subs.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        res = rx.recv() => match res {
                            Ok(hdr) => {
                                let payload = format_finalized_header_json(&hdr, &api_ctx, &bsc_ctx).await;
                                if out_tx.send(format_ws_notification(&task_id, &payload)).await.is_err() {
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
                registry.unsubscribe(&task_id);
            });
            Some(Ok(Value::String(id)))
        }
        "transactionReceipts" => {
            if extra_params.len() > 1 {
                return Some(Err(RpcErr::BadParams(
                    "transactionReceipts subscription accepts at most 1 filter argument".into(),
                )));
            }
            let filter: TransactionReceiptsFilter = match extra_params.first() {
                None => TransactionReceiptsFilter::default(),
                Some(raw) if raw.get().trim() == "null" => TransactionReceiptsFilter::default(),
                Some(raw) => match serde_json::from_str(raw.get()) {
                    Ok(f) => f,
                    Err(e) => {
                        return Some(Err(RpcErr::BadParams(format!(
                            "invalid transactionReceipts filter: {e}"
                        ))));
                    }
                },
            };
            if filter.transaction_hashes.len() > MAX_TX_RECEIPT_SUBSCRIPTION_HASHES {
                return Some(Err(RpcErr::ServerError(format!(
                    "number of transaction hashes exceeds maximum allowed limit of {MAX_TX_RECEIPT_SUBSCRIPTION_HASHES}"
                ))));
            }

            let wanted: Option<HashSet<H256>> = (!filter.transaction_hashes.is_empty())
                .then(|| filter.transaction_hashes.into_iter().collect());

            let id = next_bsc_sub_id();
            let cancel = CancellationToken::new();
            ws_subs.insert(id.clone(), cancel.clone());
            let mut rx = bsc_ctx.events.subscribe_block_receipts();
            let task_id = id.clone();
            let api_ctx = api_ctx.clone();
            let registry = ws_subs.clone();
            tokio::spawn(async move {
                let mut pending = wanted.clone();
                let mut grace_deadline: Option<tokio::time::Instant> = None;

                loop {
                    let sleep_fut = async {
                        if let Some(dl) = grace_deadline {
                            tokio::time::sleep_until(dl).await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    };
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        _ = sleep_fut => break,
                        res = rx.recv() => match res {
                            Ok(ev) => {
                                let matched = collect_matching_receipts(&ev, wanted.as_ref(), &api_ctx).await;
                                if !matched.is_empty() {
                                    let payload = Value::Array(matched.clone());
                                    if out_tx.send(format_ws_notification(&task_id, &payload)).await.is_err() {
                                        break;
                                    }
                                    if let Some(rem) = &mut pending {
                                        for rec in &matched {
                                            if let Some(h_str) = rec.get("transactionHash").and_then(|v| v.as_str())
                                                && let Ok(h) = h_str.parse::<H256>()
                                            {
                                                rem.remove(&h);
                                            }
                                        }
                                        if rem.is_empty() && grace_deadline.is_none() {
                                            grace_deadline = Some(tokio::time::Instant::now() + TX_RECEIPT_GRACE_PERIOD);
                                        }
                                    }
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
                registry.unsubscribe(&task_id);
            });
            Some(Ok(Value::String(id)))
        }
        _ => None,
    }
}

async fn collect_matching_receipts(
    ev: &Arc<CanonicalBlockReceiptsEvent>,
    wanted: Option<&HashSet<H256>>,
    api_ctx: &RpcApiContext,
) -> Vec<Value> {
    let matched_hashes: Vec<H256> = match wanted {
        None => ev.tx_hashes.clone(),
        Some(set) => ev
            .tx_hashes
            .iter()
            .copied()
            .filter(|h| set.contains(h))
            .collect(),
    };
    if matched_hashes.is_empty() {
        return Vec::new();
    }

    let hash_hex = format!("{:#x}", ev.block_hash);
    let req = RpcRequest {
        id: ethrex_rpc::utils::RpcRequestId::Number(0),
        jsonrpc: "2.0".to_string(),
        method: "eth_getBlockReceipts".to_string(),
        params: Some(vec![
            serde_json::value::RawValue::from_string(format!("\"{hash_hex}\"")).unwrap(),
        ]),
    };
    let Ok(Value::Array(all_receipts)) = dispatch_builtin_request_value(&req, api_ctx).await else {
        return Vec::new();
    };
    match wanted {
        None => all_receipts,
        Some(set) => all_receipts
            .into_iter()
            .filter(|r| {
                r.get("transactionHash")
                    .and_then(|v| v.as_str())
                    .and_then(|s| s.parse::<H256>().ok())
                    .is_some_and(|h| set.contains(&h))
            })
            .collect(),
    }
}
