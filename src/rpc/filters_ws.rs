//! BSC polling filters (`eth_newVotesFilter`, `eth_newFinalizedHeaderFilter`) and WebSocket
//! subscriptions (`newVotes`, `newFinalizedHeaders`, `transactionReceipts`).

use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use ethereum_types::H256;
use ethrex_common::types::BlockHeader;
use ethrex_rpc::{RpcApiContext, RpcErr, dispatch_builtin_request_value, utils::RpcRequest};
use parking_lot::Mutex;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::{broadcast, mpsc};
use tokio_util::sync::CancellationToken;

use crate::{
    consensus::parlia::VoteEnvelope,
    shared::{BscNodeContext, CanonicalBlockReceiptsEvent},
};

const FILTER_TTL: Duration = Duration::from_secs(300);
const FILTER_REAP_INTERVAL: Duration = Duration::from_secs(60);
const FILTER_MAX_HASHES: usize = 4_096;
/// Hard cap on concurrently active BSC polling filters.
pub const MAX_BSC_ACTIVE_FILTERS: usize = 1_024;
/// Hard cap on concurrently active BSC WebSocket subscriptions.
pub const MAX_BSC_WS_SUBSCRIPTIONS: usize = 4_096;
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

/// Returns `true` if `id` is a valid hex quantity strictly wider than `u64` (up to 128 bits),
/// which upstream `ethrex-rpc` would otherwise reject with a `u64` parse error instead of
/// `"filter not found"`.
pub fn is_wide_bsc_hex_filter_id(id: &str) -> bool {
    let Some(digits) = id.strip_prefix("0x").or_else(|| id.strip_prefix("0X")) else {
        return false;
    };
    if digits.len() <= 16 || digits.len() > 32 || digits.starts_with('0') {
        return false;
    }
    digits.bytes().all(|b| b.is_ascii_hexdigit())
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
            .field("active_filters", &self.filters.lock().len())
            .finish()
    }
}

impl BscFilterRegistry {
    pub fn new() -> Self {
        let reg = Self::default();
        let weak: Weak<Mutex<HashMap<String, BscFilterEntry>>> = Arc::downgrade(&reg.filters);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let mut ticker = tokio::time::interval(FILTER_REAP_INTERVAL);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                ticker.tick().await;
                loop {
                    ticker.tick().await;
                    let Some(arc) = weak.upgrade() else {
                        break;
                    };
                    let mut map = arc.lock();
                    Self::prune_expired_locked(&mut map);
                }
            });
        }
        reg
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

    pub fn new_votes_filter(&self, mut rx: broadcast::Receiver<VoteEnvelope>) -> Result<String, RpcErr> {
        {
            let mut map = self.filters.lock();
            Self::prune_expired_locked(&mut map);
            if map.len() >= MAX_BSC_ACTIVE_FILTERS {
                return Err(RpcErr::ServerError("max filter limit reached".into()));
            }
        }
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
                            let mut g = task_hashes.lock();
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

        self.filters.lock().insert(
            id.clone(),
            BscFilterEntry {
                hashes,
                last_polled: Instant::now(),
                cancel,
            },
        );
        Ok(id)
    }

    pub fn new_finalized_header_filter(
        &self,
        mut rx: broadcast::Receiver<BlockHeader>,
    ) -> Result<String, RpcErr> {
        {
            let mut map = self.filters.lock();
            Self::prune_expired_locked(&mut map);
            if map.len() >= MAX_BSC_ACTIVE_FILTERS {
                return Err(RpcErr::ServerError("max filter limit reached".into()));
            }
        }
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
                            let mut g = task_hashes.lock();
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

        self.filters.lock().insert(
            id.clone(),
            BscFilterEntry {
                hashes,
                last_polled: Instant::now(),
                cancel,
            },
        );
        Ok(id)
    }

    /// Returns `true` if `id` is currently owned by this registry (after pruning expired entries).
    pub fn contains(&self, id: &str) -> bool {
        let mut map = self.filters.lock();
        Self::prune_expired_locked(&mut map);
        map.contains_key(id)
    }

    /// Returns `Some(changes)` if `id` is owned by this registry, or `None` to fall through.
    pub fn get_filter_changes(&self, id: &str) -> Option<Vec<H256>> {
        let mut map = self.filters.lock();
        Self::prune_expired_locked(&mut map);
        let entry = map.get_mut(id)?;
        entry.last_polled = Instant::now();
        let mut g = entry.hashes.lock();
        Some(std::mem::take(&mut *g))
    }

    /// Returns `true` if `id` was owned and uninstalled, or `false` to fall through.
    pub fn uninstall_filter(&self, id: &str) -> bool {
        let mut map = self.filters.lock();
        Self::prune_expired_locked(&mut map);
        if let Some(entry) = map.remove(id) {
            entry.cancel.cancel();
            true
        } else {
            false
        }
    }
}

type WsSubMap = HashMap<String, (CancellationToken, mpsc::Sender<String>)>;

/// Manages active custom WebSocket subscriptions (`newVotes`, `newFinalizedHeaders`, `transactionReceipts`).
#[derive(Debug, Default, Clone)]
pub struct BscWsSubscriptionRegistry {
    subs: Arc<Mutex<WsSubMap>>,
}

impl BscWsSubscriptionRegistry {
    pub fn new() -> Self {
        let reg = Self::default();
        let weak = Arc::downgrade(&reg.subs);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let mut ticker = tokio::time::interval(FILTER_REAP_INTERVAL);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                ticker.tick().await;
                loop {
                    ticker.tick().await;
                    let Some(arc) = weak.upgrade() else {
                        break;
                    };
                    let mut map = arc.lock();
                    map.retain(|_, (cancel, tx)| {
                        if tx.is_closed() {
                            cancel.cancel();
                            false
                        } else {
                            true
                        }
                    });
                }
            });
        }
        reg
    }

    pub fn try_insert(
        &self,
        id: String,
        cancel: CancellationToken,
        tx: mpsc::Sender<String>,
    ) -> Result<(), RpcErr> {
        let mut map = self.subs.lock();
        map.retain(|_, (c, t)| {
            if t.is_closed() {
                c.cancel();
                false
            } else {
                true
            }
        });
        if map.len() >= MAX_BSC_WS_SUBSCRIPTIONS {
            return Err(RpcErr::ServerError("max subscription limit reached".into()));
        }
        map.insert(id, (cancel, tx));
        Ok(())
    }

    pub fn unsubscribe(&self, id: &str) -> bool {
        if let Some((cancel, _)) = self.subs.lock().remove(id) {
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

/// Formats a finalized `BlockHeader` matching `go-bsc` `types.Header.MarshalJSON()`
/// (`core/types/gen_header_json.go`), which omits `totalDifficulty` and `milliTimestamp`.
async fn format_finalized_header_json(header: &BlockHeader, api_ctx: &RpcApiContext) -> Value {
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
        map.remove("totalDifficulty");
        map.remove("milliTimestamp");
        return Value::Object(map);
    }

    // Fallback when header is formatted outside stored canonical view.
    let mut map = serde_json::Map::new();
    map.insert("parentHash".to_string(), json!(format!("{:#x}", header.parent_hash)));
    map.insert("sha3Uncles".to_string(), json!(format!("{:#x}", header.ommers_hash)));
    map.insert("miner".to_string(), json!(format!("{:#x}", header.coinbase)));
    map.insert("stateRoot".to_string(), json!(format!("{:#x}", header.state_root)));
    map.insert("transactionsRoot".to_string(), json!(format!("{:#x}", header.transactions_root)));
    map.insert("receiptsRoot".to_string(), json!(format!("{:#x}", header.receipts_root)));
    map.insert("logsBloom".to_string(), json!(format!("{:#x}", header.logs_bloom)));
    map.insert("difficulty".to_string(), json!(format!("{:#x}", header.difficulty)));
    map.insert("number".to_string(), json!(format!("{:#x}", header.number)));
    map.insert("gasLimit".to_string(), json!(format!("{:#x}", header.gas_limit)));
    map.insert("gasUsed".to_string(), json!(format!("{:#x}", header.gas_used)));
    map.insert("timestamp".to_string(), json!(format!("{:#x}", header.timestamp)));
    map.insert("extraData".to_string(), json!(format!("0x{}", hex::encode(&header.extra_data))));
    map.insert("mixHash".to_string(), json!(format!("{:#x}", header.prev_randao)));
    map.insert("nonce".to_string(), json!(format!("0x{:016x}", header.nonce)));
    map.insert("hash".to_string(), json!(hash_hex));
    if let Some(base_fee) = header.base_fee_per_gas {
        map.insert("baseFeePerGas".to_string(), json!(format!("{base_fee:#x}")));
    }
    if let Some(wr) = header.withdrawals_root {
        map.insert("withdrawalsRoot".to_string(), json!(format!("{wr:#x}")));
    }
    if let Some(bgu) = header.blob_gas_used {
        map.insert("blobGasUsed".to_string(), json!(format!("{bgu:#x}")));
    }
    if let Some(ebg) = header.excess_blob_gas {
        map.insert("excessBlobGas".to_string(), json!(format!("{ebg:#x}")));
    }
    if let Some(pbr) = header.parent_beacon_block_root {
        map.insert("parentBeaconBlockRoot".to_string(), json!(format!("{pbr:#x}")));
    }
    if let Some(rh) = header.requests_hash {
        map.insert("requestsHash".to_string(), json!(format!("{rh:#x}")));
    }
    if let Some(bal) = header.block_access_list_hash {
        map.insert("blockAccessListHash".to_string(), json!(format!("{bal:#x}")));
    }
    Value::Object(map)
}

#[derive(Debug, Default, Deserialize)]
struct TransactionReceiptsFilter {
    #[serde(rename = "transactionHashes", default)]
    transaction_hashes: Vec<H256>,
}

/// Non-blocking send helper that drops notification on slow consumers and signals disconnect on
/// closed sockets so fanout never blocks or spawns unbounded tasks.
fn try_send_notification(out_tx: &mpsc::Sender<String>, msg: String) -> bool {
    match out_tx.try_send(msg) {
        Ok(()) => true,
        Err(mpsc::error::TrySendError::Full(_)) => true,
        Err(mpsc::error::TrySendError::Closed(_)) => false,
    }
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
            if let Err(e) = ws_subs.try_insert(id.clone(), cancel.clone(), out_tx.clone()) {
                return Some(Err(e));
            }
            let mut rx = bsc_ctx.events.subscribe_votes();
            let task_id = id.clone();
            let registry = ws_subs.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        _ = out_tx.closed() => break,
                        res = rx.recv() => match res {
                            Ok(vote) => {
                                let payload = format_vote_envelope_json(&vote);
                                if !try_send_notification(&out_tx, format_ws_notification(&task_id, &payload)) {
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
            if let Err(e) = ws_subs.try_insert(id.clone(), cancel.clone(), out_tx.clone()) {
                return Some(Err(e));
            }
            let mut rx = bsc_ctx.events.subscribe_finalized_headers();
            let task_id = id.clone();
            let api_ctx = api_ctx.clone();
            let registry = ws_subs.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        _ = out_tx.closed() => break,
                        res = rx.recv() => match res {
                            Ok(hdr) => {
                                let payload = format_finalized_header_json(&hdr, &api_ctx).await;
                                if !try_send_notification(&out_tx, format_ws_notification(&task_id, &payload)) {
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
            if let Err(e) = ws_subs.try_insert(id.clone(), cancel.clone(), out_tx.clone()) {
                return Some(Err(e));
            }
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
                        _ = out_tx.closed() => break,
                        _ = sleep_fut => break,
                        res = rx.recv() => match res {
                            Ok(ev) => {
                                let matched = collect_matching_receipts(&ev, wanted.as_ref(), &api_ctx).await;
                                if !matched.is_empty() {
                                    let payload = Value::Array(matched.clone());
                                    if !try_send_notification(&out_tx, format_ws_notification(&task_id, &payload)) {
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
