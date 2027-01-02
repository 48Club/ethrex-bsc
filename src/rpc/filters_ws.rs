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
    _drop_guard: tokio_util::sync::DropGuard,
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
        map.retain(|_, entry| now.duration_since(entry.last_polled) <= FILTER_TTL);
    }

    fn spawn_hash_filter<T: Send + Clone + 'static>(
        &self,
        mut rx: broadcast::Receiver<T>,
        hash_fn: fn(&T) -> H256,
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
                        Ok(item) => {
                            let h = hash_fn(&item);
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
                _drop_guard: cancel.drop_guard(),
            },
        );
        Ok(id)
    }

    pub fn new_votes_filter(&self, rx: broadcast::Receiver<VoteEnvelope>) -> Result<String, RpcErr> {
        self.spawn_hash_filter(rx, VoteEnvelope::hash)
    }

    pub fn new_finalized_header_filter(
        &self,
        rx: broadcast::Receiver<BlockHeader>,
    ) -> Result<String, RpcErr> {
        self.spawn_hash_filter(rx, BlockHeader::hash)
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
        map.remove(id).is_some()
    }
}

type WsSubMap = HashMap<String, (tokio_util::sync::DropGuard, mpsc::Sender<String>)>;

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
                    map.retain(|_, (_, tx)| !tx.is_closed());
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
        map.retain(|_, (_, t)| !t.is_closed());
        if map.len() >= MAX_BSC_WS_SUBSCRIPTIONS {
            return Err(RpcErr::ServerError("max subscription limit reached".into()));
        }
        map.insert(id, (cancel.drop_guard(), tx));
        Ok(())
    }

    pub fn unsubscribe(&self, id: &str) -> bool {
        self.subs.lock().remove(id).is_some()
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
fn format_finalized_header_json(header: &BlockHeader) -> Value {
    let rpc_hdr = ethrex_rpc::types::block::RpcHeader::new(header.hash(), header.clone());
    serde_json::to_value(rpc_hdr).unwrap_or(Value::Null)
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
            let registry = ws_subs.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        _ = out_tx.closed() => break,
                        res = rx.recv() => match res {
                            Ok(hdr) => {
                                let payload = format_finalized_header_json(&hdr);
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
                                    let payload = Value::Array(matched);
                                    if !try_send_notification(&out_tx, format_ws_notification(&task_id, &payload)) {
                                        break;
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
    let has_match = match wanted {
        None => !ev.tx_hashes.is_empty(),
        Some(set) => ev.tx_hashes.iter().any(|h| set.contains(h)),
    };
    if !has_match {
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
