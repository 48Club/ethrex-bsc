//! BSC-specific `eth_*` and `admin_*` JSON-RPC extensions:
//! - `eth_coinbase`, `eth_health`, `eth_config` (EIP-7910 BSC fork & precompile schedule)
//! - `eth_getFinalizedBlock`, `eth_getFinalizedHeader`
//! - `eth_getHeaderByNumber`, `eth_getHeaderByHash`
//! - `milliTimestamp` enrichment on `eth_getBlockByNumber`, `eth_getBlockByHash`,
//!   `eth_getHeaderByNumber`, and `eth_getHeaderByHash`
//! - `admin_nodeInfo` `protocols.bsc` enrichment

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::Arc,
};

use bytes::Bytes;
use ethereum_types::Address;
use ethrex_common::types::BlockHeader;
use ethrex_rpc::{
    RpcApiContext, RpcErr, dispatch_builtin_request_value,
    utils::RpcRequest,
};
use parking_lot::RwLock;
use serde_json::{Value, json, value::RawValue};

use crate::{
    chainspec::BscChainSpec,
    consensus::parlia::SnapshotProvider,
    evm::precompiles::{
        active_eth_config_precompiles,
        cas20::{
            VARIANT_ASSET, VARIANT_STABLECOIN,
            info::{InfoError, StateViewHost, TokenInfo, token_info_at},
            is_cas20_address,
        },
    },
    hardforks::{BscHardfork, BscHardforks, bsc::active_bsc_hardfork_at},
    shared::BscNodeContext,
};

use super::parlia::{latest_canonical_hash, resolve_block_param_hash};

/// Maximum number of CAS20 tokens queried in one `eth_getCAS20TokenInfoBatch` call.
pub const CAS20_BATCH_LIMIT: usize = 20;

const CAS20_CACHE_SHARDS: usize = 16;
const CAS20_CACHE_MAX_ENTRIES_PER_SHARD: usize = 64;

type Cas20CacheKey = (u64, u64, alloy_primitives::Address);

#[derive(Debug, Clone)]
enum CachedCas20Entry {
    Token(Bytes),
    NotToken,
}

/// Sharded, memory-bounded (`<= 1,024` entries total) cache of pre-serialized `TokenInfo` JSON
/// payloads keyed by `(PinnedState::shared_state_id, header.timestamp, Address)`.
///
/// Because `PinnedState` is immutable (`1:1` with an exact `state_root` snapshot) and
/// `header.timestamp` is included in the key for ERC-8056 scheduled multiplier transitions,
/// cached entries are 100% bit-exact across blocks, reorgs, and historical queries.
#[derive(Debug)]
pub struct Cas20InfoCache {
    shards: [RwLock<HashMap<Cas20CacheKey, CachedCas20Entry>>; CAS20_CACHE_SHARDS],
}

impl Default for Cas20InfoCache {
    fn default() -> Self {
        Self::new()
    }
}

impl Cas20InfoCache {
    pub fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| {
                RwLock::new(HashMap::with_capacity(CAS20_CACHE_MAX_ENTRIES_PER_SHARD))
            }),
        }
    }

    #[inline]
    fn shard_index(pin_id: u64, addr: &alloy_primitives::Address) -> usize {
        let h = (pin_id as usize)
            .wrapping_mul(0x9e37_79b9)
            ^ ((addr.0[17] as usize) << 16)
            ^ ((addr.0[18] as usize) << 8)
            ^ (addr.0[19] as usize);
        h & (CAS20_CACHE_SHARDS - 1)
    }

    #[inline]
    fn get(&self, key: &Cas20CacheKey) -> Option<CachedCas20Entry> {
        let idx = Self::shard_index(key.0, &key.2);
        self.shards[idx].read().get(key).cloned()
    }

    fn insert(&self, key: Cas20CacheKey, entry: CachedCas20Entry) {
        let idx = Self::shard_index(key.0, &key.2);
        let mut guard = self.shards[idx].write();
        if guard.len() >= CAS20_CACHE_MAX_ENTRIES_PER_SHARD {
            let active_pin = key.0;
            guard.retain(|k, _| k.0 == active_pin);
            if guard.len() >= CAS20_CACHE_MAX_ENTRIES_PER_SHARD {
                guard.clear();
            }
        }
        guard.insert(key, entry);
    }
}

/// Handles pure BSC `eth_*` methods or enriches built-in `ethrex-rpc` block/admin responses.
pub async fn handle_bsc_eth_or_admin_rpc(
    req: &RpcRequest,
    api_ctx: &RpcApiContext,
    bsc_ctx: &BscNodeContext,
) -> Option<Result<Value, RpcErr>> {
    match req.method.as_str() {
        "eth_coinbase" | "eth_etherbase" => {
            if let Some(params) = req.params.as_deref()
                && !params.is_empty()
            {
                return Some(Err(RpcErr::BadParams(format!(
                    "Expected no params and {} were provided",
                    params.len()
                ))));
            }
            let eb = bsc_ctx.mining.etherbase();
            if eb.is_zero() {
                return Some(Err(RpcErr::ServerError(
                    "etherbase must be explicitly specified".into(),
                )));
            }
            Some(Ok(json!(format!("{eb:#x}"))))
        }
        "eth_health" => {
            if let Some(params) = req.params.as_deref()
                && !params.is_empty()
            {
                return Some(Err(RpcErr::BadParams(format!(
                    "Expected no params and {} were provided",
                    params.len()
                ))));
            }
            Some(Ok(json!(true)))
        }
        "eth_config" => Some(handle_eth_config(req, bsc_ctx)),
        "eth_getCAS20TokenInfo" => {
            let cache = Cas20InfoCache::new();
            Some(
                handle_get_cas20_token_info_raw(req, bsc_ctx, &cache).and_then(|raw| {
                    serde_json::from_slice(&raw).map_err(|e| RpcErr::Internal(e.to_string()))
                }),
            )
        }
        "eth_getCAS20TokenInfoBatch" => {
            let cache = Cas20InfoCache::new();
            Some(
                handle_get_cas20_token_info_batch_raw(req, bsc_ctx, &cache).and_then(|raw| {
                    serde_json::from_slice(&raw).map_err(|e| RpcErr::Internal(e.to_string()))
                }),
            )
        }
        "eth_getFinalizedHeader" => Some(handle_get_finalized_header(req, api_ctx, bsc_ctx).await),
        "eth_getFinalizedBlock" => Some(handle_get_finalized_block(req, api_ctx, bsc_ctx).await),
        "admin_nodeInfo" => Some(enrich_admin_node_info(req, api_ctx, bsc_ctx).await),
        _ => None,
    }
}

/// Fast stack hex parser for JSON-encoded `"0x<40 hex>"` address literals, falling back to
/// `serde_json` only if non-standard JSON escapes are present.
#[inline]
fn parse_cas20_address_fast(raw_json: &str) -> Result<alloy_primitives::Address, RpcErr> {
    let bytes = raw_json.trim().as_bytes();
    if bytes.len() == 44
        && bytes[0] == b'"'
        && bytes[43] == b'"'
        && bytes[1] == b'0'
        && (bytes[2] == b'x' || bytes[2] == b'X')
    {
        let mut out = [0u8; 20];
        if hex::decode_to_slice(&bytes[3..43], &mut out).is_ok() {
            return Ok(alloy_primitives::Address::from(out));
        }
    }
    serde_json::from_str(raw_json).map_err(|e| RpcErr::BadParams(e.to_string()))
}

/// Resolves the target [`BlockHeader`] for CAS20 RPC reads, using a single lock-free `ArcSwap`
/// load (`Store::try_get_latest_block_header`) on `"latest"` / `"pending"` / omitted block tags.
#[inline]
fn resolve_cas20_target_header(
    req: &RpcRequest,
    block_param_idx: usize,
    bsc_ctx: &BscNodeContext,
) -> Result<Arc<BlockHeader>, RpcErr> {
    match req.params.as_ref().and_then(|p| p.get(block_param_idx)) {
        None => bsc_ctx
            .store
            .try_get_latest_block_header()
            .map_err(|e| RpcErr::Internal(format!("failed to load latest header: {e}"))),
        Some(raw) => {
            let trimmed = raw.get().trim();
            if trimmed == "\"latest\"" || trimmed == "\"pending\"" || trimmed == "null" {
                return bsc_ctx
                    .store
                    .try_get_latest_block_header()
                    .map_err(|e| RpcErr::Internal(format!("failed to load latest header: {e}")));
            }
            let block_hash = resolve_block_param_hash(req, block_param_idx, bsc_ctx)?;
            bsc_ctx
                .store
                .get_block_header_by_hash(block_hash)
                .map_err(|e| RpcErr::Internal(format!("failed to load header: {e}")))?
                .map(Arc::new)
                .ok_or_else(|| RpcErr::ResourceNotFound("block not found".into()))
        }
    }
}

#[inline]
fn is_valid_cas20_variant_prefix(addr: alloy_primitives::Address) -> bool {
    is_cas20_address(addr) && (addr[10] == VARIANT_ASSET || addr[10] == VARIANT_STABLECOIN)
}

/// Synchronous raw-JSON fast path for `eth_getCAS20TokenInfo`.
pub fn handle_get_cas20_token_info_raw(
    req: &RpcRequest,
    bsc_ctx: &BscNodeContext,
    cache: &Cas20InfoCache,
) -> Result<Bytes, RpcErr> {
    let params = req
        .params
        .as_deref()
        .ok_or_else(|| RpcErr::BadParams("missing CAS20 token address".into()))?;
    if params.is_empty() || params.len() > 2 {
        return Err(RpcErr::BadParams(format!(
            "Expected 1 or 2 params and {} were provided",
            params.len()
        )));
    }
    let addr = parse_cas20_address_fast(params[0].get())?;
    let mut out = read_cas20_token_infos_raw(&[addr], req, 1, bsc_ctx, cache)?;
    out.pop()
        .flatten()
        .ok_or_else(|| RpcErr::ServerError(InfoError::NotToken.to_string()))
}

/// Synchronous raw-JSON fast path for `eth_getCAS20TokenInfoBatch`.
pub fn handle_get_cas20_token_info_batch_raw(
    req: &RpcRequest,
    bsc_ctx: &BscNodeContext,
    cache: &Cas20InfoCache,
) -> Result<Bytes, RpcErr> {
    let params = req
        .params
        .as_deref()
        .ok_or_else(|| RpcErr::BadParams("missing CAS20 token address list".into()))?;
    if params.is_empty() || params.len() > 2 {
        return Err(RpcErr::BadParams(format!(
            "Expected 1 or 2 params and {} were provided",
            params.len()
        )));
    }
    let addrs: Vec<alloy_primitives::Address> =
        serde_json::from_str(params[0].get()).map_err(|e| RpcErr::BadParams(e.to_string()))?;
    if addrs.len() > CAS20_BATCH_LIMIT {
        return Err(RpcErr::ServerError(format!(
            "batch of {} exceeds the limit of {CAS20_BATCH_LIMIT}",
            addrs.len()
        )));
    }
    let items = read_cas20_token_infos_raw(&addrs, req, 1, bsc_ctx, cache)?;
    if items.is_empty() {
        return Ok(Bytes::from_static(b"[]"));
    }
    let est_cap: usize = items
        .iter()
        .map(|opt| opt.as_ref().map_or(5, |b| b.len() + 1))
        .sum::<usize>()
        + 2;
    let mut buf = Vec::with_capacity(est_cap);
    buf.push(b'[');
    for (idx, item) in items.into_iter().enumerate() {
        if idx > 0 {
            buf.push(b',');
        }
        match item {
            Some(raw_bytes) => buf.extend_from_slice(&raw_bytes),
            None => buf.extend_from_slice(b"null"),
        }
    }
    buf.push(b']');
    Ok(Bytes::from(buf))
}

fn read_cas20_token_infos_raw(
    addresses: &[alloy_primitives::Address],
    req: &RpcRequest,
    block_param_idx: usize,
    bsc_ctx: &BscNodeContext,
    cache: &Cas20InfoCache,
) -> Result<Vec<Option<Bytes>>, RpcErr> {
    let header = resolve_cas20_target_header(req, block_param_idx, bsc_ctx)?;
    if !bsc_ctx
        .chain_spec
        .is_jenner_active_at_timestamp(header.number, header.timestamp)
    {
        return Err(RpcErr::ServerError("CAS20 is not active at this block".into()));
    }
    if addresses.is_empty() {
        return Ok(Vec::new());
    }

    let view = bsc_ctx
        .store
        .state_view(header.state_root)
        .map_err(|e| RpcErr::Internal(format!("failed to open state view: {e}")))?
        .ok_or_else(|| {
            if bsc_ctx.blockchain.is_synced() {
                RpcErr::PrunedHistoryUnavailable(format!(
                    "state for block #{} is unavailable",
                    header.number
                ))
            } else {
                RpcErr::Internal(format!(
                    "state for block #{} is not available yet: the node is syncing",
                    header.number
                ))
            }
        })?;

    let pin_id = view.shared_state_id();
    let block_ts = header.timestamp;
    let chain_id = bsc_ctx.chain_spec.chain_id;
    let mut host: Option<StateViewHost<'_>> = None;
    let mut out = Vec::with_capacity(addresses.len());

    for &addr in addresses {
        if !is_valid_cas20_variant_prefix(addr) {
            out.push(None);
            continue;
        }
        if let Some(pid) = pin_id
            && let Some(cached) = cache.get(&(pid, block_ts, addr))
        {
            match cached {
                CachedCas20Entry::Token(raw) => out.push(Some(raw)),
                CachedCas20Entry::NotToken => out.push(None),
            }
            continue;
        }

        let h = host.get_or_insert_with(|| StateViewHost::new(&view, block_ts, chain_id));
        h.clear_local_memo();
        match token_info_at(h, addr) {
            Ok(info) => {
                let serialized = Bytes::from(
                    serde_json::to_vec(&info).map_err(|e| RpcErr::Internal(e.to_string()))?,
                );
                if let Some(pid) = pin_id {
                    cache.insert(
                        (pid, block_ts, addr),
                        CachedCas20Entry::Token(serialized.clone()),
                    );
                }
                out.push(Some(serialized));
            }
            Err(InfoError::NotToken) => {
                if let Some(pid) = pin_id {
                    cache.insert((pid, block_ts, addr), CachedCas20Entry::NotToken);
                }
                out.push(None);
            }
            Err(e @ InfoError::StringTooLong) => return Err(RpcErr::BadParams(e.to_string())),
            Err(e @ InfoError::State(_)) => return Err(RpcErr::Internal(e.to_string())),
        }
    }
    Ok(out)
}

#[allow(dead_code)]
fn _assert_token_info_type_used(_: Option<TokenInfo>) {}

/// Returns `null` for `eth_getUncleByBlockNumberAndIndex` / `eth_getUncleByBlockHashAndIndex`
/// after validating parameters (PoSA BSC blocks never carry ommers).
pub fn handle_get_uncle_null_raw(
    req: &RpcRequest,
    store: &ethrex_storage::Store,
) -> Result<Bytes, RpcErr> {
    let params = req
        .params
        .as_ref()
        .ok_or_else(|| RpcErr::BadParams("No params provided".into()))?;
    if params.len() != 2 {
        return Err(RpcErr::BadParams(format!(
            "Expected 2 params and {} were provided",
            params.len()
        )));
    }
    if req.method == "eth_getUncleByBlockHashAndIndex" {
        let _ = super::parlia::parse_hash_param(req, 0)?;
    } else if let Some(block_num) = validate_block_number_or_tag_param(params[0].get())? {
        let earliest = store.get_earliest_block_number_sync().unwrap_or(0);
        if block_num < earliest {
            return Err(RpcErr::PrunedHistoryUnavailable(format!(
                "block {block_num} is before earliest retained block {earliest}"
            )));
        }
    }
    validate_hex_u64_param(params[1].get(), "uncle index")?;
    Ok(Bytes::from_static(b"null"))
}

fn validate_block_number_or_tag_param(raw_json: &str) -> Result<Option<u64>, RpcErr> {
    let s: String =
        serde_json::from_str(raw_json).map_err(|e| RpcErr::BadParams(e.to_string()))?;
    if matches!(
        s.as_str(),
        "earliest" | "finalized" | "safe" | "latest" | "pending"
    ) {
        return Ok(None);
    }
    let hex_s = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .ok_or_else(|| RpcErr::BadParams(format!("invalid block number or tag: {s}")))?;
    if hex_s.is_empty() || hex_s.starts_with('+') {
        return Err(RpcErr::BadParams(format!("invalid hex block number: {s}")));
    }
    u64::from_str_radix(hex_s, 16)
        .map(Some)
        .map_err(|e| RpcErr::BadParams(format!("invalid hex block number: {e}")))
}

fn validate_hex_u64_param(raw_json: &str, name: &str) -> Result<u64, RpcErr> {
    let s: String =
        serde_json::from_str(raw_json).map_err(|e| RpcErr::BadParams(e.to_string()))?;
    let hex_s = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .ok_or_else(|| RpcErr::BadParams(format!("invalid {name}: expected 0x-prefixed hex")))?;
    if hex_s.is_empty() || hex_s.starts_with('+') {
        return Err(RpcErr::BadParams(format!("invalid {name}: {s}")));
    }
    u64::from_str_radix(hex_s, 16)
        .map_err(|e| RpcErr::BadParams(format!("invalid {name}: {e}")))
}

/// Maxwell/Fermi epoch lookback cap (`epochLength = 1000`) used by `go-bsc`
/// `BlockChainAPI.getFinalizedNumber`.
const FINALIZED_LOOKBACK_EPOCH_LENGTH: usize = 1_000;

async fn handle_get_finalized_header(
    req: &RpcRequest,
    api_ctx: &RpcApiContext,
    bsc_ctx: &BscNodeContext,
) -> Result<Value, RpcErr> {
    let params_len = req.params.as_ref().map_or(0, Vec::len);
    if params_len != 1 {
        return Err(RpcErr::BadParams(format!(
            "Expected 1 param and {params_len} were provided"
        )));
    }
    let verified_num = parse_verified_num_param(req, 0)?;
    let finalized_num = get_finalized_number_bsc(verified_num, bsc_ctx)?;
    let num_raw = RawValue::from_string(format!("\"0x{finalized_num:x}\"")).unwrap();
    let sub_req = RpcRequest {
        id: req.id.clone(),
        jsonrpc: req.jsonrpc.clone(),
        method: "eth_getHeaderByNumber".to_string(),
        params: Some(vec![num_raw]),
    };
    dispatch_builtin_request_value(&sub_req, api_ctx).await
}

async fn handle_get_finalized_block(
    req: &RpcRequest,
    api_ctx: &RpcApiContext,
    bsc_ctx: &BscNodeContext,
) -> Result<Value, RpcErr> {
    let params_len = req.params.as_ref().map_or(0, Vec::len);
    if params_len != 2 {
        return Err(RpcErr::BadParams(format!(
            "Expected 2 params and {params_len} were provided"
        )));
    }
    let verified_num = parse_verified_num_param(req, 0)?;
    let full_tx = match req.params.as_ref().and_then(|p| p.get(1)) {
        Some(raw) => serde_json::from_str::<bool>(raw.get())
            .map_err(|e| RpcErr::BadParams(e.to_string()))?,
        None => return Err(RpcErr::BadParams("missing fullTx parameter".into())),
    };
    let finalized_num = get_finalized_number_bsc(verified_num, bsc_ctx)?;
    let num_raw = RawValue::from_string(format!("\"0x{finalized_num:x}\"")).unwrap();
    let full_raw = RawValue::from_string(full_tx.to_string()).unwrap();
    let sub_req = RpcRequest {
        id: req.id.clone(),
        jsonrpc: req.jsonrpc.clone(),
        method: "eth_getBlockByNumber".to_string(),
        params: Some(vec![num_raw, full_raw]),
    };
    dispatch_builtin_request_value(&sub_req, api_ctx).await
}

fn parse_verified_num_param(req: &RpcRequest, index: usize) -> Result<i64, RpcErr> {
    let raw = req
        .params
        .as_ref()
        .and_then(|p| p.get(index))
        .ok_or_else(|| RpcErr::BadParams("missing verifiedValidatorNum parameter".into()))?;
    let val: Value =
        serde_json::from_str(raw.get()).map_err(|e| RpcErr::BadParams(e.to_string()))?;
    match val {
        Value::Number(n) => n
            .as_i64()
            .ok_or_else(|| RpcErr::BadParams("invalid verifiedValidatorNum".into())),
        Value::String(s) => {
            let trimmed = s.trim();
            if let Some(hex_s) = trimmed
                .strip_prefix("-0x")
                .or_else(|| trimmed.strip_prefix("-0X"))
            {
                if hex_s.starts_with('+') {
                    return Err(RpcErr::BadParams("invalid verifiedValidatorNum".into()));
                }
                let mag = u64::from_str_radix(hex_s, 16)
                    .map_err(|e| RpcErr::BadParams(e.to_string()))?;
                if mag == (i64::MAX as u64) + 1 {
                    Ok(i64::MIN)
                } else {
                    i64::try_from(mag).map(|v| -v).map_err(|_| {
                        RpcErr::BadParams("verifiedValidatorNum out of i64 range".into())
                    })
                }
            } else if let Some(hex_s) =
                trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X"))
            {
                if hex_s.starts_with('+') {
                    return Err(RpcErr::BadParams("invalid verifiedValidatorNum".into()));
                }
                let mag = u64::from_str_radix(hex_s, 16)
                    .map_err(|e| RpcErr::BadParams(e.to_string()))?;
                i64::try_from(mag)
                    .map_err(|_| RpcErr::BadParams("verifiedValidatorNum out of i64 range".into()))
            } else {
                trimmed
                    .parse::<i64>()
                    .map_err(|e| RpcErr::BadParams(e.to_string()))
            }
        }
        _ => Err(RpcErr::BadParams(
            "invalid verifiedValidatorNum parameter".into(),
        )),
    }
}

/// Exact port of `go-bsc v1.8.3` `BlockChainAPI.getFinalizedNumber` (`internal/ethapi/api.go:589`):
/// - `-1` -> `ceil(len(validators) / 2)`
/// - `-2` -> `ceil(len(validators) * 2 / 3)`
/// - `-3` -> `len(validators)`
/// - `[1..=len(validators)]` -> literal validator count
/// - Otherwise returns `"{n} neither within the range [1,{valLen}] nor the range [-3,-1]"`.
///
/// Walks backwards up to `1000` parent headers counting **distinct `coinbase` validator addresses**
/// and returns `max(fastFinalizedHeight, lastHeader.number)`.
pub fn get_finalized_number_bsc(
    verified_validator_num: i64,
    bsc_ctx: &BscNodeContext,
) -> Result<u64, RpcErr> {
    let head_hash = latest_canonical_hash(bsc_ctx)?;
    let latest_hdr = bsc_ctx
        .store
        .get_block_header_by_hash(head_hash)
        .map_err(|e| RpcErr::Internal(e.to_string()))?
        .ok_or_else(|| RpcErr::Internal("missing head header".into()))?;

    let snap = bsc_ctx
        .snapshot_provider
        .snapshot(head_hash)
        .map_err(|e| RpcErr::Internal(e.to_string()))?
        .ok_or_else(|| RpcErr::Internal("missing head Parlia snapshot".into()))?;

    let val_len = snap.validators.len();
    if val_len == 0 {
        return Err(RpcErr::Internal("empty validator set in Parlia snapshot".into()));
    }
    let target_validators: usize = match verified_validator_num {
        -1 => val_len.div_ceil(2),
        -2 => (val_len * 2).div_ceil(3),
        -3 => val_len,
        n if n >= 1 && (n as usize) <= val_len => n as usize,
        other => {
            return Err(RpcErr::ServerError(format!(
                "{other} neither within the range [1,{val_len}] nor the range [-3,-1]"
            )));
        }
    };

    let fast_finalized_num = bsc_ctx
        .effective_fast_finalized_block()
        .map(|(n, _)| n)
        .unwrap_or_else(|| snap.get_finalized_number());
    let min_walk_floor = fast_finalized_num.max(1);

    let mut last_hdr = latest_hdr;
    let mut confirmed_val_set: HashSet<Address> = HashSet::with_capacity(val_len);
    confirmed_val_set.insert(last_hdr.coinbase);

    let mut count = 1usize;
    while confirmed_val_set.len() < target_validators
        && count <= FINALIZED_LOOKBACK_EPOCH_LENGTH
        && last_hdr.number > min_walk_floor
    {
        let Some(parent) = bsc_ctx
            .store
            .get_block_header_by_hash(last_hdr.parent_hash)
            .map_err(|e| RpcErr::Internal(e.to_string()))?
        else {
            break;
        };
        last_hdr = parent;
        confirmed_val_set.insert(last_hdr.coinbase);
        count += 1;
    }

    Ok(fast_finalized_num.max(last_hdr.number))
}

async fn enrich_admin_node_info(
    req: &RpcRequest,
    api_ctx: &RpcApiContext,
    bsc_ctx: &BscNodeContext,
) -> Result<Value, RpcErr> {
    let mut val = dispatch_builtin_request_value(req, api_ctx).await?;
    if let Value::Object(ref mut root) = val {
        let head_hash = latest_canonical_hash(bsc_ctx).unwrap_or(bsc_ctx.chain_spec.genesis_hash());
        let td = bsc_ctx
            .store
            .get_block_total_difficulty(head_hash)
            .ok()
            .flatten()
            .unwrap_or_default();
        let protocols = root
            .entry("protocols")
            .or_insert_with(|| Value::Object(Default::default()));
        if let Value::Object(p_obj) = protocols {
            p_obj.insert(
                "bsc".to_string(),
                json!({
                    "version": 2,
                    "network": bsc_ctx.chain_spec.chain_id,
                    "genesis": format!("{:#x}", bsc_ctx.chain_spec.genesis_hash()),
                    "head": format!("{head_hash:#x}"),
                    "difficulty": format!("{td:#x}"),
                }),
            );
        }
    }
    Ok(val)
}

/// EIP-2935 history storage system contract address (`0x0000F90827F1C53a10cb7A02335B175320002935`)
/// reported in `eth_config` `systemContracts` on BSC from `Pascal` (Prague) onward.
const EIP2935_HISTORY_STORAGE_ADDRESS: Address = ethereum_types::H160([
    0x00, 0x00, 0xf9, 0x08, 0x27, 0xf1, 0xc5, 0x3a, 0x10, 0xcb, 0x7a, 0x02, 0x33, 0x5b, 0x17,
    0x53, 0x20, 0x00, 0x29, 0x35,
]);

/// Computes the EIP-7910 `eth_config` response for a [`BscChainSpec`] at `head_timestamp`,
/// matching `go-bsc v1.8.3` (`BlockChainAPI.Config`).
pub fn build_eth_config_at(chain_spec: &BscChainSpec, head_timestamp: u64) -> Value {
    if !chain_spec.is_london_active_at_block(u64::MAX) {
        return json!({
            "current": Value::Null,
            "next": Value::Null,
            "last": Value::Null,
        });
    }
    let genesis_ts = chain_spec.genesis.timestamp;
    let shanghai_ts = chain_spec
        .hardforks
        .eth_fork(crate::hardforks::EthereumHardfork::Shanghai)
        .as_timestamp()
        .or_else(|| chain_spec.hardforks.fork(BscHardfork::Kepler).as_timestamp());
    let cancun_ts = chain_spec
        .hardforks
        .fork(BscHardfork::Cancun)
        .as_timestamp()
        .or_else(|| {
            chain_spec
                .hardforks
                .eth_fork(crate::hardforks::EthereumHardfork::Cancun)
                .as_timestamp()
        });
    let prague_ts = chain_spec
        .hardforks
        .fork(BscHardfork::Pascal)
        .as_timestamp()
        .or_else(|| {
            chain_spec
                .hardforks
                .eth_fork(crate::hardforks::EthereumHardfork::Prague)
                .as_timestamp()
        });
    let mut ts_forks: Vec<u64> = [
        shanghai_ts,
        cancun_ts,
        prague_ts,
        chain_spec.hardforks.fork(BscHardfork::Lorentz).as_timestamp(),
        chain_spec.hardforks.fork(BscHardfork::Maxwell).as_timestamp(),
        chain_spec.hardforks.fork(BscHardfork::Fermi).as_timestamp(),
        chain_spec.hardforks.fork(BscHardfork::Osaka).as_timestamp(),
        chain_spec.hardforks.fork(BscHardfork::Mendel).as_timestamp(),
        chain_spec.hardforks.fork(BscHardfork::Pasteur).as_timestamp(),
        chain_spec.hardforks.fork(BscHardfork::Jenner).as_timestamp(),
        chain_spec.hardforks.fork(BscHardfork::Hooke).as_timestamp(),
    ]
    .into_iter()
    .flatten()
    .collect();
    ts_forks.sort_unstable();
    ts_forks.dedup();
    let split = ts_forks.partition_point(|&ts| ts <= head_timestamp);
    let (activated, scheduled) = ts_forks.split_at(split);

    let assemble = |ts: u64| -> Value {
        let activation_time = if ts <= genesis_ts { 0 } else { ts };
        let spec = active_bsc_hardfork_at(chain_spec, ts, u64::MAX);
        let fork_hash = chain_spec.fork_id_at(u64::MAX, ts).fork_hash;

        let precompiles: BTreeMap<String, String> = active_eth_config_precompiles(spec)
            .into_iter()
            .map(|(k, addr)| (k, format!("{addr:#x}")))
            .collect();

        let mut system_contracts: BTreeMap<String, String> = BTreeMap::new();
        if spec >= BscHardfork::Pascal {
            system_contracts.insert(
                "HISTORY_STORAGE_ADDRESS".to_string(),
                format!("{EIP2935_HISTORY_STORAGE_ADDRESS:#x}"),
            );
        }

        let blob_schedule = if spec >= BscHardfork::Cancun {
            let bs = chain_spec
                .blob_params_at(u64::MAX, ts)
                .unwrap_or(chain_spec.genesis.config.blob_schedule.cancun);
            json!({
                "baseFeeUpdateFraction": bs.base_fee_update_fraction,
                "max": bs.max,
                "target": bs.target,
            })
        } else {
            Value::Null
        };

        json!({
            "activationTime": activation_time,
            "blobSchedule": blob_schedule,
            "chainId": format!("0x{:x}", chain_spec.chain_id),
            "forkId": format!("0x{}", hex::encode(fork_hash.as_bytes())),
            "precompiles": precompiles,
            "systemContracts": system_contracts,
        })
    };

    let current = activated.last().copied().map(assemble).unwrap_or(Value::Null);
    let next = scheduled.first().copied().map(assemble).unwrap_or(Value::Null);
    let last = if next.is_null() {
        Value::Null
    } else {
        scheduled.last().copied().map(assemble).unwrap_or(Value::Null)
    };

    json!({
        "current": current,
        "next": next,
        "last": last,
    })
}

fn handle_eth_config(req: &RpcRequest, bsc_ctx: &BscNodeContext) -> Result<Value, RpcErr> {
    if let Some(params) = req.params.as_deref()
        && !params.is_empty()
    {
        return Err(RpcErr::BadParams(format!(
            "Expected no params and {} were provided",
            params.len()
        )));
    }
    let head_timestamp = match bsc_ctx.store.try_get_latest_block_header() {
        Ok(h) => h.timestamp,
        Err(_) => bsc_ctx.store.get_latest_block_header().timestamp,
    };
    Ok(build_eth_config_at(&bsc_ctx.chain_spec, head_timestamp))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        chainspec::{bsc::bsc_mainnet, bsc_chapel::bsc_testnet},
        hardforks::ForkCondition,
    };

    #[test]
    fn test_parse_cas20_address_fast_and_cache_isolation() {
        let addr =
            parse_cas20_address_fast("\"0xca5200000000000000000026fa5717eb5d5a7777\"").unwrap();
        assert!(is_valid_cas20_variant_prefix(addr));
        let non_cas =
            parse_cas20_address_fast("\"0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c\"").unwrap();
        assert!(!is_valid_cas20_variant_prefix(non_cas));
        assert!(parse_cas20_address_fast("\"0x1234\"").is_err());

        let cache = Cas20InfoCache::new();
        let payload = Bytes::from_static(b"{\"symbol\":\"CStock\"}");
        cache.insert((10, 1_700_000_000, addr), CachedCas20Entry::Token(payload.clone()));
        // Exact (pin_id, timestamp, addr) hit
        match cache.get(&(10, 1_700_000_000, addr)) {
            Some(CachedCas20Entry::Token(b)) => assert_eq!(b, payload),
            other => panic!("expected Token hit, got {other:?}"),
        }
        // Different timestamp (ERC-8056 scheduled multiplier boundary) or different pin_id misses
        assert!(cache.get(&(10, 1_700_000_001, addr)).is_none());
        assert!(cache.get(&(11, 1_700_000_000, addr)).is_none());
    }

    #[test]
    fn test_eth_config_hooke_and_unscheduled_mainnet() {
        // 1. Mainnet with unscheduled Hooke at post-Jenner head
        let mainnet = bsc_mainnet();
        let cfg_mainnet = build_eth_config_at(&mainnet, 1_796_697_000);
        assert_eq!(cfg_mainnet["current"]["forkId"], "0x23d35e07");
        assert!(cfg_mainnet["next"].is_null());
        assert!(cfg_mainnet["last"].is_null());
        assert!(cfg_mainnet["current"]["precompiles"]["MLDSA65VERIFY"].is_null());
        assert!(cfg_mainnet["current"]["precompiles"]["SLHDSASHA2128SVERIFY"].is_null());
        assert_eq!(
            cfg_mainnet["current"]["precompiles"]["MILLI_TIMESTAMP"],
            "0x0000000000000000000000000000000000000070"
        );

        // 2. Chapel Testnet before vs at Hooke (1797834600) — mirrors go-bsc TestEthConfigHooke
        let chapel = bsc_testnet();
        let hooke_ts = 1_797_834_600u64;
        let before = build_eth_config_at(&chapel, hooke_ts - 1);
        assert_eq!(before["current"]["forkId"], "0x283fedb7");
        assert_eq!(before["next"]["activationTime"], hooke_ts);
        assert_eq!(before["next"]["forkId"], "0xc250d904");
        assert_eq!(before["next"], before["last"]);
        assert_eq!(
            before["current"]["blobSchedule"],
            before["next"]["blobSchedule"]
        );
        assert!(before["current"]["precompiles"]["MLDSA65VERIFY"].is_null());
        assert_eq!(
            before["next"]["precompiles"]["MLDSA65VERIFY"],
            "0x0000000000000000000000000000000000000071"
        );
        assert_eq!(
            before["next"]["precompiles"]["SLHDSASHA2128SVERIFY"],
            "0x0000000000000000000000000000000000000072"
        );

        let after = build_eth_config_at(&chapel, hooke_ts);
        assert_eq!(before["next"], after["current"]);
        assert!(after["next"].is_null());
        assert!(after["last"].is_null());

        // 3. Custom Hooke scheduled on Mainnet (Jenner + 10)
        let mut custom = bsc_mainnet();
        let activation = 1_796_697_000 + 10;
        custom
            .hardforks
            .insert(BscHardfork::Hooke, ForkCondition::Timestamp(activation));
        let pre = build_eth_config_at(&custom, activation - 1);
        let post = build_eth_config_at(&custom, activation);
        assert_eq!(pre["next"], post["current"]);
        assert_ne!(pre["current"]["forkId"], post["current"]["forkId"]);

        // 4. Pre-Shanghai Mainnet head and `bsc_local()` return `current: null` matching go-bsc.
        let pre_shanghai = build_eth_config_at(&mainnet, mainnet.genesis.timestamp);
        assert!(pre_shanghai["current"].is_null());
        assert!(pre_shanghai["next"].is_object());
        assert!(pre_shanghai["last"].is_object());

        let local = BscChainSpec::from_raw_genesis_and_hardforks(
            &serde_json::to_string(&mainnet.genesis).unwrap(),
            BscHardfork::bsc_local(),
            mainnet.parlia,
        )
        .unwrap();
        let local_cfg = build_eth_config_at(&local, 0);
        assert!(local_cfg["current"].is_null());
        assert!(local_cfg["next"].is_null());
        assert!(local_cfg["last"].is_null());
    }

    #[tokio::test]
    async fn handle_get_uncle_null_raw_rejects_pruned_block_number() {
        let store = ethrex_storage::Store::new("", ethrex_storage::EngineType::InMemory).unwrap();
        store.update_earliest_block_number(100).await.unwrap();

        let pruned_req: RpcRequest = serde_json::from_value(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_getUncleByBlockNumberAndIndex",
            "params": ["0x10", "0x0"]
        }))
        .unwrap();
        let err = handle_get_uncle_null_raw(&pruned_req, &store).unwrap_err();
        assert!(matches!(err, RpcErr::PrunedHistoryUnavailable(_)));

        let ok_req: RpcRequest = serde_json::from_value(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_getUncleByBlockNumberAndIndex",
            "params": ["0x64", "0x0"]
        }))
        .unwrap();
        assert_eq!(
            handle_get_uncle_null_raw(&ok_req, &store).unwrap(),
            Bytes::from_static(b"null")
        );
    }
}
