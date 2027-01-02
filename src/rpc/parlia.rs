//! `parlia_*` JSON-RPC namespace compatible with `go-bsc` and `reth-bsc`:
//! - `parlia_getSnapshot`, `parlia_getSnapshotAtHash`
//! - `parlia_getValidators`, `parlia_getValidatorsAtHash`
//! - `parlia_getSigners`, `parlia_getSignersAtHash`
//! - `parlia_getJustifiedNumberAndHash`
//! - `parlia_getFinalizedNumberAndHash`

use std::str::FromStr;

use ethereum_types::H256;
use ethrex_rpc::{RpcErr, utils::RpcRequest};
use serde_json::{Value, json};

use crate::{
    consensus::parlia::{Snapshot, SnapshotProvider},
    shared::BscNodeContext,
};

pub fn handle_parlia_rpc(req: &RpcRequest, ctx: &BscNodeContext) -> Result<Value, RpcErr> {
    match req.method.as_str() {
        "parlia_getSnapshot" => {
            ensure_max_params(req, 1)?;
            let hash = resolve_block_param_hash(req, 0, ctx)?;
            let snap = load_snapshot(hash, ctx)?;
            Ok(snapshot_to_rpc_json(&snap))
        }
        "parlia_getSnapshotAtHash" => {
            ensure_max_params(req, 1)?;
            let hash = parse_hash_param(req, 0)?;
            let snap = load_snapshot(hash, ctx)?;
            Ok(snapshot_to_rpc_json(&snap))
        }
        "parlia_getValidators" | "parlia_getSigners" => {
            ensure_max_params(req, 1)?;
            let hash = resolve_block_param_hash(req, 0, ctx)?;
            let snap = load_snapshot(hash, ctx)?;
            Ok(validators_to_rpc_json(&snap))
        }
        "parlia_getValidatorsAtHash" | "parlia_getSignersAtHash" => {
            ensure_max_params(req, 1)?;
            let hash = parse_hash_param(req, 0)?;
            let snap = load_snapshot(hash, ctx)?;
            Ok(validators_to_rpc_json(&snap))
        }
        "parlia_getJustifiedNumberAndHash" => {
            ensure_max_params(req, 1)?;
            let hash = resolve_optional_block_param_hash(req, 0, ctx)?;
            let snap = load_snapshot(hash, ctx)?;
            let (num, j_hash) = if snap.vote_data.target_hash.is_zero() {
                (0, ctx.chain_spec.genesis_hash())
            } else {
                (snap.vote_data.target_number, snap.vote_data.target_hash)
            };
            Ok(json!({
                "blockNumber": format!("0x{num:x}"),
                "blockHash": format!("{j_hash:#x}"),
            }))
        }
        "parlia_getFinalizedNumberAndHash" => {
            ensure_max_params(req, 1)?;
            let hash = resolve_optional_block_param_hash(req, 0, ctx)?;
            let snap = load_snapshot(hash, ctx)?;
            let (num, f_hash) = if snap.vote_data.source_hash.is_zero() {
                (0, ctx.chain_spec.genesis_hash())
            } else {
                (snap.vote_data.source_number, snap.vote_data.source_hash)
            };
            Ok(json!({
                "blockNumber": format!("0x{num:x}"),
                "blockHash": format!("{f_hash:#x}"),
            }))
        }
        other => Err(RpcErr::MethodNotFound(other.to_string())),
    }
}

fn ensure_max_params(req: &RpcRequest, max: usize) -> Result<(), RpcErr> {
    if let Some(params) = req.params.as_deref()
        && params.len() > max
    {
        return Err(RpcErr::BadParams(format!(
            "Expected at most {max} param(s) and {} were provided",
            params.len()
        )));
    }
    Ok(())
}

fn load_snapshot(hash: H256, ctx: &BscNodeContext) -> Result<Snapshot, RpcErr> {
    if ctx
        .store
        .get_block_header_by_hash(hash)
        .map_err(|e| RpcErr::Internal(e.to_string()))?
        .is_none()
    {
        return Err(RpcErr::ResourceNotFound(format!(
            "block {hash:#x} not found"
        )));
    }
    ctx.snapshot_provider
        .snapshot(hash)
        .map_err(|e| RpcErr::Internal(e.to_string()))?
        .ok_or_else(|| RpcErr::Internal(format!("Parlia snapshot not found for {hash:#x}")))
}

fn snapshot_to_rpc_json(snap: &Snapshot) -> Value {
    serde_json::to_value(snap).unwrap_or(Value::Null)
}

fn validators_to_rpc_json(snap: &Snapshot) -> Value {
    let addrs: Vec<String> = snap.validators.iter().map(|a| format!("{a:#x}")).collect();
    json!(addrs)
}

pub(crate) fn parse_hash_param(req: &RpcRequest, index: usize) -> Result<H256, RpcErr> {
    let raw = req
        .params
        .as_ref()
        .and_then(|p| p.get(index))
        .ok_or_else(|| RpcErr::MissingParam(format!("param[{index}] blockHash")))?;
    let s: String =
        serde_json::from_str(raw.get()).map_err(|e| RpcErr::BadParams(e.to_string()))?;
    let hex_s = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .ok_or_else(|| RpcErr::BadParams(format!("invalid H256 {s}: missing 0x prefix")))?;
    H256::from_str(hex_s).map_err(|e| RpcErr::BadParams(format!("invalid H256 {s}: {e}")))
}

pub(crate) fn resolve_optional_block_param_hash(
    req: &RpcRequest,
    index: usize,
    ctx: &BscNodeContext,
) -> Result<H256, RpcErr> {
    if req.params.as_ref().is_none_or(|p| p.len() <= index) {
        return latest_canonical_hash(ctx);
    }
    resolve_block_param_hash(req, index, ctx)
}

pub(crate) fn resolve_block_param_hash(
    req: &RpcRequest,
    index: usize,
    ctx: &BscNodeContext,
) -> Result<H256, RpcErr> {
    let Some(raw) = req.params.as_ref().and_then(|p| p.get(index)) else {
        return latest_canonical_hash(ctx);
    };
    let val: Value =
        serde_json::from_str(raw.get()).map_err(|e| RpcErr::BadParams(e.to_string()))?;

    match val {
        Value::Null | Value::Number(_) => Err(RpcErr::BadParams(
            "block number/hash parameter must be a hex string, tag, or EIP-1898 object".into(),
        )),
        Value::String(tag) => resolve_tag_or_hex(&tag, ctx),
        Value::Object(obj) => {
            if obj.contains_key("blockHash") && obj.contains_key("blockNumber") {
                return Err(RpcErr::BadParams(
                    "cannot specify both blockHash and blockNumber".into(),
                ));
            }
            let require_canonical = match obj.get("requireCanonical") {
                Some(Value::Bool(b)) => *b,
                Some(_) => {
                    return Err(RpcErr::BadParams(
                        "EIP-1898 `requireCanonical` must be a boolean".into(),
                    ));
                }
                None => false,
            };
            if let Some(Value::String(bh)) = obj.get("blockHash") {
                let hex_s = bh
                    .strip_prefix("0x")
                    .or_else(|| bh.strip_prefix("0X"))
                    .ok_or_else(|| RpcErr::BadParams("blockHash missing 0x prefix".into()))?;
                let hash = H256::from_str(hex_s).map_err(|e| RpcErr::BadParams(e.to_string()))?;
                if require_canonical {
                    let Some(hdr) = ctx
                        .store
                        .get_block_header_by_hash(hash)
                        .map_err(|e| RpcErr::Internal(e.to_string()))?
                    else {
                        return Err(RpcErr::ResourceNotFound(format!(
                            "block {hash:#x} not found"
                        )));
                    };
                    let canonical = ctx
                        .store
                        .get_canonical_block_hash_sync(hdr.number)
                        .map_err(|e| RpcErr::Internal(e.to_string()))?;
                    if canonical != Some(hash) {
                        return Err(RpcErr::ServerError(format!(
                            "hash {hash:#x} is not currently canonical"
                        )));
                    }
                }
                Ok(hash)
            } else if let Some(Value::String(bn)) = obj.get("blockNumber") {
                resolve_tag_or_block_number(bn, ctx)
            } else {
                Err(RpcErr::BadParams("invalid EIP-1898 block specifier".into()))
            }
        }
        _ => Err(RpcErr::BadParams("unsupported block parameter".into())),
    }
}

fn resolve_tag_or_hex(tag: &str, ctx: &BscNodeContext) -> Result<H256, RpcErr> {
    if (tag.starts_with("0x") || tag.starts_with("0X")) && tag.len() == 66 {
        return H256::from_str(&tag[2..]).map_err(|e| RpcErr::BadParams(e.to_string()));
    }
    resolve_tag_or_block_number(tag, ctx)
}

/// Strict `go-bsc` `rpc.BlockNumber` parser: accepts `"latest"`, `"pending"`, `"earliest"`,
/// `"safe"`, `"finalized"`, or a canonical `"0x"`-prefixed hex quantity (no leading zeros,
/// fitting in `i64::MAX as u64`). Rejects `null`, bare JSON numbers, decimal strings, and hashes.
pub(crate) fn parse_strict_block_number(
    raw: &serde_json::value::RawValue,
    ctx: &BscNodeContext,
) -> Result<(String, u64), RpcErr> {
    let val: Value =
        serde_json::from_str(raw.get()).map_err(|e| RpcErr::BadParams(e.to_string()))?;
    let Value::String(tag) = val else {
        return Err(RpcErr::BadParams(
            "block number must be a hex string or block tag".into(),
        ));
    };
    let num = match tag.as_str() {
        "latest" | "pending" => ctx.store.get_latest_block_number().unwrap_or(0),
        "earliest" => ctx.store.get_earliest_block_number_sync().unwrap_or(0),
        "safe" => ctx
            .store
            .get_safe_block_number_sync()
            .ok()
            .flatten()
            .or_else(|| {
                latest_canonical_hash(ctx).ok().and_then(|head| {
                    ctx.snapshot_provider
                        .snapshot(head)
                        .ok()
                        .flatten()
                        .map(|s| s.vote_data.target_number)
                })
            })
            .unwrap_or(0),
        "finalized" => ctx
            .store
            .get_finalized_block_number_sync()
            .ok()
            .flatten()
            .or_else(|| {
                latest_canonical_hash(ctx).ok().and_then(|head| {
                    ctx.snapshot_provider
                        .snapshot(head)
                        .ok()
                        .flatten()
                        .map(|s| s.vote_data.source_number)
                })
            })
            .unwrap_or(0),
        hex_str => {
            let digits = hex_str
                .strip_prefix("0x")
                .or_else(|| hex_str.strip_prefix("0X"))
                .ok_or_else(|| RpcErr::BadParams(format!("invalid block number: {hex_str}")))?;
            if digits.is_empty()
                || digits.len() > 16
                || (digits.len() > 1 && digits.starts_with('0'))
            {
                return Err(RpcErr::BadParams(format!("invalid block number: {hex_str}")));
            }
            let parsed = u64::from_str_radix(digits, 16)
                .map_err(|_| RpcErr::BadParams(format!("invalid block number: {hex_str}")))?;
            if parsed > i64::MAX as u64 {
                return Err(RpcErr::BadParams(format!(
                    "block number overflows int64: {hex_str}"
                )));
            }
            parsed
        }
    };
    Ok((tag, num))
}

fn resolve_tag_or_block_number(tag: &str, ctx: &BscNodeContext) -> Result<H256, RpcErr> {
    match tag {
        "latest" | "pending" => latest_canonical_hash(ctx),
        "earliest" => {
            let earliest_num = ctx.store.get_earliest_block_number_sync().unwrap_or(0);
            ctx.store
                .get_canonical_block_hash_sync(earliest_num)
                .ok()
                .flatten()
                .ok_or_else(|| {
                    RpcErr::Internal(format!("missing earliest canonical block #{earliest_num}"))
                })
        }
        "safe" => {
            let head = latest_canonical_hash(ctx)?;
            let j = ctx
                .snapshot_provider
                .snapshot(head)
                .ok()
                .flatten()
                .map(|s| s.vote_data.target_hash)
                .unwrap_or_default();
            Ok(if j.is_zero() {
                ctx.chain_spec.genesis_hash()
            } else {
                j
            })
        }
        "finalized" => {
            let head = latest_canonical_hash(ctx)?;
            let f = ctx
                .snapshot_provider
                .snapshot(head)
                .ok()
                .flatten()
                .map(|s| s.vote_data.source_hash)
                .unwrap_or_default();
            Ok(if f.is_zero() {
                ctx.chain_spec.genesis_hash()
            } else {
                f
            })
        }
        hex_str => {
            let digits = hex_str
                .strip_prefix("0x")
                .or_else(|| hex_str.strip_prefix("0X"))
                .ok_or_else(|| RpcErr::BadParams(format!("invalid block number: {hex_str}")))?;
            if digits.is_empty()
                || digits.len() > 16
                || (digits.len() > 1 && digits.starts_with('0'))
            {
                return Err(RpcErr::BadParams(format!("invalid block number: {hex_str}")));
            }
            let num = u64::from_str_radix(digits, 16)
                .map_err(|_| RpcErr::BadParams(format!("invalid block number: {hex_str}")))?;
            if num > i64::MAX as u64 {
                return Err(RpcErr::BadParams(format!(
                    "block number overflows int64: {hex_str}"
                )));
            }
            canonical_hash_at_number(num, ctx)
        }
    }
}

pub(crate) fn latest_canonical_hash(ctx: &BscNodeContext) -> Result<H256, RpcErr> {
    let latest = ctx
        .store
        .get_latest_block_number()
        .map_err(|e| RpcErr::Internal(e.to_string()))?;
    canonical_hash_at_number(latest, ctx)
}

pub(crate) fn canonical_hash_at_number(num: u64, ctx: &BscNodeContext) -> Result<H256, RpcErr> {
    let hdr = ctx
        .store
        .get_block_header(num)
        .map_err(|e| RpcErr::Internal(e.to_string()))?
        .ok_or_else(|| RpcErr::ResourceNotFound(format!("block #{num} not found")))?;
    Ok(hdr.hash())
}
