//! BSC-specific `eth_*` and `admin_*` JSON-RPC extensions:
//! - `eth_coinbase`, `eth_health`
//! - `eth_getFinalizedBlock`, `eth_getFinalizedHeader`
//! - `eth_getHeaderByNumber`, `eth_getHeaderByHash`
//! - `milliTimestamp` enrichment on `eth_getBlockByNumber`, `eth_getBlockByHash`,
//!   `eth_getHeaderByNumber`, and `eth_getHeaderByHash`
//! - `admin_nodeInfo` `protocols.bsc` enrichment

use std::str::FromStr;

use ethereum_types::H256;
use ethrex_common::types::BlockHeader;
use ethrex_rpc::{
    RpcApiContext, RpcErr, dispatch_builtin_request_value,
    utils::RpcRequest,
};
use serde_json::{Value, json, value::RawValue};

use crate::{
    consensus::parlia::{SnapshotProvider, util::calculate_millisecond_timestamp},
    evm::precompiles::cas20::info::{InfoError, StoreProviderHost, TokenInfo, token_info_at},
    hardforks::BscHardforks,
    shared::BscNodeContext,
};

use super::parlia::{latest_canonical_hash, parse_hash_param, resolve_block_param_hash};

/// Maximum number of CAS20 tokens queried in one `eth_getCAS20TokenInfoBatch` call.
pub const CAS20_BATCH_LIMIT: usize = 20;

/// Handles pure BSC `eth_*` methods or enriches built-in `ethrex-rpc` block/admin responses.
pub async fn handle_bsc_eth_or_admin_rpc(
    req: &RpcRequest,
    api_ctx: &RpcApiContext,
    bsc_ctx: &BscNodeContext,
) -> Option<Result<Value, RpcErr>> {
    match req.method.as_str() {
        "eth_coinbase" => Some(Ok(json!(format!("{:#x}", bsc_ctx.mining.etherbase())))),
        "eth_health" => Some(Ok(json!(true))),
        "eth_getCAS20TokenInfo" => Some(handle_get_cas20_token_info(req, bsc_ctx)),
        "eth_getCAS20TokenInfoBatch" => Some(handle_get_cas20_token_info_batch(req, bsc_ctx)),
        "eth_getHeaderByNumber" => Some(handle_get_header_by_number(req, bsc_ctx)),
        "eth_getHeaderByHash" => Some(handle_get_header_by_hash(req, bsc_ctx)),
        "eth_getFinalizedHeader" => Some(handle_get_finalized_header(req, bsc_ctx)),
        "eth_getFinalizedBlock" => Some(handle_get_finalized_block(req, api_ctx, bsc_ctx).await),
        "eth_getBlockByNumber" | "eth_getBlockByHash" => {
            Some(enrich_block_response_with_milli_timestamp(req, api_ctx, bsc_ctx).await)
        }
        "admin_nodeInfo" => Some(enrich_admin_node_info(req, api_ctx, bsc_ctx).await),
        _ => None,
    }
}

fn handle_get_cas20_token_info(
    req: &RpcRequest,
    bsc_ctx: &BscNodeContext,
) -> Result<Value, RpcErr> {
    let raw_addr = req
        .params
        .as_ref()
        .and_then(|p| p.first())
        .ok_or_else(|| RpcErr::BadParams("missing CAS20 token address".into()))?;
    let addr: alloy_primitives::Address =
        serde_json::from_str(raw_addr.get()).map_err(|e| RpcErr::BadParams(e.to_string()))?;
    let info = read_cas20_token_infos(&[addr], req, 1, bsc_ctx)?
        .pop()
        .flatten()
        .ok_or_else(|| RpcErr::Internal(InfoError::NotToken.to_string()))?;
    serde_json::to_value(info).map_err(|e| RpcErr::Internal(e.to_string()))
}

fn handle_get_cas20_token_info_batch(
    req: &RpcRequest,
    bsc_ctx: &BscNodeContext,
) -> Result<Value, RpcErr> {
    let raw_addrs = req
        .params
        .as_ref()
        .and_then(|p| p.first())
        .ok_or_else(|| RpcErr::BadParams("missing CAS20 token address list".into()))?;
    let addrs: Vec<alloy_primitives::Address> =
        serde_json::from_str(raw_addrs.get()).map_err(|e| RpcErr::BadParams(e.to_string()))?;
    if addrs.len() > CAS20_BATCH_LIMIT {
        return Err(RpcErr::BadParams(format!(
            "batch of {} exceeds the limit of {CAS20_BATCH_LIMIT}",
            addrs.len()
        )));
    }
    let infos = read_cas20_token_infos(&addrs, req, 1, bsc_ctx)?;
    serde_json::to_value(infos).map_err(|e| RpcErr::Internal(e.to_string()))
}

fn read_cas20_token_infos(
    addresses: &[alloy_primitives::Address],
    req: &RpcRequest,
    block_param_idx: usize,
    bsc_ctx: &BscNodeContext,
) -> Result<Vec<Option<TokenInfo>>, RpcErr> {
    let block_hash = resolve_block_param_hash(req, block_param_idx, bsc_ctx)?;
    let header = bsc_ctx
        .store
        .get_block_header_by_hash(block_hash)
        .map_err(|e| RpcErr::Internal(format!("failed to load header: {e}")))?
        .ok_or_else(|| RpcErr::BadParams("block not found".into()))?;
    if !bsc_ctx
        .chain_spec
        .is_jenner_active_at_timestamp(header.number, header.timestamp)
    {
        return Err(RpcErr::BadParams("CAS20 is not active at this block".into()));
    }
    let mut host = StoreProviderHost {
        store: &bsc_ctx.store,
        block_hash,
        state_root: header.state_root,
        time: header.timestamp,
        chain_id: bsc_ctx.chain_spec.chain_id,
    };
    addresses
        .iter()
        .map(|&addr| match token_info_at(&mut host, addr) {
            Ok(info) => Ok(Some(info)),
            Err(InfoError::NotToken) => Ok(None),
            Err(e @ InfoError::StringTooLong) => Err(RpcErr::BadParams(e.to_string())),
            Err(e @ InfoError::State(_)) => Err(RpcErr::Internal(e.to_string())),
        })
        .collect()
}

fn handle_get_header_by_number(req: &RpcRequest, bsc_ctx: &BscNodeContext) -> Result<Value, RpcErr> {
    let hash = match resolve_block_param_hash(req, 0, bsc_ctx) {
        Ok(h) => h,
        Err(_) => return Ok(Value::Null),
    };
    let Some(header) = bsc_ctx
        .store
        .get_block_header_by_hash(hash)
        .map_err(|e| RpcErr::Internal(e.to_string()))?
    else {
        return Ok(Value::Null);
    };
    Ok(header_to_rpc_json(&header, hash, bsc_ctx))
}

fn handle_get_header_by_hash(req: &RpcRequest, bsc_ctx: &BscNodeContext) -> Result<Value, RpcErr> {
    let hash = parse_hash_param(req, 0)?;
    let Some(header) = bsc_ctx
        .store
        .get_block_header_by_hash(hash)
        .map_err(|e| RpcErr::Internal(e.to_string()))?
    else {
        return Ok(Value::Null);
    };
    Ok(header_to_rpc_json(&header, hash, bsc_ctx))
}

fn handle_get_finalized_header(
    req: &RpcRequest,
    bsc_ctx: &BscNodeContext,
) -> Result<Value, RpcErr> {
    let verified_num = parse_verified_num_param(req, 0)?;
    let target_hash = resolve_finalized_at_depth(verified_num, bsc_ctx)?;
    let Some(header) = bsc_ctx
        .store
        .get_block_header_by_hash(target_hash)
        .map_err(|e| RpcErr::Internal(e.to_string()))?
    else {
        return Ok(Value::Null);
    };
    Ok(header_to_rpc_json(&header, target_hash, bsc_ctx))
}

async fn handle_get_finalized_block(
    req: &RpcRequest,
    api_ctx: &RpcApiContext,
    bsc_ctx: &BscNodeContext,
) -> Result<Value, RpcErr> {
    let verified_num = parse_verified_num_param(req, 0)?;
    let full_tx = req
        .params
        .as_ref()
        .and_then(|p| p.get(1))
        .and_then(|raw| serde_json::from_str::<bool>(raw.get()).ok())
        .unwrap_or(false);
    let target_hash = resolve_finalized_at_depth(verified_num, bsc_ctx)?;

    let hash_raw = RawValue::from_string(format!("\"{target_hash:#x}\"")).unwrap();
    let full_raw = RawValue::from_string(full_tx.to_string()).unwrap();
    let sub_req = RpcRequest {
        id: req.id.clone(),
        jsonrpc: req.jsonrpc.clone(),
        method: "eth_getBlockByHash".to_string(),
        params: Some(vec![hash_raw, full_raw]),
    };
    enrich_block_response_with_milli_timestamp(&sub_req, api_ctx, bsc_ctx).await
}

fn parse_verified_num_param(req: &RpcRequest, index: usize) -> Result<u64, RpcErr> {
    let Some(raw) = req.params.as_ref().and_then(|p| p.get(index)) else {
        return Ok(2);
    };
    let val: Value =
        serde_json::from_str(raw.get()).map_err(|e| RpcErr::BadParams(e.to_string()))?;
    match val {
        Value::Number(n) => n
            .as_u64()
            .ok_or_else(|| RpcErr::BadParams("invalid verifiedNum".into())),
        Value::String(s) => {
            if let Some(hex_s) = s.strip_prefix("0x") {
                u64::from_str_radix(hex_s, 16).map_err(|e| RpcErr::BadParams(e.to_string()))
            } else {
                s.parse::<u64>().map_err(|e| RpcErr::BadParams(e.to_string()))
            }
        }
        _ => Err(RpcErr::BadParams("invalid verifiedNum parameter".into())),
    }
}

/// Resolves the highest block guaranteed by at least `verified_num` validator confirmations or
/// Plato Fast Finality (`max(fast_finalized_height, head_height - verified_num)`).
fn resolve_finalized_at_depth(verified_num: u64, bsc_ctx: &BscNodeContext) -> Result<H256, RpcErr> {
    let head_hash = latest_canonical_hash(bsc_ctx)?;
    let head_hdr = bsc_ctx
        .store
        .get_block_header_by_hash(head_hash)
        .map_err(|e| RpcErr::Internal(e.to_string()))?
        .ok_or_else(|| RpcErr::Internal("missing head header".into()))?;

    let snap = bsc_ctx
        .snapshot_provider
        .snapshot(head_hash)
        .map_err(|e| RpcErr::Internal(e.to_string()))?;
    let ff_num = snap.as_ref().map(|s| s.get_finalized_number()).unwrap_or(0);
    let prob_num = head_hdr.number.saturating_sub(verified_num);
    let best_num = ff_num.max(prob_num).min(head_hdr.number);

    let hdr = bsc_ctx
        .store
        .get_block_header(best_num)
        .map_err(|e| RpcErr::Internal(e.to_string()))?
        .ok_or_else(|| RpcErr::Internal(format!("missing canonical header #{best_num}")))?;
    Ok(hdr.hash())
}

async fn enrich_block_response_with_milli_timestamp(
    req: &RpcRequest,
    api_ctx: &RpcApiContext,
    bsc_ctx: &BscNodeContext,
) -> Result<Value, RpcErr> {
    let mut val = dispatch_builtin_request_value(req, api_ctx).await?;
    if let Value::Object(ref mut obj) = val
        && let Some(Value::String(hash_str)) = obj.get("hash").cloned()
        && let Ok(hash) = H256::from_str(hash_str.trim_start_matches("0x"))
        && let Ok(Some(hdr)) = bsc_ctx.store.get_block_header_by_hash(hash)
    {
        let ms = calculate_millisecond_timestamp(&hdr);
        obj.insert("milliTimestamp".to_string(), json!(format!("0x{ms:x}")));
        if let Ok(Some(td)) = bsc_ctx.store.get_block_total_difficulty(hash) {
            obj.insert("totalDifficulty".to_string(), json!(format!("{td:#x}")));
        }
    }
    Ok(val)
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

fn header_to_rpc_json(header: &BlockHeader, hash: H256, bsc_ctx: &BscNodeContext) -> Value {
    let ms = calculate_millisecond_timestamp(header);
    let td = bsc_ctx
        .store
        .get_block_total_difficulty(hash)
        .ok()
        .flatten()
        .unwrap_or(header.difficulty);
    let mut obj = serde_json::Map::new();
    obj.insert("hash".into(), json!(format!("{hash:#x}")));
    obj.insert("parentHash".into(), json!(format!("{:#x}", header.parent_hash)));
    obj.insert("sha3Uncles".into(), json!(format!("{:#x}", header.ommers_hash)));
    obj.insert("miner".into(), json!(format!("{:#x}", header.coinbase)));
    obj.insert("stateRoot".into(), json!(format!("{:#x}", header.state_root)));
    obj.insert(
        "transactionsRoot".into(),
        json!(format!("{:#x}", header.transactions_root)),
    );
    obj.insert(
        "receiptsRoot".into(),
        json!(format!("{:#x}", header.receipts_root)),
    );
    obj.insert("logsBloom".into(), json!(format!("{:#x}", header.logs_bloom)));
    obj.insert("difficulty".into(), json!(format!("{:#x}", header.difficulty)));
    obj.insert("totalDifficulty".into(), json!(format!("{td:#x}")));
    obj.insert("number".into(), json!(format!("0x{:x}", header.number)));
    obj.insert("gasLimit".into(), json!(format!("0x{:x}", header.gas_limit)));
    obj.insert("gasUsed".into(), json!(format!("0x{:x}", header.gas_used)));
    obj.insert("timestamp".into(), json!(format!("0x{:x}", header.timestamp)));
    obj.insert("milliTimestamp".into(), json!(format!("0x{ms:x}")));
    obj.insert(
        "extraData".into(),
        json!(format!("0x{}", hex::encode(&header.extra_data))),
    );
    obj.insert("mixHash".into(), json!(format!("{:#x}", header.prev_randao)));
    obj.insert("nonce".into(), json!(format!("0x{:016x}", header.nonce)));
    if let Some(bf) = header.base_fee_per_gas {
        obj.insert("baseFeePerGas".into(), json!(format!("0x{bf:x}")));
    }
    if let Some(wr) = header.withdrawals_root {
        obj.insert("withdrawalsRoot".into(), json!(format!("{wr:#x}")));
    }
    if let Some(bgu) = header.blob_gas_used {
        obj.insert("blobGasUsed".into(), json!(format!("0x{bgu:x}")));
    }
    if let Some(ebg) = header.excess_blob_gas {
        obj.insert("excessBlobGas".into(), json!(format!("0x{ebg:x}")));
    }
    if let Some(pbbr) = header.parent_beacon_block_root {
        obj.insert("parentBeaconBlockRoot".into(), json!(format!("{pbbr:#x}")));
    }
    if let Some(rh) = header.requests_hash {
        obj.insert("requestsHash".into(), json!(format!("{rh:#x}")));
    }
    Value::Object(obj)
}
