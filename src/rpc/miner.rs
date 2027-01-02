//! `miner_*` JSON-RPC namespace controlling the PoSA validator block producer:
//! - `miner_start`, `miner_stop`, `miner_mining`
//! - `miner_setEtherbase`, `miner_setExtra`, `miner_setGasPrice`, `miner_setGasLimit`

use std::str::FromStr;

use bytes::Bytes;
use ethereum_types::{Address, U256};
use ethrex_rpc::{RpcErr, utils::RpcRequest};
use serde_json::{Value, json};

use crate::{consensus::parlia::EXTRA_VANITY_LEN, shared::BscNodeContext};

pub fn handle_miner_rpc(req: &RpcRequest, ctx: &BscNodeContext) -> Result<Value, RpcErr> {
    match req.method.as_str() {
        "miner_start" => {
            if let Some(params) = req.params.as_deref()
                && !params.is_empty()
            {
                return Err(RpcErr::BadParams(format!(
                    "Expected no params and {} were provided",
                    params.len()
                )));
            }
            ctx.mining.set_mining(true);
            Ok(json!(true))
        }
        "miner_stop" => {
            if let Some(params) = req.params.as_deref()
                && !params.is_empty()
            {
                return Err(RpcErr::BadParams(format!(
                    "Expected no params and {} were provided",
                    params.len()
                )));
            }
            ctx.mining.set_mining(false);
            Ok(json!(true))
        }
        "miner_mining" => {
            if let Some(params) = req.params.as_deref()
                && !params.is_empty()
            {
                return Err(RpcErr::BadParams(format!(
                    "Expected no params and {} were provided",
                    params.len()
                )));
            }
            Ok(json!(ctx.mining.is_mining()))
        }
        "miner_setEtherbase" => {
            let s = first_string_param(req, "etherbase")?;
            let addr = Address::from_str(s.trim_start_matches("0x"))
                .or_else(|_| Address::from_str(&s))
                .map_err(|e| RpcErr::BadParams(format!("invalid address {s}: {e}")))?;
            ctx.mining.set_etherbase(addr);
            Ok(json!(true))
        }
        "miner_setExtra" => {
            let s = first_string_param(req, "extra")?;
            let raw = if let Some(hex_s) = s.strip_prefix("0x") {
                hex::decode(hex_s).map_err(|e| RpcErr::BadParams(format!("invalid hex extra: {e}")))?
            } else {
                s.into_bytes()
            };
            if raw.len() > EXTRA_VANITY_LEN {
                return Err(RpcErr::BadParams(format!(
                    "extra vanity data length {} exceeds {EXTRA_VANITY_LEN} bytes",
                    raw.len()
                )));
            }
            ctx.mining.set_extra_data(Bytes::from(raw));
            Ok(json!(true))
        }
        "miner_setGasPrice" => {
            let price = first_u256_param(req, "gasPrice")?;
            ctx.mining.set_min_gas_price(price);
            Ok(json!(true))
        }
        "miner_setGasLimit" => {
            let price = first_u256_param(req, "gasLimit")?;
            let limit = u64::try_from(price).map_err(|_| {
                RpcErr::BadParams(format!("gasLimit overflows u64: {price}"))
            })?;
            if limit > (i64::MAX as u64) {
                return Err(RpcErr::BadParams(format!(
                    "gasLimit exceeds maximum {}: {limit}",
                    i64::MAX
                )));
            }
            if limit != 0 && limit < 5_000 {
                return Err(RpcErr::BadParams(format!(
                    "gasLimit must be 0 or >= 5000, got {limit}"
                )));
            }
            ctx.mining.set_target_gas_limit(limit);
            Ok(json!(true))
        }
        other => Err(RpcErr::MethodNotFound(other.to_string())),
    }
}

fn first_string_param(req: &RpcRequest, name: &str) -> Result<String, RpcErr> {
    let params = req
        .params
        .as_deref()
        .ok_or_else(|| RpcErr::MissingParam(name.to_string()))?;
    if params.len() != 1 {
        return Err(RpcErr::BadParams(format!(
            "Expected 1 param and {} were provided",
            params.len()
        )));
    }
    serde_json::from_str(params[0].get()).map_err(|e| RpcErr::BadParams(e.to_string()))
}

fn first_u256_param(req: &RpcRequest, name: &str) -> Result<U256, RpcErr> {
    let raw = req
        .params
        .as_ref()
        .and_then(|p| p.first())
        .ok_or_else(|| RpcErr::MissingParam(name.to_string()))?;
    let val: Value =
        serde_json::from_str(raw.get()).map_err(|e| RpcErr::BadParams(e.to_string()))?;
    match val {
        Value::Number(n) => n
            .as_u64()
            .map(U256::from)
            .ok_or_else(|| RpcErr::BadParams(format!("invalid numeric {name}"))),
        Value::String(s) => {
            if let Some(hex_s) = s.strip_prefix("0x") {
                U256::from_str_radix(hex_s, 16).map_err(|e| RpcErr::BadParams(e.to_string()))
            } else {
                U256::from_dec_str(&s).map_err(|e| RpcErr::BadParams(e.to_string()))
            }
        }
        _ => Err(RpcErr::BadParams(format!("invalid {name} parameter"))),
    }
}
