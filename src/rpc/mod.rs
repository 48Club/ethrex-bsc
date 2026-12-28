//! BSC JSON-RPC handler (`BscRpcHandler`) implementing [`ethrex_rpc::CustomRpcHandler`].

pub mod eth_ext;
pub mod miner;
pub mod parlia;

use std::{future::Future, pin::Pin, sync::Arc};

use bytes::Bytes;
use ethrex_rpc::{CustomRpcHandler, RpcApiContext, RpcErr, utils::RpcRequest};
use serde_json::Value;

use crate::shared::BscNodeContext;

use self::eth_ext::{
    Cas20InfoCache, handle_get_cas20_token_info_batch_raw, handle_get_cas20_token_info_raw,
};

/// Intercepts `parlia_*`, `miner_*`, and BSC-extended `eth_*` / `admin_*` JSON-RPC calls, falling
/// through (`None`) to `ethrex-rpc` for all standard `eth_*`, `net_*`, `web3_*`, `txpool_*`, and
/// `debug_*` methods.
#[derive(Debug, Clone)]
pub struct BscRpcHandler {
    ctx: BscNodeContext,
    cas20_cache: Arc<Cas20InfoCache>,
}

impl BscRpcHandler {
    pub fn new(ctx: BscNodeContext) -> Self {
        Self {
            ctx,
            cas20_cache: Arc::new(Cas20InfoCache::new()),
        }
    }
}

impl CustomRpcHandler for BscRpcHandler {
    #[inline]
    fn handle_raw_sync(
        &self,
        req: &RpcRequest,
        _api_ctx: &RpcApiContext,
    ) -> Option<Result<Bytes, RpcErr>> {
        match req.method.as_str() {
            "eth_getCAS20TokenInfo" => Some(handle_get_cas20_token_info_raw(
                req,
                &self.ctx,
                &self.cas20_cache,
            )),
            "eth_getCAS20TokenInfoBatch" => Some(handle_get_cas20_token_info_batch_raw(
                req,
                &self.ctx,
                &self.cas20_cache,
            )),
            "eth_health" => Some(Ok(Bytes::from_static(b"true"))),
            _ => None,
        }
    }

    #[inline]
    fn may_intercept_async(&self, method: &str) -> bool {
        if method.starts_with("parlia_") || method.starts_with("miner_") {
            return true;
        }
        matches!(
            method,
            "eth_mining"
                | "eth_coinbase"
                | "eth_config"
                | "eth_getHeaderByNumber"
                | "eth_getHeaderByHash"
                | "eth_getFinalizedHeader"
                | "eth_getFinalizedBlock"
                | "eth_getBlockByNumber"
                | "eth_getBlockByHash"
                | "admin_nodeInfo"
        )
    }

    fn handle<'a>(
        &'a self,
        req: &'a RpcRequest,
        api_ctx: &'a RpcApiContext,
    ) -> Pin<Box<dyn Future<Output = Option<Result<Value, RpcErr>>> + Send + 'a>> {
        Box::pin(async move {
            if req.method.starts_with("parlia_") {
                return Some(parlia::handle_parlia_rpc(req, &self.ctx));
            }
            if req.method.starts_with("miner_") || req.method == "eth_mining" {
                return Some(miner::handle_miner_rpc(req, &self.ctx));
            }
            eth_ext::handle_bsc_eth_or_admin_rpc(req, api_ctx, &self.ctx).await
        })
    }
}
