//! BSC JSON-RPC handler (`BscRpcHandler`) implementing [`ethrex_rpc::CustomRpcHandler`].

pub mod eth_ext;
pub mod miner;
pub mod parlia;

use std::{future::Future, pin::Pin};

use ethrex_rpc::{CustomRpcHandler, RpcApiContext, RpcErr, utils::RpcRequest};
use serde_json::Value;

use crate::shared::BscNodeContext;

/// Intercepts `parlia_*`, `miner_*`, and BSC-extended `eth_*` / `admin_*` JSON-RPC calls, falling
/// through (`None`) to `ethrex-rpc` for all standard `eth_*`, `net_*`, `web3_*`, `txpool_*`, and
/// `debug_*` methods.
#[derive(Debug, Clone)]
pub struct BscRpcHandler {
    ctx: BscNodeContext,
}

impl BscRpcHandler {
    pub fn new(ctx: BscNodeContext) -> Self {
        Self { ctx }
    }
}

impl CustomRpcHandler for BscRpcHandler {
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
