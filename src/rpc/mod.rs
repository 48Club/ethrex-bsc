//! BSC JSON-RPC handler (`BscRpcHandler`) implementing [`ethrex_rpc::CustomRpcHandler`].

pub mod eth_ext;
pub mod gpo;
pub mod miner;
pub mod parlia;

use std::{collections::HashSet, future::Future, pin::Pin, sync::Arc, time::Duration};

use bytes::Bytes;
use ethrex_rpc::{CustomRpcHandler, RpcApiContext, RpcErr, RpcNamespace, utils::RpcRequest};
use serde_json::{Value, json};

use crate::shared::BscNodeContext;

use self::{
    eth_ext::{
        Cas20InfoCache, handle_get_cas20_token_info_batch_raw, handle_get_cas20_token_info_raw,
        handle_get_uncle_null_raw,
    },
    gpo::{BscGasPriceOracle, BscGpoConfig},
};

/// Intercepts `parlia_*`, `miner_*`, and BSC-extended `eth_*` / `admin_*` JSON-RPC calls, falling
/// through (`None`) to `ethrex-rpc` for all standard `eth_*`, `net_*`, `web3_*`, `txpool_*`, and
/// `debug_*` methods.
#[derive(Debug, Clone)]
pub struct BscRpcHandler {
    ctx: BscNodeContext,
    cas20_cache: Arc<Cas20InfoCache>,
    gpo: Arc<BscGasPriceOracle>,
    ws_allowed_namespaces: Option<Arc<HashSet<RpcNamespace>>>,
    cors_domains: Option<Vec<String>>,
    ws_origins: Option<Vec<String>>,
    rpc_evm_timeout: Duration,
}

impl BscRpcHandler {
    pub fn new(ctx: BscNodeContext) -> Self {
        Self::with_options(
            ctx,
            BscGpoConfig::default(),
            None,
            Some(Vec::new()),
            Duration::from_secs(5),
        )
    }

    pub fn with_options(
        ctx: BscNodeContext,
        gpo_cfg: BscGpoConfig,
        ws_allowed_namespaces: Option<HashSet<RpcNamespace>>,
        cors_domains: Option<Vec<String>>,
        rpc_evm_timeout: Duration,
    ) -> Self {
        Self {
            ctx,
            cas20_cache: Arc::new(Cas20InfoCache::new()),
            gpo: Arc::new(BscGasPriceOracle::new(gpo_cfg)),
            ws_allowed_namespaces: ws_allowed_namespaces.map(Arc::new),
            cors_domains,
            ws_origins: Some(Vec::new()),
            rpc_evm_timeout,
        }
    }

    pub fn with_ws_origins(mut self, ws_origins: Option<Vec<String>>) -> Self {
        self.ws_origins = ws_origins;
        self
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
            "eth_health" => {
                if let Some(params) = req.params.as_deref()
                    && !params.is_empty()
                {
                    return Some(Err(RpcErr::BadParams(format!(
                        "Expected no params and {} were provided",
                        params.len()
                    ))));
                }
                Some(Ok(Bytes::from_static(b"true")))
            }
            "eth_accounts" => {
                if let Some(params) = req.params.as_deref()
                    && !params.is_empty()
                {
                    return Some(Err(RpcErr::BadParams(format!(
                        "Expected no params and {} were provided",
                        params.len()
                    ))));
                }
                Some(Ok(Bytes::from_static(b"[]")))
            }
            "eth_mining" => {
                if let Some(params) = req.params.as_deref()
                    && !params.is_empty()
                {
                    return Some(Err(RpcErr::BadParams(format!(
                        "Expected no params and {} were provided",
                        params.len()
                    ))));
                }
                let out = if self.ctx.mining.is_mining() {
                    Bytes::from_static(b"true")
                } else {
                    Bytes::from_static(b"false")
                };
                Some(Ok(out))
            }
            "eth_getUncleByBlockNumberAndIndex" | "eth_getUncleByBlockHashAndIndex" => {
                Some(handle_get_uncle_null_raw(req))
            }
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
                | "eth_etherbase"
                | "eth_gasPrice"
                | "eth_maxPriorityFeePerGas"
                | "eth_config"
                | "eth_getFinalizedHeader"
                | "eth_getFinalizedBlock"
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
            match req.method.as_str() {
                "eth_gasPrice" => {
                    if let Some(params) = req.params.as_deref()
                        && !params.is_empty()
                    {
                        return Some(Err(RpcErr::BadParams(format!(
                            "Expected no params and {} were provided",
                            params.len()
                        ))));
                    }
                    return Some(
                        self.gpo
                            .suggest_gas_price(&self.ctx)
                            .await
                            .map(|p| json!(format!("{p:#x}")))
                            .map_err(RpcErr::Internal),
                    );
                }
                "eth_maxPriorityFeePerGas" => {
                    if let Some(params) = req.params.as_deref()
                        && !params.is_empty()
                    {
                        return Some(Err(RpcErr::BadParams(format!(
                            "Expected no params and {} were provided",
                            params.len()
                        ))));
                    }
                    return Some(
                        self.gpo
                            .suggest_tip_cap(&self.ctx)
                            .await
                            .map(|p| json!(format!("{p:#x}")))
                            .map_err(RpcErr::Internal),
                    );
                }
                _ => {}
            }
            eth_ext::handle_bsc_eth_or_admin_rpc(req, api_ctx, &self.ctx).await
        })
    }

    fn ws_allowed_namespaces(&self) -> Option<&Arc<HashSet<RpcNamespace>>> {
        self.ws_allowed_namespaces.as_ref()
    }

    fn cors_domains(&self) -> Option<&[String]> {
        self.cors_domains.as_deref()
    }

    fn ws_origins(&self) -> Option<&[String]> {
        self.ws_origins.as_deref()
    }

    fn http_max_body_size(&self) -> Option<usize> {
        Some(5 * 1024 * 1024)
    }

    fn ws_max_message_size(&self) -> Option<usize> {
        Some(32 * 1024 * 1024)
    }

    fn rpc_evm_timeout(&self) -> Option<Duration> {
        Some(self.rpc_evm_timeout)
    }
}
