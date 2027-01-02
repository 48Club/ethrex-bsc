//! BSC JSON-RPC handler (`BscRpcHandler`) implementing [`ethrex_rpc::CustomRpcHandler`].

pub mod blob_sidecars;
pub mod bsc_methods;
pub mod diff;
pub mod eth_ext;
pub mod filters_ws;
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
    filters_ws::{BscFilterRegistry, BscWsSubscriptionRegistry},
    gpo::{BscGasPriceOracle, BscGpoConfig},
};

/// Intercepts `parlia_*`, `miner_*`, and BSC-extended `eth_*` / `admin_*` JSON-RPC calls, falling
/// through (`None`) to `ethrex-rpc` for all standard `eth_*`, `net_*`, `web3_*`, `txpool_*`, and
/// `debug_*` methods.
#[derive(Debug, Clone)]
pub struct BscRpcHandler {
    ctx: BscNodeContext,
    cas20_cache: Arc<Cas20InfoCache>,
    cas20_semaphore: Arc<tokio::sync::Semaphore>,
    diff_replay_semaphore: Arc<tokio::sync::Semaphore>,
    tx_sync_semaphore: Arc<tokio::sync::Semaphore>,
    kzg_semaphore: Arc<tokio::sync::Semaphore>,
    gpo: Arc<BscGasPriceOracle>,
    ws_allowed_namespaces: Option<Arc<HashSet<RpcNamespace>>>,
    cors_domains: Option<Vec<String>>,
    ws_origins: Option<Vec<String>>,
    rpc_evm_timeout: Duration,
    tx_sync_default_timeout: Duration,
    tx_sync_max_timeout: Duration,
    filter_registry: BscFilterRegistry,
    ws_subs: BscWsSubscriptionRegistry,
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
            cas20_semaphore: Arc::new(tokio::sync::Semaphore::new(8)),
            diff_replay_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
            tx_sync_semaphore: Arc::new(tokio::sync::Semaphore::new(128)),
            kzg_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
            gpo: Arc::new(BscGasPriceOracle::new(gpo_cfg)),
            ws_allowed_namespaces: ws_allowed_namespaces.map(Arc::new),
            cors_domains,
            ws_origins: Some(Vec::new()),
            rpc_evm_timeout,
            tx_sync_default_timeout: Duration::from_secs(5),
            tx_sync_max_timeout: Duration::from_secs(10),
            filter_registry: BscFilterRegistry::new(),
            ws_subs: BscWsSubscriptionRegistry::new(),
        }
    }

    pub fn with_ws_origins(mut self, ws_origins: Option<Vec<String>>) -> Self {
        self.ws_origins = ws_origins;
        self
    }

    pub fn with_tx_sync_timeouts(mut self, default_timeout: Duration, max_timeout: Duration) -> Self {
        let max_t = if max_timeout.is_zero() {
            Duration::from_secs(10)
        } else {
            max_timeout
        };
        self.tx_sync_max_timeout = max_t;
        self.tx_sync_default_timeout = default_timeout.min(max_t);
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
            "eth_callBundle" | "eth_getBlockAccessList" | "eth_capabilities" => {
                Some(Err(RpcErr::MethodNotFound(req.method.clone())))
            }
            "eth_blobBaseFee" => {
                if let Some(params) = req.params.as_deref()
                    && !params.is_empty()
                {
                    return Some(Err(RpcErr::BadParams(
                        "too many arguments, want at most 0".to_owned(),
                    )));
                }
                if let Ok(hdr) = self.ctx.store.try_get_latest_block_header()
                    && hdr.excess_blob_gas.is_none()
                {
                    return Some(Ok(Bytes::from_static(b"null")));
                }
                None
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
                Some(Ok(Bytes::from_static(b"true")))
            }
            "eth_accounts" | "eth_pendingTransactions" => {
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
            "eth_sendRawTransaction" => {
                if let Some(params) = req.params.as_deref()
                    && params.len() == 1
                    && let Ok(hex_str) = serde_json::from_str::<String>(params[0].get())
                    && let Some(hex_body) =
                        hex_str.strip_prefix("0x").or_else(|| hex_str.strip_prefix("0X"))
                    && hex_body.len().is_multiple_of(2)
                    && let Ok(bytes) = hex::decode(hex_body)
                {
                    let decode_res = if bytes.first() == Some(&0x03) {
                        ethrex_rlp::decode::RLPDecode::decode(&bytes[1..]).map(
                            |_: ethrex_common::types::WrappedEIP4844Transaction| (),
                        )
                    } else {
                        ethrex_common::types::Transaction::decode_canonical(&bytes).map(|_| ())
                    };
                    if let Err(err) = decode_res {
                        return Some(Err(RpcErr::ServerError(format!(
                            "invalid raw transaction: {err}"
                        ))));
                    }
                }
                None
            }
            "eth_getUncleByBlockNumberAndIndex" | "eth_getUncleByBlockHashAndIndex" => {
                Some(handle_get_uncle_null_raw(req, &self.ctx.store))
            }
            "eth_getDiffAccounts" | "eth_getDiffAccountsWithScope" => {
                diff::try_handle_diff_cached_raw(req, &self.ctx)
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
            "eth_syncing"
                | "eth_getCAS20TokenInfo"
                | "eth_getCAS20TokenInfoBatch"
                | "eth_coinbase"
                | "eth_etherbase"
                | "eth_gasPrice"
                | "eth_maxPriorityFeePerGas"
                | "eth_getStorageValues"
                | "eth_getHeaderByNumber"
                | "eth_getBlockByNumber"
                | "eth_config"
                | "eth_getFinalizedHeader"
                | "eth_getFinalizedBlock"
                | "eth_getBlockMevInfo"
                | "eth_getTransactionsByBlockNumber"
                | "eth_getTransactionReceiptsByBlockNumber"
                | "eth_getTransactionDataAndReceipt"
                | "eth_getDiffAccounts"
                | "eth_getDiffAccountsWithScope"
                | "eth_getBlobSidecars"
                | "eth_getBlobSidecarByTxHash"
                | "eth_sendRawTransactionSync"
                | "eth_sendRawTransactionConditional"
                | "eth_fillTransaction"
                | "eth_newVotesFilter"
                | "eth_newFinalizedHeaderFilter"
                | "eth_getFilterChanges"
                | "eth_getFilterLogs"
                | "eth_uninstallFilter"
                | "admin_nodeInfo"
        )
    }

    fn handle_raw<'a>(
        &'a self,
        req: &'a RpcRequest,
        _api_ctx: &'a RpcApiContext,
    ) -> ethrex_rpc::rpc::CustomRpcRawFuture<'a> {
        Box::pin(async move {
            if req.method != "eth_getDiffAccounts" && req.method != "eth_getDiffAccountsWithScope" {
                return None;
            }
            let timeout = self.rpc_evm_timeout;
            let permit = match tokio::time::timeout(
                timeout,
                self.diff_replay_semaphore.clone().acquire_owned(),
            )
            .await
            {
                Ok(Ok(p)) => p,
                Ok(Err(_)) => {
                    return Some(Err(RpcErr::Internal("diff replay queue closed".into())));
                }
                Err(_) => {
                    return Some(Err(RpcErr::ServerError(
                        "diff replay concurrency limit reached (timed out)".into(),
                    )));
                }
            };
            let req_owned = req.clone();
            let ctx = self.ctx.clone();
            let joined = tokio::time::timeout(
                timeout,
                tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    if req_owned.method == "eth_getDiffAccounts" {
                        diff::handle_get_diff_accounts_raw(&req_owned, &ctx)
                    } else {
                        diff::handle_get_diff_accounts_with_scope_raw(&req_owned, &ctx)
                    }
                }),
            )
            .await;
            Some(match joined {
                Ok(Ok(res)) => res,
                Ok(Err(e)) => Err(RpcErr::Internal(format!("diff replay task join error: {e}"))),
                Err(_) => Err(RpcErr::ServerError(format!(
                    "diff replay timed out after {timeout:?}"
                ))),
            })
        })
    }

    fn handle<'a>(
        &'a self,
        req: &'a RpcRequest,
        api_ctx: &'a RpcApiContext,
    ) -> Pin<Box<dyn Future<Output = Option<Result<Value, RpcErr>>> + Send + 'a>> {
        Box::pin(async move {
            if req.method.starts_with("parlia_") {
                let req_owned = req.clone();
                let ctx = self.ctx.clone();
                let res =
                    tokio::task::spawn_blocking(move || parlia::handle_parlia_rpc(&req_owned, &ctx))
                        .await;
                return Some(match res {
                    Ok(r) => r,
                    Err(e) => Err(RpcErr::Internal(format!("parlia task join error: {e}"))),
                });
            }
            if req.method.starts_with("miner_") {
                return Some(miner::handle_miner_rpc(req, &self.ctx));
            }
            match req.method.as_str() {
                "eth_syncing" => {
                    if let Some(params) = req.params.as_deref()
                        && !params.is_empty()
                    {
                        return Some(Err(RpcErr::BadParams(format!(
                            "Expected no params and {} were provided",
                            params.len()
                        ))));
                    }
                    let local_head = self.ctx.store.get_latest_block_number().unwrap_or(0);
                    let snap_active = self.ctx.store.is_snap_sync_active()
                        || api_ctx
                            .syncer
                            .as_ref()
                            .is_some_and(|s| s.is_snap_enabled());
                    let state_ok = self
                        .ctx
                        .store
                        .try_get_latest_block_header()
                        .ok()
                        .and_then(|h| self.ctx.store.has_state_root_memoized(h.state_root).ok())
                        .unwrap_or(false);
                    let highest_peer = self.ctx.highest_peer_block();
                    if !snap_active
                        && state_ok
                        && (highest_peer == 0 || local_head.saturating_add(8) >= highest_peer)
                    {
                        return Some(Ok(Value::Bool(false)));
                    }
                    let starting = self
                        .ctx
                        .store
                        .get_earliest_block_number_sync()
                        .unwrap_or(0);
                    let highest = highest_peer.max(local_head);
                    return Some(Ok(json!({
                        "startingBlock": format!("{starting:#x}"),
                        "currentBlock": format!("{local_head:#x}"),
                        "highestBlock": format!("{highest:#x}"),
                    })));
                }
                "eth_getCAS20TokenInfo" | "eth_getCAS20TokenInfoBatch" => {
                    let permit = match tokio::time::timeout(
                        std::time::Duration::from_secs(5),
                        self.cas20_semaphore.clone().acquire_owned(),
                    )
                    .await
                    {
                        Ok(Ok(p)) => p,
                        Ok(Err(_)) => {
                            return Some(Err(RpcErr::Internal(
                                "RPC cache build queue closed".to_string(),
                            )));
                        }
                        Err(_) => {
                            return Some(Err(RpcErr::ServerError(
                                "CAS20 query concurrency limit timeout".to_string(),
                            )));
                        }
                    };
                    let req_owned = req.clone();
                    let ctx = self.ctx.clone();
                    let cache = self.cas20_cache.clone();
                    let res = tokio::task::spawn_blocking(move || {
                        let _permit = permit;
                        if req_owned.method == "eth_getCAS20TokenInfo" {
                            handle_get_cas20_token_info_raw(&req_owned, &ctx, &cache)
                        } else {
                            handle_get_cas20_token_info_batch_raw(&req_owned, &ctx, &cache)
                        }
                    })
                    .await;
                    return Some(match res {
                        Ok(Ok(bytes)) => serde_json::from_slice(&bytes)
                            .map_err(|e| RpcErr::Internal(e.to_string())),
                        Ok(Err(err)) => Err(err),
                        Err(e) => Err(RpcErr::Internal(format!("CAS20 task join error: {e}"))),
                    });
                }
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
                "eth_getStorageValues" => {
                    return Some(
                        ethrex_rpc::dispatch_builtin_request_value(req, api_ctx)
                            .await
                            .map_err(|err| match err {
                                RpcErr::LimitExceeded(msg) => RpcErr::MethodError {
                                    code: -38026,
                                    message: format!("client limit exceeded: {msg}"),
                                    data: None,
                                },
                                other => other,
                            }),
                    );
                }
                "eth_getHeaderByNumber" => {
                    let is_pending = req
                        .params
                        .as_deref()
                        .and_then(|p| (p.len() == 1).then(|| p[0].get().trim()))
                        .is_some_and(|raw| raw == "\"pending\"");
                    if !is_pending {
                        return None;
                    }
                    let latest_req = RpcRequest {
                            id: req.id.clone(),
                            jsonrpc: req.jsonrpc.clone(),
                            method: "eth_getHeaderByNumber".to_string(),
                            params: Some(vec![
                                serde_json::value::RawValue::from_string("\"latest\"".to_string())
                                    .unwrap(),
                            ]),
                        };
                        return Some(
                            ethrex_rpc::dispatch_builtin_request_value(&latest_req, api_ctx)
                                .await
                                .map(|mut v| {
                                    if let Some(obj) = v.as_object_mut() {
                                        for k in ["hash", "nonce", "miner"] {
                                            obj.insert(k.to_string(), Value::Null);
                                        }
                                    }
                                    v
                                }),
                        );
                }
                "eth_getBlockByNumber" => {
                    let params = req.params.as_deref()?;
                    if params.len() != 2 || params[0].get().trim() != "\"pending\"" {
                        return None;
                    }
                    let full_tx_raw = params[1].clone();
                        let latest_req = RpcRequest {
                            id: req.id.clone(),
                            jsonrpc: req.jsonrpc.clone(),
                            method: "eth_getBlockByNumber".to_string(),
                            params: Some(vec![
                                serde_json::value::RawValue::from_string("\"latest\"".to_string())
                                    .unwrap(),
                                full_tx_raw,
                            ]),
                        };
                        return Some(
                            ethrex_rpc::dispatch_builtin_request_value(&latest_req, api_ctx)
                                .await
                                .map(|mut v| {
                                    if let Some(obj) = v.as_object_mut() {
                                        for k in ["hash", "nonce", "miner"] {
                                            obj.insert(k.to_string(), Value::Null);
                                        }
                                    }
                                    v
                                }),
                        );
                }
                "eth_getBlockMevInfo" => {
                    return Some(bsc_methods::handle_get_block_mev_info(req, &self.ctx));
                }
                "eth_getTransactionsByBlockNumber" => {
                    return Some(
                        bsc_methods::handle_get_transactions_by_block_number(
                            req, api_ctx, &self.ctx,
                        )
                        .await,
                    );
                }
                "eth_getTransactionReceiptsByBlockNumber" => {
                    return Some(
                        bsc_methods::handle_get_transaction_receipts_by_block_number(
                            req, api_ctx, &self.ctx,
                        )
                        .await,
                    );
                }
                "eth_getTransactionDataAndReceipt" => {
                    return Some(
                        bsc_methods::handle_get_transaction_data_and_receipt(
                            req, api_ctx, &self.ctx,
                        )
                        .await,
                    );
                }
                "eth_getBlobSidecars" => {
                    let req_owned = req.clone();
                    let ctx = self.ctx.clone();
                    let res = tokio::task::spawn_blocking(move || {
                        blob_sidecars::handle_get_blob_sidecars(&req_owned, &ctx)
                    })
                    .await;
                    return Some(match res {
                        Ok(r) => r,
                        Err(e) => Err(RpcErr::Internal(format!("blob sidecar task join error: {e}"))),
                    });
                }
                "eth_getBlobSidecarByTxHash" => {
                    let req_owned = req.clone();
                    let ctx = self.ctx.clone();
                    let res = tokio::task::spawn_blocking(move || {
                        blob_sidecars::handle_get_blob_sidecar_by_tx_hash(&req_owned, &ctx)
                    })
                    .await;
                    return Some(match res {
                        Ok(r) => r,
                        Err(e) => Err(RpcErr::Internal(format!("blob sidecar task join error: {e}"))),
                    });
                }
                "eth_sendRawTransactionSync" => {
                    let Ok(_permit) = self.tx_sync_semaphore.clone().try_acquire_owned() else {
                        return Some(Err(RpcErr::ServerError(
                            "too many concurrent sync transaction requests".into(),
                        )));
                    };
                    return Some(
                        bsc_methods::handle_send_raw_transaction_sync(
                            req,
                            api_ctx,
                            &self.ctx,
                            self.tx_sync_default_timeout,
                            self.tx_sync_max_timeout,
                        )
                        .await,
                    );
                }
                "eth_sendRawTransactionConditional" => {
                    return Some(
                        bsc_methods::handle_send_raw_transaction_conditional(
                            req, api_ctx, &self.ctx,
                        )
                        .await,
                    );
                }
                "eth_fillTransaction" => {
                    return Some(
                        bsc_methods::handle_fill_transaction(
                            req,
                            api_ctx,
                            &self.ctx,
                            &self.gpo,
                            &self.kzg_semaphore,
                        )
                        .await,
                    );
                }
                "eth_newVotesFilter" => {
                    if let Some(params) = req.params.as_deref()
                        && !params.is_empty()
                    {
                        return Some(Err(RpcErr::BadParams(format!(
                            "Expected no params and {} were provided",
                            params.len()
                        ))));
                    }
                    return Some(
                        self.filter_registry
                            .new_votes_filter(self.ctx.events.subscribe_votes())
                            .map(Value::String),
                    );
                }
                "eth_newFinalizedHeaderFilter" => {
                    if let Some(params) = req.params.as_deref()
                        && !params.is_empty()
                    {
                        return Some(Err(RpcErr::BadParams(format!(
                            "Expected no params and {} were provided",
                            params.len()
                        ))));
                    }
                    return Some(
                        self.filter_registry
                            .new_finalized_header_filter(self.ctx.events.subscribe_finalized_headers())
                            .map(Value::String),
                    );
                }
                "eth_getFilterChanges" => {
                    if let Some(params) = req.params.as_deref()
                        && params.len() == 1
                        && let Ok(id) = serde_json::from_str::<String>(params[0].get())
                    {
                        if let Some(hashes) = self.filter_registry.get_filter_changes(&id) {
                            let out: Vec<Value> =
                                hashes.into_iter().map(|h| json!(format!("{h:#x}"))).collect();
                            return Some(Ok(Value::Array(out)));
                        }
                        if filters_ws::is_wide_bsc_hex_filter_id(&id) {
                            return Some(Err(RpcErr::ServerError("filter not found".into())));
                        }
                    }
                    return None;
                }
                "eth_getFilterLogs" => {
                    if let Some(params) = req.params.as_deref()
                        && params.len() == 1
                        && let Ok(id) = serde_json::from_str::<String>(params[0].get())
                        && (self.filter_registry.contains(&id)
                            || filters_ws::is_wide_bsc_hex_filter_id(&id))
                    {
                        return Some(Err(RpcErr::ServerError("filter not found".into())));
                    }
                    return None;
                }
                "eth_uninstallFilter" => {
                    if let Some(params) = req.params.as_deref()
                        && params.len() == 1
                        && let Ok(id) = serde_json::from_str::<String>(params[0].get())
                    {
                        if self.filter_registry.uninstall_filter(&id) {
                            return Some(Ok(Value::Bool(true)));
                        }
                        if filters_ws::is_wide_bsc_hex_filter_id(&id) {
                            return Some(Ok(Value::Bool(false)));
                        }
                    }
                    return None;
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

    fn handle_subscribe<'a>(
        &'a self,
        sub_type: &'a str,
        params: &'a [Box<serde_json::value::RawValue>],
        context: &'a RpcApiContext,
        out_tx: tokio::sync::mpsc::Sender<String>,
    ) -> ethrex_rpc::rpc::CustomRpcFuture<'a> {
        Box::pin(async move {
            filters_ws::handle_bsc_subscribe(
                sub_type,
                params,
                context,
                &self.ctx,
                &self.ws_subs,
                out_tx,
            )
            .await
        })
    }

    fn handle_unsubscribe<'a>(
        &'a self,
        sub_id: &'a str,
        _context: &'a RpcApiContext,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        let removed = self.ws_subs.unsubscribe(sub_id);
        Box::pin(async move { removed })
    }
}
