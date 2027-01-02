//! BSC JSON-RPC handler (`BscRpcHandler`) implementing [`ethrex_rpc::CustomRpcHandler`].

pub mod diff_accounts;
pub mod eth_ext;
pub mod eth_missing;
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
    bsc_filters: Arc<eth_missing::BscFilterRegistry>,
}

impl BscRpcHandler {
    pub fn new(ctx: BscNodeContext) -> Self {
        Self {
            ctx,
            cas20_cache: Arc::new(Cas20InfoCache::new()),
            bsc_filters: Arc::new(eth_missing::BscFilterRegistry::new()),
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
            "eth_accounts" | "eth_pendingTransactions" => {
                if !req.params.as_deref().unwrap_or_default().is_empty() {
                    return Some(Err(RpcErr::InvalidParams(
                        "too many arguments, want at most 0".to_string(),
                    )));
                }
                Some(Ok(Bytes::from_static(b"[]")))
            }
            "eth_getUncleByBlockHashAndIndex" => {
                let params = req.params.as_deref().unwrap_or_default();
                if params.len() != 2 {
                    return Some(Err(RpcErr::InvalidParams(
                        "expected 2 arguments".to_string(),
                    )));
                }
                if serde_json::from_str::<ethereum_types::H256>(params[0].get()).is_err() {
                    return Some(Err(RpcErr::InvalidParams("invalid argument 0".to_string())));
                }
                if serde_json::from_str::<String>(params[1].get())
                    .ok()
                    .and_then(|s| s.strip_prefix("0x").and_then(|h| u64::from_str_radix(h, 16).ok()))
                    .is_none()
                {
                    return Some(Err(RpcErr::InvalidParams("invalid argument 1".to_string())));
                }
                Some(Ok(Bytes::from_static(b"null")))
            }
            "eth_getUncleByBlockNumberAndIndex" => {
                let params = req.params.as_deref().unwrap_or_default();
                if params.len() != 2 {
                    return Some(Err(RpcErr::InvalidParams(
                        "expected 2 arguments".to_string(),
                    )));
                }
                let ok_block = serde_json::from_str::<Value>(params[0].get())
                    .ok()
                    .and_then(|v| {
                        ethrex_rpc::types::block_identifier::BlockIdentifier::parse(v, 0).ok()
                    })
                    .is_some();
                if !ok_block {
                    return Some(Err(RpcErr::InvalidParams("invalid argument 0".to_string())));
                }
                if serde_json::from_str::<String>(params[1].get())
                    .ok()
                    .and_then(|s| s.strip_prefix("0x").and_then(|h| u64::from_str_radix(h, 16).ok()))
                    .is_none()
                {
                    return Some(Err(RpcErr::InvalidParams("invalid argument 1".to_string())));
                }
                Some(Ok(Bytes::from_static(b"null")))
            }
            "eth_sign" => {
                let params = req.params.as_deref().unwrap_or_default();
                if params.len() != 2 {
                    return Some(Err(RpcErr::InvalidParams(
                        "expected 2 arguments".to_string(),
                    )));
                }
                if serde_json::from_str::<ethereum_types::Address>(params[0].get()).is_err() {
                    return Some(Err(RpcErr::InvalidParams("invalid argument 0".to_string())));
                }
                let data_ok = serde_json::from_str::<String>(params[1].get())
                    .ok()
                    .and_then(|s| s.strip_prefix("0x").and_then(|h| hex::decode(h).ok()))
                    .is_some();
                if !data_ok {
                    return Some(Err(RpcErr::InvalidParams("invalid argument 1".to_string())));
                }
                Some(Err(RpcErr::ServerError("unknown account".to_string())))
            }
            "eth_signTransaction" | "eth_sendTransaction" | "eth_fillTransaction" => {
                if req.params.as_deref().unwrap_or_default().len() != 1 {
                    return Some(Err(RpcErr::InvalidParams(
                        "expected 1 argument".to_string(),
                    )));
                }
                Some(Err(RpcErr::ServerError("unknown account".to_string())))
            }
            "eth_resend" => {
                let len = req.params.as_deref().unwrap_or_default().len();
                if !(1..=3).contains(&len) {
                    return Some(Err(RpcErr::InvalidParams(
                        "expected 1 to 3 arguments".to_string(),
                    )));
                }
                Some(Err(RpcErr::ServerError("unknown account".to_string())))
            }
            "eth_getBlobSidecars" => Some(
                eth_missing::handle_get_blob_sidecars(req).map(|_| Bytes::from_static(b"null")),
            ),
            "eth_getBlobSidecarByTxHash" => Some(
                eth_missing::handle_get_blob_sidecar_by_tx_hash(req)
                    .map(|_| Bytes::from_static(b"null")),
            ),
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
                | "eth_config"
                | "eth_getHeaderByNumber"
                | "eth_getHeaderByHash"
                | "eth_getFinalizedHeader"
                | "eth_getFinalizedBlock"
                | "eth_getBlockByNumber"
                | "eth_getBlockByHash"
                | "eth_getDiffAccounts"
                | "eth_getDiffAccountsWithScope"
                | "eth_getBlockMevInfo"
                | "eth_getTransactionsByBlockNumber"
                | "eth_getTransactionReceiptsByBlockNumber"
                | "eth_getTransactionDataAndReceipt"
                | "eth_newFinalizedHeaderFilter"
                | "eth_newVotesFilter"
                | "eth_getFilterChanges"
                | "eth_uninstallFilter"
                | "eth_sendRawTransactionSync"
                | "eth_sendRawTransactionConditional"
                | "admin_nodeInfo"
                | "net_nodeInfo"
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
            if req.method == "eth_getDiffAccounts" {
                return Some(diff_accounts::handle_get_diff_accounts(req, &self.ctx).await);
            }
            if req.method == "eth_getDiffAccountsWithScope" {
                return Some(
                    diff_accounts::handle_get_diff_accounts_with_scope(req, &self.ctx).await,
                );
            }
            match req.method.as_str() {
                "eth_getBlockMevInfo" => {
                    return Some(eth_missing::handle_get_block_mev_info(req, &self.ctx));
                }
                "eth_getTransactionsByBlockNumber" => {
                    return Some(
                        eth_missing::handle_get_transactions_by_block_number(req, api_ctx).await,
                    );
                }
                "eth_getTransactionReceiptsByBlockNumber" => {
                    return Some(
                        eth_missing::handle_get_transaction_receipts_by_block_number(
                            req, api_ctx, &self.ctx,
                        )
                        .await,
                    );
                }
                "eth_getTransactionDataAndReceipt" => {
                    return Some(
                        eth_missing::handle_get_transaction_data_and_receipt(req, api_ctx).await,
                    );
                }
                "eth_newFinalizedHeaderFilter" => {
                    return Some(Ok(serde_json::json!(
                        self.bsc_filters.new_finalized_filter(&self.ctx)
                    )));
                }
                "eth_newVotesFilter" => {
                    return Some(Ok(serde_json::json!(
                        self.bsc_filters.new_votes_filter(&self.ctx)
                    )));
                }
                "eth_getFilterChanges" => {
                    if let Some(raw) = req.params.as_ref().and_then(|p| p.first())
                        && let Ok(id) = serde_json::from_str::<String>(raw.get())
                        && self.bsc_filters.handles_filter(&id)
                    {
                        return Some(
                            self.bsc_filters
                                .poll_changes(&id)
                                .ok_or_else(|| RpcErr::ServerError("filter not found".to_string())),
                        );
                    }
                }
                "eth_uninstallFilter" => {
                    if let Some(raw) = req.params.as_ref().and_then(|p| p.first())
                        && let Ok(id) = serde_json::from_str::<String>(raw.get())
                        && self.bsc_filters.handles_filter(&id)
                    {
                        return Some(Ok(serde_json::json!(self.bsc_filters.uninstall(&id))));
                    }
                }
                "eth_sendRawTransactionSync" => {
                    return Some(
                        eth_missing::handle_send_raw_transaction_sync(req, api_ctx, &self.ctx)
                            .await,
                    );
                }
                "eth_sendRawTransactionConditional" => {
                    return Some(
                        eth_missing::handle_send_raw_transaction_conditional(
                            req, api_ctx, &self.ctx,
                        )
                        .await,
                    );
                }
                _ => {}
            }
            eth_ext::handle_bsc_eth_or_admin_rpc(req, api_ctx, &self.ctx).await
        })
    }
}
