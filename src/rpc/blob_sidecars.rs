//! BSC EIP-4844 blob sidecar type, bounded `Store` persistence (`MISC_VALUES`), and RPC helpers
//! for `eth_getBlobSidecars` and `eth_getBlobSidecarByTxHash`.

use std::{
    num::NonZeroUsize,
    sync::{Arc, Mutex},
};

use bytes::Bytes;
use ethereum_types::H256;
use ethrex_rlp::{
    decode::RLPDecode,
    encode::RLPEncode,
    error::RLPDecodeError,
    structs::{Decoder, Encoder},
};
use ethrex_rpc::{RpcErr, utils::RpcRequest};
use ethrex_storage::Store;
use lru::LruCache;
use serde_json::{Value, json};

use crate::shared::BscNodeContext;

use super::parlia::resolve_block_param_hash;

const SIDECAR_CACHE_CAPACITY: usize = 256;
const SIDECAR_RETENTION_BLOCKS: u64 = 4_096;
const KEY_PREFIX_SIDECAR: &[u8; 3] = b"bs:";
const KEY_PREFIX_HEIGHT: &[u8; 3] = b"bh:";
const KEY_LOWEST_HEIGHT: &[u8] = b"bm:lowest";

/// BSC blob sidecar attached to a block (`types.BlobSidecar` in `go-bsc`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BscBlobSidecar {
    pub blobs: Vec<Bytes>,
    pub commitments: Vec<Bytes>,
    pub proofs: Vec<Bytes>,
    pub block_number: u64,
    pub block_hash: H256,
    pub tx_index: u64,
    pub tx_hash: H256,
}

impl RLPEncode for BscBlobSidecar {
    fn encode(&self, buf: &mut dyn bytes::BufMut) {
        let mut inner = Vec::new();
        Encoder::new(&mut inner)
            .encode_field(&self.blobs)
            .encode_field(&self.commitments)
            .encode_field(&self.proofs)
            .finish();
        let inner_raw = inner;

        let mut outer = Vec::new();
        Encoder::new(&mut outer)
            .encode_raw(&inner_raw)
            .encode_field(&self.block_number)
            .encode_field(&self.block_hash)
            .encode_field(&self.tx_index)
            .encode_field(&self.tx_hash)
            .finish();
        buf.put_slice(&outer);
    }
}

impl RLPDecode for BscBlobSidecar {
    fn decode_unfinished(rlp: &[u8]) -> Result<(Self, &[u8]), RLPDecodeError> {
        let dec = Decoder::new(rlp)?;
        let (inner_rlp, dec) = dec.get_encoded_item_ref()?;
        let (block_number, dec): (u64, _) = dec.decode_field("block_number")?;
        let (block_hash, dec): (H256, _) = dec.decode_field("block_hash")?;
        let (tx_index, dec): (u64, _) = dec.decode_field("tx_index")?;
        let (tx_hash, dec): (H256, _) = dec.decode_field("tx_hash")?;
        let rest = dec.finish()?;

        let inner_dec = Decoder::new(inner_rlp)?;
        let (blobs, inner_dec): (Vec<Bytes>, _) = inner_dec.decode_field("blobs")?;
        let (commitments, inner_dec): (Vec<Bytes>, _) = inner_dec.decode_field("commitments")?;
        let (proofs, inner_dec): (Vec<Bytes>, _) = inner_dec.decode_field("proofs")?;
        // Ignore optional trailing `version` if present.
        let _ = inner_dec.finish_unchecked();

        Ok((
            Self {
                blobs,
                commitments,
                proofs,
                block_number,
                block_hash,
                tx_index,
                tx_hash,
            },
            rest,
        ))
    }
}

fn sidecar_key(block_hash: H256) -> Vec<u8> {
    let mut k = Vec::with_capacity(35);
    k.extend_from_slice(KEY_PREFIX_SIDECAR);
    k.extend_from_slice(block_hash.as_bytes());
    k
}

fn height_key(block_number: u64) -> Vec<u8> {
    let mut k = Vec::with_capacity(11);
    k.extend_from_slice(KEY_PREFIX_HEIGHT);
    k.extend_from_slice(&block_number.to_be_bytes());
    k
}

/// Bounded LRU + `Store` (`MISC_VALUES`) cache for recent BSC blob sidecars.
#[derive(Clone)]
pub struct BscBlobSidecarStore {
    cache: Arc<Mutex<LruCache<H256, Arc<Vec<BscBlobSidecar>>>>>,
    lowest_cursor: Arc<Mutex<Option<u64>>>,
}

impl Default for BscBlobSidecarStore {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for BscBlobSidecarStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BscBlobSidecarStore")
            .field("cached_blocks", &self.cache.lock().unwrap().len())
            .finish()
    }
}

impl BscBlobSidecarStore {
    pub fn new() -> Self {
        let cap = NonZeroUsize::new(SIDECAR_CACHE_CAPACITY).unwrap();
        Self {
            cache: Arc::new(Mutex::new(LruCache::new(cap))),
            lowest_cursor: Arc::new(Mutex::new(None)),
        }
    }

    pub fn put(
        &self,
        store: &Store,
        block_number: u64,
        block_hash: H256,
        sidecars: Vec<BscBlobSidecar>,
    ) {
        let arc = Arc::new(sidecars);
        {
            self.cache.lock().unwrap().put(block_hash, arc.clone());
        }

        let mut encoded = Vec::new();
        (*arc).encode(&mut encoded);

        let hk = height_key(block_number);
        let mut hval = store.get_misc_bytes(&hk).ok().flatten().unwrap_or_default();
        if !hval.as_chunks::<32>().0.iter().any(|c| c == block_hash.as_fixed_bytes()) {
            hval.extend_from_slice(block_hash.as_bytes());
        }

        let mut puts = vec![(sidecar_key(block_hash), encoded), (hk, hval)];
        let mut deletes = Vec::new();

        let cutoff = block_number.saturating_sub(SIDECAR_RETENTION_BLOCKS);
        let mut lowest_guard = self.lowest_cursor.lock().unwrap();
        let mut lowest = lowest_guard
            .or_else(|| {
                store
                    .get_misc_bytes(KEY_LOWEST_HEIGHT)
                    .ok()
                    .flatten()
                    .and_then(|b| (b.len() == 8).then(|| u64::from_be_bytes(b.try_into().unwrap())))
            })
            .unwrap_or(block_number)
            .min(block_number);

        let mut pruned = 0usize;
        let mut evicted = Vec::new();
        while lowest < cutoff && pruned < 64 {
            let old_hk = height_key(lowest);
            if let Some(raw) = store.get_misc_bytes(&old_hk).ok().flatten() {
                for chunk in raw.as_chunks::<32>().0 {
                    let h = H256::from_slice(chunk);
                    deletes.push(sidecar_key(h));
                    evicted.push(h);
                }
                deletes.push(old_hk);
            }
            lowest = lowest.saturating_add(1);
            pruned += 1;
        }
        *lowest_guard = Some(lowest);
        drop(lowest_guard);

        puts.push((KEY_LOWEST_HEIGHT.to_vec(), lowest.to_be_bytes().to_vec()));

        if let Err(err) = store.write_misc_batch(&puts, &deletes) {
            tracing::warn!("[blob_sidecars] failed to persist sidecars for #{block_number}: {err}");
        }
        if !evicted.is_empty() {
            let mut cache = self.cache.lock().unwrap();
            for h in evicted {
                let _ = cache.pop(&h);
            }
        }
    }

    pub fn get(&self, store: &Store, block_hash: H256) -> Option<Arc<Vec<BscBlobSidecar>>> {
        if let Some(hit) = self.cache.lock().unwrap().get(&block_hash).cloned() {
            return Some(hit);
        }
        let raw = store.get_misc_bytes(&sidecar_key(block_hash)).ok().flatten()?;
        let decoded = Vec::<BscBlobSidecar>::decode(&raw).ok()?;
        let arc = Arc::new(decoded);
        self.cache.lock().unwrap().put(block_hash, arc.clone());
        Some(arc)
    }
}

/// Serializes a single [`BscBlobSidecar`] matching `go-bsc`'s `marshalBlobSidecar` schema.
/// When `full_blob` is `false`, each blob is truncated to its first 32 bytes.
pub fn marshal_blob_sidecar_json(sidecar: &BscBlobSidecar, full_blob: bool) -> Value {
    let blobs: Vec<String> = sidecar
        .blobs
        .iter()
        .map(|b| {
            let slice = if full_blob {
                b.as_ref()
            } else {
                &b.as_ref()[..b.len().min(32)]
            };
            format!("0x{}", hex::encode(slice))
        })
        .collect();
    let commitments: Vec<String> = sidecar
        .commitments
        .iter()
        .map(|c| format!("0x{}", hex::encode(c)))
        .collect();
    let proofs: Vec<String> = sidecar
        .proofs
        .iter()
        .map(|p| format!("0x{}", hex::encode(p)))
        .collect();

    json!({
        "blobSidecar": {
            "blobs": blobs,
            "commitments": commitments,
            "proofs": proofs,
        },
        "blockHash": format!("{:#x}", sidecar.block_hash),
        "blockNumber": format!("{:#x}", sidecar.block_number),
        "txHash": format!("{:#x}", sidecar.tx_hash),
        "txIndex": format!("{:#x}", sidecar.tx_index),
    })
}

fn parse_optional_full_blob(
    params: &[Box<serde_json::value::RawValue>],
    idx: usize,
) -> Result<bool, RpcErr> {
    match params.get(idx) {
        None => Ok(true),
        Some(raw) => {
            let trimmed = raw.get().trim();
            if trimmed == "null" {
                Ok(true)
            } else {
                serde_json::from_str::<bool>(trimmed)
                    .map_err(|e| RpcErr::BadParams(format!("invalid fullBlob parameter: {e}")))
            }
        }
    }
}

/// `eth_getBlobSidecars(blockNrOrHash, fullBlob?)`.
pub fn handle_get_blob_sidecars(
    req: &RpcRequest,
    bsc_ctx: &BscNodeContext,
) -> Result<Value, RpcErr> {
    let params = req
        .params
        .as_deref()
        .ok_or_else(|| RpcErr::BadParams("missing block parameter".into()))?;
    if params.is_empty() || params.len() > 2 {
        return Err(RpcErr::BadParams(format!(
            "Expected 1 or 2 params and {} were provided",
            params.len()
        )));
    }
    let full_blob = parse_optional_full_blob(params, 1)?;
    let Ok(block_hash) = resolve_block_param_hash(req, 0, bsc_ctx) else {
        // Per `go-bsc` golden testdata, missing blocks return JSON `null`.
        return Ok(Value::Null);
    };
    let Some(header) = bsc_ctx
        .store
        .get_block_header_by_hash(block_hash)
        .map_err(|e| RpcErr::Internal(e.to_string()))?
    else {
        return Ok(Value::Null);
    };
    let _ = header;
    let Some(sidecars) = bsc_ctx.blob_sidecars.get(&bsc_ctx.store, block_hash) else {
        return Ok(Value::Null);
    };
    let out: Vec<Value> = sidecars
        .iter()
        .map(|s| marshal_blob_sidecar_json(s, full_blob))
        .collect();
    Ok(Value::Array(out))
}

/// `eth_getBlobSidecarByTxHash(txHash, fullBlob?)`.
pub fn handle_get_blob_sidecar_by_tx_hash(
    req: &RpcRequest,
    bsc_ctx: &BscNodeContext,
) -> Result<Value, RpcErr> {
    let params = req
        .params
        .as_deref()
        .ok_or_else(|| RpcErr::BadParams("missing transaction hash parameter".into()))?;
    if params.is_empty() || params.len() > 2 {
        return Err(RpcErr::BadParams(format!(
            "Expected 1 or 2 params and {} were provided",
            params.len()
        )));
    }
    let tx_hash: H256 = serde_json::from_str(params[0].get())
        .map_err(|e| RpcErr::BadParams(format!("invalid transaction hash: {e}")))?;
    let full_blob = parse_optional_full_blob(params, 1)?;

    let Some((block_number, block_hash, tx_index)) = bsc_ctx
        .store
        .get_transaction_location_sync(tx_hash)
        .map_err(|e| RpcErr::Internal(e.to_string()))?
    else {
        return Ok(Value::Null);
    };
    let canonical_hash = bsc_ctx
        .store
        .get_canonical_block_hash_sync(block_number)
        .map_err(|e| RpcErr::Internal(e.to_string()))?;
    if canonical_hash != Some(block_hash) {
        return Ok(Value::Null);
    }
    let Some(sidecars) = bsc_ctx.blob_sidecars.get(&bsc_ctx.store, block_hash) else {
        return Ok(Value::Null);
    };
    let Some(found) = sidecars.iter().find(|s| s.tx_index == tx_index) else {
        return Ok(Value::Null);
    };
    Ok(marshal_blob_sidecar_json(found, full_blob))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethrex_storage::EngineType;

    #[test]
    fn blob_sidecar_rlp_roundtrip_and_full_blob_truncation() {
        let mut blob = vec![0xab; 128];
        blob[0] = 0x01;
        blob[31] = 0x22;
        let sc = BscBlobSidecar {
            blobs: vec![Bytes::from(blob)],
            commitments: vec![Bytes::from(vec![0xc0; 48])],
            proofs: vec![Bytes::from(vec![0xd0; 48])],
            block_number: 7,
            block_hash: H256::from_low_u64_be(0x77),
            tx_index: 0,
            tx_hash: H256::from_low_u64_be(0x99),
        };
        let mut buf = Vec::new();
        sc.encode(&mut buf);
        let decoded = BscBlobSidecar::decode(&buf).expect("decode sidecar");
        assert_eq!(decoded, sc);

        let full_json = marshal_blob_sidecar_json(&decoded, true);
        let full_hex = full_json["blobSidecar"]["blobs"][0].as_str().unwrap();
        assert_eq!(full_hex.len(), 2 + 128 * 2);

        let short_json = marshal_blob_sidecar_json(&decoded, false);
        let short_hex = short_json["blobSidecar"]["blobs"][0].as_str().unwrap();
        assert_eq!(short_hex.len(), 2 + 32 * 2);
        assert!(short_hex.starts_with("0x01"));
        assert!(short_hex.ends_with("22"));

        let store = Store::new("", EngineType::InMemory).unwrap();
        let sc_store = BscBlobSidecarStore::new();
        sc_store.put(&store, sc.block_number, sc.block_hash, vec![sc.clone()]);
        let loaded = sc_store.get(&store, sc.block_hash).unwrap();
        assert_eq!(loaded.as_slice(), &[sc]);
    }
}
