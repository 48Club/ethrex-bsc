//! BSC EIP-4844 blob sidecar type, bounded `Store` persistence (`MISC_VALUES`), DA/KZG validation
//! (`go-bsc` `IsDataAvailable`), and RPC helpers for `eth_getBlobSidecars` and
//! `eth_getBlobSidecarByTxHash`.

use std::{collections::BTreeSet, num::NonZeroUsize, sync::Arc};

use bytes::Bytes;
use ethereum_types::H256;
use ethrex_common::types::{BlockBody, BlockHeader, Transaction};
use ethrex_crypto::{NativeCrypto, kzg::verify_blob_kzg_proof};
use ethrex_rlp::{
    decode::RLPDecode,
    encode::RLPEncode,
    error::RLPDecodeError,
    structs::{Decoder, Encoder},
};
use ethrex_rpc::{RpcErr, utils::RpcRequest};
use ethrex_storage::Store;
use lru::LruCache;
use parking_lot::Mutex;
use serde_json::{Value, json};

use crate::{
    chainspec::BscChainSpec,
    evm::diff_index::{decode_height_set, encode_height_set},
    hardforks::BscHardforks,
    shared::BscNodeContext,
};

use super::parlia::resolve_block_param_hash;

pub const MAX_BLOBS_PER_BLOCK: usize = 6;
pub const BYTES_PER_BLOB: usize = 131_072;
pub const BYTES_PER_COMMITMENT: usize = 48;
pub const BYTES_PER_PROOF: usize = 48;
/// Matches `params.MinTimeDurationForBlobRequests` (`18.2 days`) in `go-bsc`.
pub const DA_WINDOW_SECS: u64 = 1_572_480;

const SIDECAR_CACHE_CAPACITY: usize = 256;
const SIDECAR_RETENTION_BLOCKS: u64 = 3_500_000;
const SIDECAR_PRUNE_HEIGHTS_PER_WRITE: usize = 64;
const KEY_PREFIX_SIDECAR: &[u8; 3] = b"bs:";
const KEY_PREFIX_HEIGHT: &[u8; 3] = b"bh:";
const KEY_HEIGHTS_META: &[u8] = b"bm:heights";
const KEY_LEGACY_LOWEST_HEIGHT: &[u8] = b"bm:lowest";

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

fn decode_bounded_fixed_bytes_list<'a>(
    dec: Decoder<'a>,
    field: &'static str,
    max_items: usize,
    expected_len: usize,
) -> Result<(Vec<Bytes>, Decoder<'a>), RLPDecodeError> {
    let (list_rlp, rest) = dec.get_encoded_item_ref()?;
    let mut inner = Decoder::new(list_rlp)?;
    let mut out = Vec::new();
    while !inner.is_done() {
        if out.len() >= max_items {
            return Err(RLPDecodeError::Custom(format!(
                "{field} exceeded max items ({max_items})"
            )));
        }
        let (bytes, next): (Bytes, _) = inner.decode_field(field)?;
        if bytes.len() != expected_len {
            return Err(RLPDecodeError::Custom(format!(
                "{field}[{}] invalid byte length {} (expected {expected_len})",
                out.len(),
                bytes.len()
            )));
        }
        out.push(bytes);
        inner = next;
    }
    Ok((out, rest))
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
        let (blobs, inner_dec) =
            decode_bounded_fixed_bytes_list(inner_dec, "blobs", MAX_BLOBS_PER_BLOCK, BYTES_PER_BLOB)?;
        let (commitments, inner_dec) = decode_bounded_fixed_bytes_list(
            inner_dec,
            "commitments",
            MAX_BLOBS_PER_BLOCK,
            BYTES_PER_COMMITMENT,
        )?;
        let (proofs, inner_dec) = decode_bounded_fixed_bytes_list(
            inner_dec,
            "proofs",
            MAX_BLOBS_PER_BLOCK,
            BYTES_PER_PROOF,
        )?;
        // Ignore optional trailing `version` if present.
        let _ = inner_dec.finish_unchecked();

        if blobs.is_empty() {
            return Err(RLPDecodeError::Custom(
                "blob sidecar must contain at least 1 blob".to_string(),
            ));
        }
        if blobs.len() != commitments.len() || blobs.len() != proofs.len() {
            return Err(RLPDecodeError::Custom(format!(
                "blob sidecar length mismatch: blobs={} commitments={} proofs={}",
                blobs.len(),
                commitments.len(),
                proofs.len()
            )));
        }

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

/// Computes EIP-4844 versioned hash `0x01 || sha256(commitment)[1..]`.
pub fn kzg_commitment_to_versioned_hash(commitment: &[u8]) -> H256 {
    if let Ok(arr) = <&[u8; BYTES_PER_COMMITMENT]>::try_from(commitment) {
        return ethrex_common::types::kzg_commitment_to_versioned_hash(arr);
    }
    use sha2::{Digest, Sha256};
    let mut digest: [u8; 32] = Sha256::digest(commitment).into();
    digest[0] = 0x01;
    H256::from_slice(&digest)
}

/// Decodes a bounded RLP list of [`BscBlobSidecar`] entries (`<= MAX_BLOBS_PER_BLOCK`).
pub fn decode_bounded_blob_sidecars(raw: &[u8]) -> Result<Vec<BscBlobSidecar>, RLPDecodeError> {
    let mut sc_dec = Decoder::new(raw)?;
    let mut sc_list = Vec::new();
    while !sc_dec.is_done() {
        if sc_list.len() >= MAX_BLOBS_PER_BLOCK {
            return Err(RLPDecodeError::Custom(format!(
                "block sidecar list exceeded max {MAX_BLOBS_PER_BLOCK}"
            )));
        }
        let (sc_item, next_sc) = sc_dec.get_encoded_item_ref()?;
        sc_dec = next_sc;
        sc_list.push(BscBlobSidecar::decode(sc_item)?);
    }
    Ok(sc_list)
}

/// Validates blob sidecars for `(header, body)` matching `go-bsc` `IsDataAvailable`
/// (`core/data_availability.go:58-127`). Returns the validated sidecars to persist (empty when
/// pre-Cancun, outside DA window without sidecars, or block has zero blob transactions).
pub fn validate_block_blob_sidecars(
    chain_spec: &BscChainSpec,
    header: &BlockHeader,
    body: &BlockBody,
    sidecars: Option<&[BscBlobSidecar]>,
    now_unix_secs: u64,
) -> Result<Vec<BscBlobSidecar>, String> {
    let sidecar_slice = sidecars.unwrap_or(&[]);
    if !chain_spec.is_cancun_active_at_timestamp(header.number, header.timestamp) {
        if !sidecar_slice.is_empty() {
            return Err("sidecars present in block body before Cancun".into());
        }
        return Ok(Vec::new());
    }

    if header.timestamp.saturating_add(DA_WINDOW_SECS) < now_unix_secs {
        // Outside DA retention window: skip cryptographic check and do not persist unverified blobs.
        return Ok(Vec::new());
    }

    let blob_txs: Vec<(u64, H256, &[H256])> = body
        .transactions
        .iter()
        .enumerate()
        .filter_map(|(idx, tx)| match tx {
            Transaction::EIP4844Transaction(blob_tx) => Some((
                idx as u64,
                tx.hash(&NativeCrypto),
                blob_tx.blob_versioned_hashes.as_slice(),
            )),
            _ => None,
        })
        .collect();

    if blob_txs.len() != sidecar_slice.len() {
        return Err(format!(
            "blob info mismatch: sidecars={} blob_txs={}",
            sidecar_slice.len(),
            blob_txs.len()
        ));
    }
    if blob_txs.is_empty() {
        return Ok(Vec::new());
    }

    let block_hash = header.hash();
    let total_blobs: usize = sidecar_slice.iter().map(|s| s.blobs.len()).sum();
    if total_blobs > MAX_BLOBS_PER_BLOCK {
        return Err(format!(
            "too many blobs in block: have {total_blobs}, permitted {MAX_BLOBS_PER_BLOCK}"
        ));
    }

    let mut validated = Vec::with_capacity(sidecar_slice.len());
    for ((tx_index, tx_hash, vhashes), sc) in blob_txs.into_iter().zip(sidecar_slice.iter()) {
        if sc.block_number != header.number {
            return Err(format!(
                "sidecar block_number mismatch: got {}, expected {}",
                sc.block_number, header.number
            ));
        }
        if sc.block_hash != block_hash {
            return Err(format!(
                "sidecar block_hash mismatch: got {:?}, expected {:?}",
                sc.block_hash, block_hash
            ));
        }
        if sc.tx_index != tx_index {
            return Err(format!(
                "sidecar tx_index mismatch: got {}, expected {tx_index}",
                sc.tx_index
            ));
        }
        if sc.tx_hash != tx_hash {
            return Err(format!(
                "sidecar tx_hash mismatch: got {:?}, expected {tx_hash:?}",
                sc.tx_hash
            ));
        }
        if sc.blobs.len() != vhashes.len()
            || sc.commitments.len() != vhashes.len()
            || sc.proofs.len() != vhashes.len()
        {
            return Err("sidecar blob/commitment/proof count mismatch with tx versioned hashes".into());
        }

        for (i, expected_hash) in vhashes.iter().enumerate() {
            let blob_bytes = &sc.blobs[i];
            let comm_bytes = &sc.commitments[i];
            let proof_bytes = &sc.proofs[i];
            if blob_bytes.len() != BYTES_PER_BLOB
                || comm_bytes.len() != BYTES_PER_COMMITMENT
                || proof_bytes.len() != BYTES_PER_PROOF
            {
                return Err(format!("sidecar blob {i} has invalid fixed byte length"));
            }
            let computed = kzg_commitment_to_versioned_hash(comm_bytes);
            if computed != *expected_hash {
                return Err(format!(
                    "blob {i}: computed hash {computed:#x} mismatches tx hash {expected_hash:#x}"
                ));
            }
            let blob_arr: Box<[u8; BYTES_PER_BLOB]> = blob_bytes
                .as_ref()
                .try_into()
                .map_err(|_| format!("blob {i} length conversion failed"))
                .map(Box::new)?;
            let comm_arr: [u8; BYTES_PER_COMMITMENT] = comm_bytes
                .as_ref()
                .try_into()
                .map_err(|_| format!("commitment {i} length conversion failed"))?;
            let proof_arr: [u8; BYTES_PER_PROOF] = proof_bytes
                .as_ref()
                .try_into()
                .map_err(|_| format!("proof {i} length conversion failed"))?;
            verify_blob_kzg_proof(*blob_arr, comm_arr, proof_arr)
                .map_err(|e| format!("invalid blob {i} KZG proof: {e:?}"))?;
        }
        validated.push(sc.clone());
    }

    Ok(validated)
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

/// Bounded LRU + `Store` (`MISC_VALUES`) cache for validated BSC blob sidecars.
#[derive(Clone)]
pub struct BscBlobSidecarStore {
    cache: Arc<Mutex<LruCache<H256, Arc<Vec<BscBlobSidecar>>>>>,
    persisted_heights: Arc<Mutex<Option<BTreeSet<u64>>>>,
}

impl Default for BscBlobSidecarStore {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for BscBlobSidecarStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BscBlobSidecarStore")
            .field("cached_blocks", &self.cache.lock().len())
            .finish()
    }
}

impl BscBlobSidecarStore {
    pub fn new() -> Self {
        let cap = NonZeroUsize::new(SIDECAR_CACHE_CAPACITY).unwrap();
        Self {
            cache: Arc::new(Mutex::new(LruCache::new(cap))),
            persisted_heights: Arc::new(Mutex::new(None)),
        }
    }

    /// Persists already-validated sidecars for `(block_number, block_hash)` and prunes heights
    /// older than `anchor_head.saturating_sub(SIDECAR_RETENTION_BLOCKS)`.
    pub fn put(
        &self,
        store: &Store,
        block_number: u64,
        block_hash: H256,
        sidecars: Vec<BscBlobSidecar>,
    ) {
        if sidecars.is_empty() {
            return;
        }
        let anchor_head = store
            .get_latest_block_number()
            .unwrap_or(block_number)
            .max(block_number);
        let cutoff = anchor_head.saturating_sub(SIDECAR_RETENTION_BLOCKS);
        if block_number < cutoff {
            return;
        }

        let arc = Arc::new(sidecars);
        let mut encoded = Vec::new();
        (*arc).encode(&mut encoded);

        let hk = height_key(block_number);
        let mut evicted = Vec::new();
        let mut to_prune = Vec::new();

        // Hold `persisted_heights` across read-modify-write + `write_misc_batch` so concurrent
        // P2P body validations never lose updates to `bh:<height>` or `bm:heights` and we avoid
        // cloning the entire `BTreeSet<u64>` on every blob block write.
        {
            let mut heights_guard = self.persisted_heights.lock();
            let mut hval = store.get_misc_bytes(&hk).ok().flatten().unwrap_or_default();
            if !hval
                .as_chunks::<32>()
                .0
                .iter()
                .any(|c| c == block_hash.as_fixed_bytes())
            {
                hval.extend_from_slice(block_hash.as_bytes());
            }

            let mut puts = vec![(sidecar_key(block_hash), encoded), (hk, hval)];
            let mut deletes = vec![KEY_LEGACY_LOWEST_HEIGHT.to_vec()];

            let set = heights_guard.get_or_insert_with(|| {
                store
                    .get_misc_bytes(KEY_HEIGHTS_META)
                    .ok()
                    .flatten()
                    .map(|b| decode_height_set(&b))
                    .unwrap_or_default()
            });
            let inserted_new_height = set.insert(block_number);

            for &oldest in set.iter().take(SIDECAR_PRUNE_HEIGHTS_PER_WRITE) {
                if oldest >= cutoff {
                    break;
                }
                to_prune.push(oldest);
            }
            for &oldest in &to_prune {
                set.remove(&oldest);
                let old_hk = height_key(oldest);
                if let Some(raw) = store.get_misc_bytes(&old_hk).ok().flatten() {
                    for chunk in raw.as_chunks::<32>().0 {
                        let h = H256::from_slice(chunk);
                        deletes.push(sidecar_key(h));
                        evicted.push(h);
                    }
                }
                deletes.push(old_hk);
            }
            puts.push((KEY_HEIGHTS_META.to_vec(), encode_height_set(set)));

            if let Err(err) = store.write_misc_batch(&puts, &deletes) {
                if inserted_new_height {
                    set.remove(&block_number);
                }
                for oldest in to_prune {
                    set.insert(oldest);
                }
                tracing::warn!(
                    "[blob_sidecars] failed to persist sidecars for #{block_number}: {err}"
                );
                return;
            }
        }
        let mut cache = self.cache.lock();
        cache.put(block_hash, arc);
        for h in evicted {
            let _ = cache.pop(&h);
        }
    }

    pub fn get(&self, store: &Store, block_hash: H256) -> Option<Arc<Vec<BscBlobSidecar>>> {
        if let Some(hit) = self.cache.lock().get(&block_hash).cloned() {
            return Some(hit);
        }
        let raw = store.get_misc_bytes(&sidecar_key(block_hash)).ok().flatten()?;
        let decoded = Vec::<BscBlobSidecar>::decode(&raw).ok()?;
        let arc = Arc::new(decoded);
        self.cache.lock().put(block_hash, arc.clone());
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
    let block_hash = match resolve_block_param_hash(req, 0, bsc_ctx) {
        Ok(h) => h,
        Err(RpcErr::ResourceNotFound(_)) => return Ok(Value::Null),
        Err(err) => return Err(err),
    };
    let Some(header) = bsc_ctx
        .store
        .get_block_header_by_hash(block_hash)
        .map_err(|e| RpcErr::Internal(e.to_string()))?
    else {
        return Ok(Value::Null);
    };
    if let Some(sidecars) = bsc_ctx.blob_sidecars.get(&bsc_ctx.store, block_hash) {
        let out: Vec<Value> = sidecars
            .iter()
            .map(|s| marshal_blob_sidecar_json(s, full_blob))
            .collect();
        return Ok(Value::Array(out));
    }
    // Per `go-bsc` (`api.go:1303`), valid Cancun+ blocks with zero blob gas/txs return `[]`.
    if bsc_ctx
        .chain_spec
        .is_cancun_active_at_timestamp(header.number, header.timestamp)
        && header.blob_gas_used == Some(0)
    {
        return Ok(Value::Array(Vec::new()));
    }
    Ok(Value::Null)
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
    fn blob_sidecar_rlp_roundtrip_bounds_and_full_blob_truncation() {
        let mut blob = vec![0xab; BYTES_PER_BLOB];
        blob[0] = 0x01;
        blob[31] = 0x22;
        let sc = BscBlobSidecar {
            blobs: vec![Bytes::from(blob)],
            commitments: vec![Bytes::from(vec![0xc0; BYTES_PER_COMMITMENT])],
            proofs: vec![Bytes::from(vec![0xd0; BYTES_PER_PROOF])],
            block_number: 7,
            block_hash: H256::from_low_u64_be(0x77),
            tx_index: 0,
            tx_hash: H256::from_low_u64_be(0x99),
        };
        let mut buf = Vec::new();
        sc.encode(&mut buf);
        let decoded = BscBlobSidecar::decode(&buf).expect("decode sidecar");
        assert_eq!(decoded, sc);

        // Wrong blob length must be rejected during RLP decode.
        let bad = BscBlobSidecar {
            blobs: vec![Bytes::from(vec![0xab; 128])],
            commitments: vec![Bytes::from(vec![0xc0; BYTES_PER_COMMITMENT])],
            proofs: vec![Bytes::from(vec![0xd0; BYTES_PER_PROOF])],
            block_number: 7,
            block_hash: H256::from_low_u64_be(0x77),
            tx_index: 0,
            tx_hash: H256::from_low_u64_be(0x99),
        };
        let mut bad_buf = Vec::new();
        bad.encode(&mut bad_buf);
        assert!(BscBlobSidecar::decode(&bad_buf).is_err());

        let full_json = marshal_blob_sidecar_json(&decoded, true);
        let full_hex = full_json["blobSidecar"]["blobs"][0].as_str().unwrap();
        assert_eq!(full_hex.len(), 2 + BYTES_PER_BLOB * 2);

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
