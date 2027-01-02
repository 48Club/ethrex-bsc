//! `bsc/1` and `bsc/2` RLPx subprotocol wire packets:
//! - `0x00` `BscCapPacket`: `[protocolVersion, extra]` exchanged immediately after `Hello`
//! - `0x01` `VotesPacket`: `[[VoteEnvelope, ...]]` Fast Finality BLS vote gossip (`bsc/1` & `bsc/2`)
//! - `0x02` `GetBlocksByRangePacket`: `[requestId, startBlockHeight, startBlockHash, count]` (`bsc/2`)
//! - `0x03` `BlocksByRangePacket`: `[requestId, [BlockData, ...]]` (`bsc/2`, up to 64 blocks;
//!   tolerates 3/4/5/6-field `BlockData` RLP items from `go-bsc` and `reth-bsc` peers)

use bytes::Bytes;
use ethereum_types::H256;
use ethrex_common::types::{Block, BlockBody, BlockHeader, Transaction, Withdrawal};
use ethrex_p2p::rlpx::message::BscSubprotocolMessage;
use ethrex_rlp::{
    decode::RLPDecode,
    encode::RLPEncode,
    error::RLPDecodeError,
    structs::{Decoder, Encoder},
};

use crate::consensus::parlia::VoteEnvelope;

pub const BSC_PROTO_V1: u64 = 1;
pub const BSC_PROTO_V2: u64 = 2;

pub const BSC_CAP_PACKET_CODE: u8 = 0x00;
pub const VOTES_PACKET_CODE: u8 = 0x01;
pub const GET_BLOCKS_BY_RANGE_PACKET_CODE: u8 = 0x02;
pub const BLOCKS_BY_RANGE_PACKET_CODE: u8 = 0x03;

/// Maximum block count allowed in a single `GetBlocksByRangePacket` (`go-bsc` `MaxRequestRangeBlocksCount = 64`).
pub const MAX_REQUEST_RANGE_BLOCKS_COUNT: u64 = 64;

/// `0x00` `BscCapPacket`: capability handshake packet on `bsc/1` and `bsc/2`.
///
/// Matches `go-bsc` `type BscCapPacket struct { ProtocolVersion uint; Extra rlp.RawValue }` with
/// `defaultExtra = []byte{0x00}` (`[0xc2, 0x02, 0x00]` for `bsc/2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BscCapPacket {
    pub protocol_version: u64,
    pub extra: Bytes,
}

impl BscCapPacket {
    pub fn new(protocol_version: u64) -> Self {
        Self {
            protocol_version,
            extra: Bytes::from_static(&[0x00]),
        }
    }

    pub fn into_subprotocol_message(&self) -> BscSubprotocolMessage {
        let mut payload = Vec::with_capacity(16);
        self.encode(&mut payload);
        BscSubprotocolMessage {
            code: BSC_CAP_PACKET_CODE,
            payload: Bytes::from(payload),
        }
    }
}

impl RLPEncode for BscCapPacket {
    fn encode(&self, buf: &mut dyn bytes::BufMut) {
        let mut pv_rlp = Vec::with_capacity(9);
        self.protocol_version.encode(&mut pv_rlp);
        let raw_extra: &[u8] = if self.extra.is_empty() {
            &[0x80]
        } else {
            &self.extra
        };
        let total_len = pv_rlp.len() + raw_extra.len();
        let mut out = Vec::with_capacity(total_len + 9);
        write_rlp_list_header(total_len, &mut out);
        out.extend_from_slice(&pv_rlp);
        out.extend_from_slice(raw_extra);
        buf.put_slice(&out);
    }
}

impl RLPDecode for BscCapPacket {
    fn decode_unfinished(rlp: &[u8]) -> Result<(Self, &[u8]), RLPDecodeError> {
        let dec = Decoder::new(rlp)?;
        let (protocol_version, dec) = dec.decode_field("protocol_version")?;
        let (extra, dec) = if dec.is_done() {
            (Bytes::new(), dec)
        } else {
            let (raw, next_dec) = dec.get_encoded_item_ref()?;
            (Bytes::copy_from_slice(raw), next_dec)
        };
        let rest = dec.finish_unchecked();
        Ok((
            Self {
                protocol_version,
                extra,
            },
            rest,
        ))
    }
}

/// `0x01` `VotesPacket`: Go-style 1-field struct `struct { Votes []*VoteEnvelope }` RLP-encoded as
/// `[[VoteEnvelope, ...]]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VotesPacket {
    pub votes: Vec<VoteEnvelope>,
}

impl VotesPacket {
    pub fn into_subprotocol_message(&self) -> BscSubprotocolMessage {
        let mut inner_list = Vec::with_capacity(self.votes.len() * 224 + 8);
        self.votes.encode(&mut inner_list);
        let mut outer = Vec::with_capacity(inner_list.len() + 9);
        write_rlp_list_header(inner_list.len(), &mut outer);
        outer.extend_from_slice(&inner_list);
        BscSubprotocolMessage {
            code: VOTES_PACKET_CODE,
            payload: Bytes::from(outer),
        }
    }

    pub fn decode_payload(payload: &[u8]) -> Result<Self, RLPDecodeError> {
        const MAX_VOTES_PER_PACKET: usize = 256;
        let list_rlp = if let Ok(dec) = Decoder::new(payload)
            && let Ok((inner, _)) = dec.get_encoded_item_ref()
            && inner.first().is_some_and(|&b| b >= 0xc0)
        {
            inner
        } else {
            payload
        };
        let mut dec = Decoder::new(list_rlp)?;
        let mut votes = Vec::new();
        while !dec.is_done() {
            if votes.len() >= MAX_VOTES_PER_PACKET {
                return Err(RLPDecodeError::Custom(format!(
                    "VotesPacket exceeded max votes ({MAX_VOTES_PER_PACKET})"
                )));
            }
            let (vote, next): (VoteEnvelope, _) = dec.decode_field("vote")?;
            votes.push(vote);
            dec = next;
        }
        let _ = dec.finish_unchecked();
        Ok(Self { votes })
    }
}

/// `0x02` `GetBlocksByRangePacket` (`bsc/2`): requests `count` consecutive ancestor blocks ending
/// at `(start_block_height, start_block_hash)` and walking backwards towards genesis.
///
/// Field order matches `go-bsc` `GetBlocksByRangePacket`:
/// `[request_id, start_block_height, start_block_hash, count]`.
///
/// Note on `go-bsc` field semantics:
/// - If `start_block_hash != H256::zero()`, lookup starts from `start_block_hash` and walks
///   `parent_hash` for up to `count` blocks.
/// - Otherwise lookup starts from canonical block `start_block_height` and walks downwards
///   `start_block_height, start_block_height - 1, ...` for up to `count` blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetBlocksByRangePacket {
    pub request_id: u64,
    pub start_block_height: u64,
    pub start_block_hash: H256,
    pub count: u64,
}

impl GetBlocksByRangePacket {
    pub fn into_subprotocol_message(&self) -> BscSubprotocolMessage {
        let mut payload = Vec::with_capacity(64);
        self.encode(&mut payload);
        BscSubprotocolMessage {
            code: GET_BLOCKS_BY_RANGE_PACKET_CODE,
            payload: Bytes::from(payload),
        }
    }
}

impl RLPEncode for GetBlocksByRangePacket {
    fn encode(&self, buf: &mut dyn bytes::BufMut) {
        Encoder::new(buf)
            .encode_field(&self.request_id)
            .encode_field(&self.start_block_height)
            .encode_field(&self.start_block_hash)
            .encode_field(&self.count)
            .finish();
    }
}

impl RLPDecode for GetBlocksByRangePacket {
    fn decode_unfinished(rlp: &[u8]) -> Result<(Self, &[u8]), RLPDecodeError> {
        let dec = Decoder::new(rlp)?;
        let (request_id, dec) = dec.decode_field("request_id")?;
        let (start_block_height, dec) = dec.decode_field("start_block_height")?;
        let (start_block_hash, dec) = dec.decode_field("start_block_hash")?;
        let (count, dec) = dec.decode_field("count")?;
        let rest = dec.finish()?;
        Ok((
            Self {
                request_id,
                start_block_height,
                start_block_hash,
                count,
            },
            rest,
        ))
    }
}

/// `0x03` `BlocksByRangePacket` (`bsc/2`): response carrying `[requestId, [BlockData, ...]]`.
#[derive(Debug, Clone, Default)]
pub struct BlocksByRangePacket {
    pub request_id: u64,
    pub blocks: Vec<Block>,
    pub sidecars: Vec<(u64, H256, Vec<crate::rpc::blob_sidecars::BscBlobSidecar>)>,
}

impl BlocksByRangePacket {
    pub fn into_subprotocol_message(&self) -> BscSubprotocolMessage {
        let mut blocks_list_payload = Vec::new();
        for block in &self.blocks {
            let blk_hash = block.header.hash();
            let blk_sidecars = self
                .sidecars
                .iter()
                .find(|(_, h, _)| *h == blk_hash)
                .map(|(_, _, sc)| sc.as_slice());
            encode_bsc_range_block_item(block, blk_sidecars, &mut blocks_list_payload);
        }

        // Wrap `blocks_list_payload` as an RLP list
        let mut blocks_rlp = Vec::with_capacity(blocks_list_payload.len() + 9);
        write_rlp_list_header(blocks_list_payload.len(), &mut blocks_rlp);
        blocks_rlp.extend_from_slice(&blocks_list_payload);

        // Wrap `[request_id, blocks_rlp]` as outer RLP list
        let mut req_id_rlp = Vec::with_capacity(9);
        self.request_id.encode(&mut req_id_rlp);

        let total_len = req_id_rlp.len() + blocks_rlp.len();
        let mut outer = Vec::with_capacity(total_len + 9);
        write_rlp_list_header(total_len, &mut outer);
        outer.extend_from_slice(&req_id_rlp);
        outer.extend_from_slice(&blocks_rlp);

        BscSubprotocolMessage {
            code: BLOCKS_BY_RANGE_PACKET_CODE,
            payload: Bytes::from(outer),
        }
    }

    pub fn decode_payload(payload: &[u8]) -> Result<Self, RLPDecodeError> {
        let dec = Decoder::new(payload)?;
        let (request_id, dec): (u64, _) = dec.decode_field("request_id")?;
        let (blocks_raw, dec) = dec.get_encoded_item_ref()?;
        let _ = dec.finish_unchecked();

        let mut list_dec = Decoder::new(blocks_raw)?;
        let mut blocks = Vec::new();
        let mut sidecars = Vec::new();
        let mut decoded_tx_bytes: usize = 0;
        const MAX_RANGE_TX_BYTES: usize = 16 * 1024 * 1024;
        while !list_dec.is_done() {
            if blocks.len() >= MAX_REQUEST_RANGE_BLOCKS_COUNT as usize {
                return Err(RLPDecodeError::Custom(format!(
                    "BlocksByRange exceeded max block count ({MAX_REQUEST_RANGE_BLOCKS_COUNT})"
                )));
            }
            let (item_rlp, next_dec) = list_dec.get_encoded_item_ref()?;
            list_dec = next_dec;
            decoded_tx_bytes = decoded_tx_bytes.saturating_add(item_rlp.len());
            if decoded_tx_bytes > MAX_RANGE_TX_BYTES {
                return Err(RLPDecodeError::Custom(format!(
                    "BlocksByRange exceeded max decoded bytes ({decoded_tx_bytes} > {MAX_RANGE_TX_BYTES})"
                )));
            }
            let (blk, opt_sidecars) = decode_bsc_range_block_item_with_sidecars(item_rlp)?;
            if blk.body.transactions.iter().any(|tx| tx.tx_type().is_l2_only()) {
                return Err(RLPDecodeError::Custom(
                    "BlocksByRange contains disallowed L2-only transaction type".to_string(),
                ));
            }
            if let Some(sc) = opt_sidecars {
                sidecars.push((blk.header.number, blk.header.hash(), sc));
            }
            blocks.push(blk);
        }

        Ok(Self {
            request_id,
            blocks,
            sidecars,
        })
    }
}

fn write_rlp_list_header(payload_len: usize, out: &mut Vec<u8>) {
    if payload_len < 56 {
        out.push(0xc0 + payload_len as u8);
    } else {
        let be = payload_len.to_be_bytes();
        let first_nz = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
        let len_bytes = &be[first_nz..];
        out.push(0xf7 + len_bytes.len() as u8);
        out.extend_from_slice(len_bytes);
    }
}

fn encode_bsc_range_block_item(
    block: &Block,
    sidecars: Option<&[crate::rpc::blob_sidecars::BscBlobSidecar]>,
    out: &mut Vec<u8>,
) {
    let mut enc = Encoder::new(out)
        .encode_field(&block.header)
        .encode_field(&block.body.transactions)
        .encode_field(&block.body.ommers);
    if let Some(withdrawals) = &block.body.withdrawals {
        enc = enc.encode_field(withdrawals);
        if let Some(sc) = sidecars
            && !sc.is_empty()
        {
            let mut sc_buf = Vec::new();
            sc.to_vec().encode(&mut sc_buf);
            enc = enc.encode_raw(&sc_buf);
        }
    } else if block.header.withdrawals_root.is_some() {
        let empty: Vec<Withdrawal> = Vec::new();
        enc = enc.encode_field(&empty);
        if let Some(sc) = sidecars
            && !sc.is_empty()
        {
            let mut sc_buf = Vec::new();
            sc.to_vec().encode(&mut sc_buf);
            enc = enc.encode_raw(&sc_buf);
        }
    }
    enc.finish();
}

/// Decodes a 3-, 4-, 5-, or 6-field `BlockData` RLP list (`[header, txs, uncles, withdrawals?, sidecars?, bal?]`),
/// returning both the normalized [`Block`] and any optional BSC blob sidecars carried in the 5th field.
pub fn decode_bsc_range_block_item_with_sidecars(
    item_rlp: &[u8],
) -> Result<(Block, Option<Vec<crate::rpc::blob_sidecars::BscBlobSidecar>>), RLPDecodeError> {
    let dec = Decoder::new(item_rlp)?;
    let (header, dec): (BlockHeader, _) = dec.decode_field("header")?;
    let (txs_rlp, dec) = dec.get_encoded_item_ref()?;
    let transactions = decode_tx_list_items(txs_rlp)?;
    let (ommers, dec): (Vec<BlockHeader>, _) = dec.decode_field("ommers")?;
    let (opt_withdrawals, mut dec): (Option<Vec<Withdrawal>>, _) = dec.decode_optional_field();
    let opt_sidecars = if !dec.is_done() {
        let (sidecars_rlp, next_dec) = dec.get_encoded_item_ref()?;
        dec = next_dec;
        let sc_list = crate::rpc::blob_sidecars::decode_bounded_blob_sidecars(sidecars_rlp)?;
        (!sc_list.is_empty()).then_some(sc_list)
    } else {
        None
    };
    // Ignore optional trailing BAL (6th field).
    let _ = dec.finish_unchecked();

    let withdrawals = if header.withdrawals_root.is_some() {
        Some(opt_withdrawals.unwrap_or_default())
    } else {
        None
    };

    Ok((
        Block::new(
            header,
            BlockBody {
                transactions,
                ommers,
                withdrawals,
            },
        ),
        opt_sidecars,
    ))
}

/// Tolerantly decodes a 3-, 4-, 5-, or 6-field `BlockData` RLP list (`[header, txs, uncles, withdrawals?, sidecars?, bal?]`),
/// normalizing `withdrawals = Some(vec![])` whenever `header.withdrawals_root.is_some()`.
pub fn decode_bsc_range_block_item(item_rlp: &[u8]) -> Result<Block, RLPDecodeError> {
    decode_bsc_range_block_item_with_sidecars(item_rlp).map(|(blk, _)| blk)
}

fn decode_tx_list_items(txs_rlp: &[u8]) -> Result<Vec<Transaction>, RLPDecodeError> {
    const MAX_TXS_PER_WIRE_BLOCK: usize = 32_768;
    let mut dec = Decoder::new(txs_rlp)?;
    let mut txs = Vec::new();
    while !dec.is_done() {
        if txs.len() >= MAX_TXS_PER_WIRE_BLOCK {
            return Err(RLPDecodeError::Custom(format!(
                "block transaction list exceeded max {MAX_TXS_PER_WIRE_BLOCK}"
            )));
        }
        let (item, next_dec) = dec.get_encoded_item_ref()?;
        dec = next_dec;
        // In `BlocksByRange` / `NewBlock`, typed EIP-2718 transactions are encoded as RLP byte
        // strings (`0x80..0xb7` / `0xb8..0xbf`) whereas Legacy transactions are RLP lists (`>= 0xc0`).
        let tx = if item.first().is_some_and(|&b| b < 0xc0) {
            let raw_bytes = Bytes::decode(item)?;
            Transaction::decode_canonical(&raw_bytes)?
        } else {
            Transaction::decode(item)?
        };
        txs.push(tx);
    }
    Ok(txs)
}

/// Decodes any `bsc/1` or `bsc/2` [`BscSubprotocolMessage`] into a typed enum.
#[derive(Debug, Clone)]
pub enum DecodedBscPacket {
    Cap(BscCapPacket),
    Votes(VotesPacket),
    GetBlocksByRange(GetBlocksByRangePacket),
    BlocksByRange(BlocksByRangePacket),
}

impl DecodedBscPacket {
    pub fn decode(msg: &BscSubprotocolMessage) -> Result<Self, RLPDecodeError> {
        match msg.code {
            BSC_CAP_PACKET_CODE => Ok(Self::Cap(BscCapPacket::decode(&msg.payload)?)),
            VOTES_PACKET_CODE => Ok(Self::Votes(VotesPacket::decode_payload(&msg.payload)?)),
            GET_BLOCKS_BY_RANGE_PACKET_CODE => Ok(Self::GetBlocksByRange(
                GetBlocksByRangePacket::decode(&msg.payload)?,
            )),
            BLOCKS_BY_RANGE_PACKET_CODE => Ok(Self::BlocksByRange(
                BlocksByRangePacket::decode_payload(&msg.payload)?,
            )),
            _ => Err(RLPDecodeError::MalformedData),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{chainspec::bsc_testnet, consensus::parlia::BlsSigner, consensus::parlia::VoteData};

    #[test]
    fn test_bsc_cap_votes_and_range_packets_roundtrip() {
        let cap = BscCapPacket::new(BSC_PROTO_V2);
        let msg = cap.into_subprotocol_message();
        assert_eq!(msg.payload.as_ref(), &[0xc2, 0x02, 0x00]);
        let DecodedBscPacket::Cap(decoded_cap) = DecodedBscPacket::decode(&msg).unwrap() else {
            panic!("expected Cap");
        };
        assert_eq!(decoded_cap, cap);

        let signer = BlsSigner::from_seed(&[0x77; 32]).unwrap();
        let vote = signer.sign_vote(VoteData {
            source_number: 10,
            source_hash: H256::repeat_byte(0x11),
            target_number: 11,
            target_hash: H256::repeat_byte(0x22),
        });
        let votes_pkt = VotesPacket {
            votes: vec![vote.clone()],
        };
        let votes_msg = votes_pkt.into_subprotocol_message();
        // Verify outer 1-field Go struct list wrapper `[[VoteEnvelope, ...]]`.
        let outer_dec = Decoder::new(&votes_msg.payload).unwrap();
        let (inner_votes, outer_rest): (Vec<VoteEnvelope>, _) =
            outer_dec.decode_field("votes").unwrap();
        outer_rest.finish().unwrap();
        assert_eq!(inner_votes, vec![vote.clone()]);
        let DecodedBscPacket::Votes(decoded_votes) = DecodedBscPacket::decode(&votes_msg).unwrap()
        else {
            panic!("expected Votes");
        };
        assert_eq!(decoded_votes.votes, vec![vote]);

        let req = GetBlocksByRangePacket {
            request_id: 42,
            start_block_height: 1_000,
            start_block_hash: H256::repeat_byte(0xab),
            count: 64,
        };
        let req_msg = req.into_subprotocol_message();
        // Verify exact `go-bsc` RLP field order: `[request_id, start_block_height, start_block_hash, count]`.
        let req_dec = Decoder::new(&req_msg.payload).unwrap();
        let (f_req_id, req_dec): (u64, _) = req_dec.decode_field("request_id").unwrap();
        let (f_height, req_dec): (u64, _) = req_dec.decode_field("start_block_height").unwrap();
        let (f_hash, req_dec): (H256, _) = req_dec.decode_field("start_block_hash").unwrap();
        let (f_count, req_dec): (u64, _) = req_dec.decode_field("count").unwrap();
        req_dec.finish().unwrap();
        assert_eq!(
            (f_req_id, f_height, f_hash, f_count),
            (42, 1_000, H256::repeat_byte(0xab), 64)
        );
        let DecodedBscPacket::GetBlocksByRange(decoded_req) =
            DecodedBscPacket::decode(&req_msg).unwrap()
        else {
            panic!("expected GetBlocksByRange");
        };
        assert_eq!(decoded_req, req);

        // BlocksByRangePacket roundtrip + trailing sidecar tolerance
        let spec = bsc_testnet();
        let genesis_blk = spec.genesis_block();
        let blk = Block::new(
            BlockHeader {
                base_fee_per_gas: Some(0),
                withdrawals_root: Some(crate::consensus::parlia::EMPTY_WITHDRAWALS_HASH),
                hash: Default::default(),
                ..genesis_blk.header
            },
            BlockBody {
                transactions: vec![],
                ommers: vec![],
                withdrawals: Some(vec![]),
            },
        );
        let resp = BlocksByRangePacket {
            request_id: 42,
            blocks: vec![blk.clone()],
            sidecars: Vec::new(),
        };
        let DecodedBscPacket::BlocksByRange(decoded_resp) =
            DecodedBscPacket::decode(&resp.into_subprotocol_message()).unwrap()
        else {
            panic!("expected BlocksByRange");
        };
        assert_eq!(decoded_resp.request_id, 42);
        assert_eq!(decoded_resp.blocks.len(), 1);
        assert_eq!(decoded_resp.blocks[0].header.hash(), blk.header.hash());
        assert_eq!(decoded_resp.blocks[0].body.withdrawals, Some(vec![]));

        // Craft a 5-field BlockData `[header, [], [], [], [valid_sidecar]]` and verify decode.
        let mut five_field = Vec::new();
        let empty_txs: Vec<Transaction> = Vec::new();
        let empty_ommers: Vec<BlockHeader> = Vec::new();
        let empty_w: Vec<Withdrawal> = Vec::new();
        let valid_sidecars = vec![crate::rpc::blob_sidecars::BscBlobSidecar {
            blobs: vec![Bytes::from(vec![0u8; crate::rpc::blob_sidecars::BYTES_PER_BLOB])],
            commitments: vec![Bytes::from(
                vec![0xc0u8; crate::rpc::blob_sidecars::BYTES_PER_COMMITMENT],
            )],
            proofs: vec![Bytes::from(
                vec![0xd0u8; crate::rpc::blob_sidecars::BYTES_PER_PROOF],
            )],
            block_number: blk.header.number,
            block_hash: blk.header.hash(),
            tx_index: 0,
            tx_hash: H256::zero(),
        }];
        Encoder::new(&mut five_field)
            .encode_field(&blk.header)
            .encode_field(&empty_txs)
            .encode_field(&empty_ommers)
            .encode_field(&empty_w)
            .encode_field(&valid_sidecars)
            .finish();
        let (decoded_5, sc_5) = decode_bsc_range_block_item_with_sidecars(&five_field).unwrap();
        assert_eq!(decoded_5.header.hash(), blk.header.hash());
        assert_eq!(sc_5.unwrap().len(), 1);

        // Malformed sidecars must be rejected instead of silently ignored.
        let mut bad_five = Vec::new();
        let dummy_sidecars: Vec<Bytes> = vec![Bytes::from_static(b"sidecar")];
        Encoder::new(&mut bad_five)
            .encode_field(&blk.header)
            .encode_field(&empty_txs)
            .encode_field(&empty_ommers)
            .encode_field(&empty_w)
            .encode_field(&dummy_sidecars)
            .finish();
        assert!(decode_bsc_range_block_item_with_sidecars(&bad_five).is_err());
    }
}
