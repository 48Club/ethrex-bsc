//! `bsc/1` and `bsc/2` RLPx subprotocol wire packets:
//! - `0x00` `BscCapPacket`: `[protocolVersion, extra]` exchanged immediately after `Hello`
//! - `0x01` `VotesPacket`: `[VoteEnvelope, ...]` Fast Finality BLS vote gossip (`bsc/1` & `bsc/2`)
//! - `0x02` `GetBlocksByRangePacket`: `[requestId, count, startBlockHeight, startBlockHash]` (`bsc/2`)
//! - `0x03` `BlocksByRangePacket`: `[requestId, [BlockData, ...]]` (`bsc/2`, up to 128 blocks;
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

/// Maximum block count allowed in a single `GetBlocksByRangePacket` (`go-bsc` `MaxRequestRangeBlocksCount = 128`).
pub const MAX_REQUEST_RANGE_BLOCKS_COUNT: u64 = 128;

/// `0x00` `BscCapPacket`: capability handshake packet on `bsc/1` and `bsc/2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BscCapPacket {
    pub protocol_version: u64,
    pub extra: Bytes,
}

impl BscCapPacket {
    pub fn new(protocol_version: u64) -> Self {
        Self {
            protocol_version,
            extra: Bytes::new(),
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
        Encoder::new(buf)
            .encode_field(&self.protocol_version)
            .encode_field(&self.extra)
            .finish();
    }
}

impl RLPDecode for BscCapPacket {
    fn decode_unfinished(rlp: &[u8]) -> Result<(Self, &[u8]), RLPDecodeError> {
        let dec = Decoder::new(rlp)?;
        let (protocol_version, dec) = dec.decode_field("protocol_version")?;
        let (extra, dec) = dec.decode_optional_field();
        let rest = dec.finish_unchecked();
        Ok((
            Self {
                protocol_version,
                extra: extra.unwrap_or_default(),
            },
            rest,
        ))
    }
}

/// `0x01` `VotesPacket`: list of BLS Fast Finality [`VoteEnvelope`]s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VotesPacket {
    pub votes: Vec<VoteEnvelope>,
}

impl VotesPacket {
    pub fn into_subprotocol_message(&self) -> BscSubprotocolMessage {
        let mut payload = Vec::with_capacity(self.votes.len() * 224 + 8);
        self.votes.encode(&mut payload);
        BscSubprotocolMessage {
            code: VOTES_PACKET_CODE,
            payload: Bytes::from(payload),
        }
    }

    pub fn decode_payload(payload: &[u8]) -> Result<Self, RLPDecodeError> {
        let votes = Vec::<VoteEnvelope>::decode(payload)?;
        Ok(Self { votes })
    }
}

/// `0x02` `GetBlocksByRangePacket` (`bsc/2`): requests `count` consecutive ancestor blocks ending
/// at `(start_block_height, start_block_hash)` and walking backwards towards genesis.
///
/// Note on `go-bsc` field semantics:
/// - If `start_block_hash != H256::zero()`, lookup starts from `start_block_hash` and walks
///   `parent_hash` for up to `count` blocks.
/// - Otherwise lookup starts from canonical block `start_block_height` and walks downwards
///   `start_block_height, start_block_height - 1, ...` for up to `count` blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetBlocksByRangePacket {
    pub request_id: u64,
    pub count: u64,
    pub start_block_height: u64,
    pub start_block_hash: H256,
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
            .encode_field(&self.count)
            .encode_field(&self.start_block_height)
            .encode_field(&self.start_block_hash)
            .finish();
    }
}

impl RLPDecode for GetBlocksByRangePacket {
    fn decode_unfinished(rlp: &[u8]) -> Result<(Self, &[u8]), RLPDecodeError> {
        let dec = Decoder::new(rlp)?;
        let (request_id, dec) = dec.decode_field("request_id")?;
        let (count, dec) = dec.decode_field("count")?;
        let (start_block_height, dec) = dec.decode_field("start_block_height")?;
        let (start_block_hash, dec) = dec.decode_field("start_block_hash")?;
        let rest = dec.finish()?;
        Ok((
            Self {
                request_id,
                count,
                start_block_height,
                start_block_hash,
            },
            rest,
        ))
    }
}

/// `0x03` `BlocksByRangePacket` (`bsc/2`): response carrying `[requestId, [BlockData, ...]]`.
#[derive(Debug, Clone)]
pub struct BlocksByRangePacket {
    pub request_id: u64,
    pub blocks: Vec<Block>,
}

impl BlocksByRangePacket {
    pub fn into_subprotocol_message(&self) -> BscSubprotocolMessage {
        let mut blocks_list_payload = Vec::new();
        for block in &self.blocks {
            encode_bsc_range_block_item(block, &mut blocks_list_payload);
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
        while !list_dec.is_done() {
            let (item_rlp, next_dec) = list_dec.get_encoded_item_ref()?;
            list_dec = next_dec;
            blocks.push(decode_bsc_range_block_item(item_rlp)?);
        }

        Ok(Self { request_id, blocks })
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

fn encode_bsc_range_block_item(block: &Block, out: &mut Vec<u8>) {
    let mut enc = Encoder::new(out)
        .encode_field(&block.header)
        .encode_field(&block.body.transactions)
        .encode_field(&block.body.ommers);
    if let Some(withdrawals) = &block.body.withdrawals {
        enc = enc.encode_field(withdrawals);
    } else if block.header.withdrawals_root.is_some() {
        let empty: Vec<Withdrawal> = Vec::new();
        enc = enc.encode_field(&empty);
    }
    enc.finish();
}

/// Tolerantly decodes a 3-, 4-, 5-, or 6-field `BlockData` RLP list (`[header, txs, uncles, withdrawals?, sidecars?, bal?]`),
/// normalizing `withdrawals = Some(vec![])` whenever `header.withdrawals_root.is_some()`.
pub fn decode_bsc_range_block_item(item_rlp: &[u8]) -> Result<Block, RLPDecodeError> {
    let dec = Decoder::new(item_rlp)?;
    let (header, dec): (BlockHeader, _) = dec.decode_field("header")?;
    let (txs_rlp, dec) = dec.get_encoded_item_ref()?;
    let transactions = decode_tx_list_items(txs_rlp)?;
    let (ommers, dec): (Vec<BlockHeader>, _) = dec.decode_field("ommers")?;
    let (opt_withdrawals, dec): (Option<Vec<Withdrawal>>, _) = dec.decode_optional_field();
    // Ignore optional trailing BSC blob sidecars (5th field) and BAL (6th field).
    let _ = dec.finish_unchecked();

    let withdrawals = if header.withdrawals_root.is_some() {
        Some(opt_withdrawals.unwrap_or_default())
    } else {
        None
    };

    Ok(Block::new(
        header,
        BlockBody {
            transactions,
            ommers,
            withdrawals,
        },
    ))
}

fn decode_tx_list_items(txs_rlp: &[u8]) -> Result<Vec<Transaction>, RLPDecodeError> {
    let mut dec = Decoder::new(txs_rlp)?;
    let mut txs = Vec::new();
    while !dec.is_done() {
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
        let DecodedBscPacket::Votes(decoded_votes) =
            DecodedBscPacket::decode(&votes_pkt.into_subprotocol_message()).unwrap()
        else {
            panic!("expected Votes");
        };
        assert_eq!(decoded_votes.votes, vec![vote]);

        let req = GetBlocksByRangePacket {
            request_id: 42,
            count: 64,
            start_block_height: 1_000,
            start_block_hash: H256::repeat_byte(0xab),
        };
        let DecodedBscPacket::GetBlocksByRange(decoded_req) =
            DecodedBscPacket::decode(&req.into_subprotocol_message()).unwrap()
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

        // Craft a 5-field BlockData `[header, [], [], [], [dummy_sidecar]]` and verify tolerant decode
        let mut five_field = Vec::new();
        let empty_txs: Vec<Transaction> = Vec::new();
        let empty_ommers: Vec<BlockHeader> = Vec::new();
        let empty_w: Vec<Withdrawal> = Vec::new();
        let dummy_sidecars: Vec<Bytes> = vec![Bytes::from_static(b"sidecar")];
        Encoder::new(&mut five_field)
            .encode_field(&blk.header)
            .encode_field(&empty_txs)
            .encode_field(&empty_ommers)
            .encode_field(&empty_w)
            .encode_field(&dummy_sidecars)
            .finish();
        let decoded_5 = decode_bsc_range_block_item(&five_field).unwrap();
        assert_eq!(decoded_5.header.hash(), blk.header.hash());
    }
}
