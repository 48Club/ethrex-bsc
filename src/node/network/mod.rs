//! BSC RLPx P2P integration (`BscP2PHooks`) implementing [`ethrex_p2p::network::P2PChainHooks`]
//! for `eth/68` + `UpgradeStatus` (`0x0b`), `bsc/1`, `bsc/2`, Fast Finality vote gossip,
//! `GetBlocksByRange` / `BlocksByRange` serving, and EVN transaction broadcast control.

pub mod block_import;
pub mod bsc_protocol;
pub mod evn;

use std::sync::Arc;

use ethereum_types::H256;
use ethrex_common::types::Block;
use ethrex_p2p::{
    network::P2PChainHooks,
    rlpx::{
        connection::server::PeerConnection,
        eth::blocks::{NewBlockHashes, NewBlockMessage},
        message::{BscSubprotocolMessage, Message},
        p2p::Capability,
    },
    types::Node,
};

use crate::{
    consensus::parlia::VoteInsertOutcome,
    shared::BscNodeContext,
};

use self::{
    block_import::BscBlockImporter,
    bsc_protocol::{
        BSC_PROTO_V1, BSC_PROTO_V2, BlocksByRangePacket, BscCapPacket, DecodedBscPacket,
        GetBlocksByRangePacket, MAX_REQUEST_RANGE_BLOCKS_COUNT,
    },
    evn::BscPeerRegistry,
};

/// Default BSC P2P TCP/UDP discovery & RLPx port (`30311` in `go-bsc` and `reth-bsc`).
pub const DEFAULT_BSC_P2P_PORT: u16 = 30_311;

/// [`P2PChainHooks`] wired into `ethrex_p2p::network::P2PContext` for BNB Smart Chain.
#[derive(Debug, Clone)]
pub struct BscP2PHooks {
    ctx: BscNodeContext,
    peers: Arc<BscPeerRegistry>,
    importer: BscBlockImporter,
}

impl BscP2PHooks {
    pub fn new(
        ctx: BscNodeContext,
        peers: Arc<BscPeerRegistry>,
        importer: BscBlockImporter,
    ) -> Self {
        Self {
            ctx,
            peers,
            importer,
        }
    }

    pub fn peers(&self) -> &Arc<BscPeerRegistry> {
        &self.peers
    }

    pub fn importer(&self) -> &BscBlockImporter {
        &self.importer
    }

    async fn collect_blocks_by_range(&self, req: &GetBlocksByRangePacket) -> Vec<Block> {
        let count = req.count.min(MAX_REQUEST_RANGE_BLOCKS_COUNT) as usize;
        if count == 0 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(count);

        if !req.start_block_hash.is_zero() {
            let mut cursor = req.start_block_hash;
            for _ in 0..count {
                let Some(block) = self.ctx.store.get_block_by_hash(cursor).await.ok().flatten() else {
                    break;
                };
                let parent = block.header.parent_hash;
                let num = block.header.number;
                out.push(block);
                if num == 0 {
                    break;
                }
                cursor = parent;
            }
        } else {
            let mut height = req.start_block_height;
            for _ in 0..count {
                let Some(hdr) = self.ctx.store.get_block_header(height).ok().flatten() else {
                    break;
                };
                let hash = hdr.hash();
                let Some(block) = self.ctx.store.get_block_by_hash(hash).await.ok().flatten() else {
                    break;
                };
                out.push(block);
                if height == 0 {
                    break;
                }
                height -= 1;
            }
        }
        out
    }
}

impl P2PChainHooks for BscP2PHooks {
    fn supported_eth_capabilities(&self) -> Option<Vec<Capability>> {
        // BSC peers speak `eth/68` + `UpgradeStatus` (`0x0b`) alongside `bsc/1` & `bsc/2`.
        Some(vec![Capability::eth(68)])
    }

    fn supported_extra_capabilities(&self) -> Vec<Capability> {
        vec![
            Capability::bsc(BSC_PROTO_V1 as u8),
            Capability::bsc(BSC_PROTO_V2 as u8),
        ]
    }

    fn requires_eth_upgrade_status(&self) -> bool {
        true
    }

    fn local_disable_peer_tx_broadcast(&self, peer_id: H256) -> bool {
        if self.ctx.evn.enabled && self.ctx.evn.is_whitelisted(&peer_id) {
            return false;
        }
        self.ctx.evn.enabled && self.ctx.evn.disable_peer_tx_broadcast
    }

    fn on_peer_upgrade_status(&self, peer_id: H256, disable_peer_tx_broadcast: bool) {
        self.peers
            .set_peer_disable_tx_broadcast(peer_id, disable_peer_tx_broadcast);
    }

    fn should_broadcast_txs_to_peer(&self, peer_id: H256) -> bool {
        self.peers.allow_tx_broadcast(peer_id, &self.ctx.evn)
    }

    fn on_peer_connected(
        &self,
        peer_id: H256,
        node: Node,
        mut connection: PeerConnection,
        negotiated_bsc: Option<Capability>,
        _negotiated_eth: Option<Capability>,
    ) {
        let bsc_ver = negotiated_bsc.map(|c| c.version);
        self.peers
            .register_peer(peer_id, node, connection.clone(), bsc_ver);

        // Immediately send `BscCapPacket` (`0x00`, `[version, 0x80]`) if `bsc/1` or `bsc/2` was negotiated.
        if let Some(ver) = bsc_ver {
            let cap_msg =
                Message::BscSubprotocol(BscCapPacket::new(ver as u64).into_subprotocol_message());
            tokio::spawn(async move {
                let _ = connection.outgoing_message(cap_msg).await;
            });
        }
    }

    fn on_peer_status(
        &self,
        peer_id: H256,
        best_hash: H256,
        total_difficulty: ethereum_types::U256,
    ) {
        self.importer
            .on_peer_status(peer_id, best_hash, total_difficulty);
    }

    fn on_peer_disconnected(&self, peer_id: H256) {
        self.peers.unregister_peer(&peer_id);
    }

    fn on_bsc_message(
        &self,
        peer_id: H256,
        connection: Option<PeerConnection>,
        msg: BscSubprotocolMessage,
    ) {
        let decoded = match DecodedBscPacket::decode(&msg) {
            Ok(pkt) => pkt,
            Err(err) => {
                tracing::debug!(
                    "[bsc_p2p] peer={peer_id:?} malformed bsc packet code={:#x} err={err}",
                    msg.code
                );
                return;
            }
        };

        match decoded {
            DecodedBscPacket::Cap(cap) => {
                tracing::debug!(
                    "[bsc_p2p] peer={peer_id:?} BscCap version={}",
                    cap.protocol_version
                );
            }
            DecodedBscPacket::Votes(pkt) => {
                if pkt.votes.is_empty() {
                    return;
                }
                let head_num = self.ctx.store.get_latest_block_number().unwrap_or(0);
                // Filter out historical vote dumps on initial peer connect and cap per-packet
                // processing to 21 near-head votes (BSC active validator set size), offloading BLS
                // pairing verification from the RLPx peer connection actor.
                let candidates: Vec<_> = pkt
                    .votes
                    .into_iter()
                    .filter(|v| head_num == 0 || v.data.target_number.saturating_add(16) >= head_num)
                    .take(21)
                    .collect();
                if candidates.is_empty() {
                    return;
                }
                if !self.peers.check_vote_rate_limit(peer_id, candidates.len()) {
                    tracing::debug!(
                        "[bsc_p2p] peer={peer_id:?} exceeded BLS vote rate limit, dropping {} votes",
                        candidates.len()
                    );
                    return;
                }
                let ctx = self.ctx.clone();
                let peers = self.peers.clone();
                tokio::spawn(async move {
                    let incoming_hashes: Vec<H256> =
                        candidates.iter().map(|v| v.hash()).collect();
                    peers.mark_known_votes(peer_id, &incoming_hashes);

                    let vote_pool = ctx.vote_pool.clone();
                    let relay = tokio::task::spawn_blocking(move || {
                        let mut valid = Vec::new();
                        for vote in candidates {
                            match vote_pool.verify_and_insert(vote.clone(), head_num) {
                                Ok(
                                    VoteInsertOutcome::Inserted
                                    | VoteInsertOutcome::BufferedFuture,
                                ) => {
                                    valid.push(vote);
                                }
                                Ok(_) => {}
                                Err(err) => {
                                    tracing::debug!(
                                        "[bsc_p2p] peer={peer_id:?} invalid BLS vote: {err}"
                                    );
                                }
                            }
                        }
                        valid
                    })
                    .await
                    .unwrap_or_default();

                    if !relay.is_empty() {
                        peers.broadcast_votes(relay, Some(peer_id)).await;
                    }
                });
            }
            DecodedBscPacket::GetBlocksByRange(req) => {
                let Some(mut conn) = connection else {
                    return;
                };
                let this = self.clone();
                tokio::spawn(async move {
                    let blocks = this.collect_blocks_by_range(&req).await;
                    let resp = BlocksByRangePacket {
                        request_id: req.request_id,
                        blocks,
                    };
                    let wire_msg = Message::BscSubprotocol(resp.into_subprotocol_message());
                    let _ = conn.outgoing_message(wire_msg).await;
                });
            }
            DecodedBscPacket::BlocksByRange(resp) => {
                if !self
                    .peers
                    .fulfill_range_response(peer_id, resp.request_id, resp.blocks.clone())
                {
                    // Unsolicited or timed-out range batch: import blocks in ascending order.
                    let mut blocks = resp.blocks;
                    blocks.sort_by_key(|b| b.header.number);
                    for blk in blocks {
                        self.importer.enqueue_peer_block(peer_id, blk);
                    }
                }
            }
        }
    }

    fn on_new_block(
        &self,
        peer_id: H256,
        _connection: Option<PeerConnection>,
        msg: NewBlockMessage,
    ) {
        self.importer.enqueue_peer_block(peer_id, msg.block);
    }

    fn on_new_block_hashes(
        &self,
        peer_id: H256,
        _connection: Option<PeerConnection>,
        msg: NewBlockHashes,
    ) {
        self.importer.enqueue_peer_hashes(peer_id, msg.hashes);
    }
}
