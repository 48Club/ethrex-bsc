//! Connected BSC peer registry, EVN (`Enhanced Validator Network`) transaction broadcast gating,
//! per-peer BLS vote rate limiting, and `bsc/2` range-request multiplexing.

use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

use bytes::Bytes;
use ethereum_types::{H256, U256};
use ethrex_common::types::{Block, BlockHeader};
use ethrex_p2p::{
    rlpx::{
        connection::server::PeerConnection,
        eth::blocks::{BlockHeaders, GetBlockHeaders, NewBlockHashes, NewBlockMessage},
        message::Message,
    },
    types::Node,
};
use parking_lot::{Mutex, RwLock};
use tokio::sync::oneshot;

use crate::{
    consensus::parlia::VoteEnvelope, rpc::blob_sidecars::BscBlobSidecar, shared::EvnConfig,
};

use super::bsc_protocol::{
    BSC_PROTO_V2, GetBlocksByRangePacket, MAX_REQUEST_RANGE_BLOCKS_COUNT, VotesPacket,
};

/// Sliding 30-second per-peer BLS vote rate limit (`68 votes/sec * 30s = 2_040 votes`), matching
/// `reth-bsc` anti-DoS vote gossip throttling.
pub const VOTE_RATE_WINDOW: Duration = Duration::from_secs(30);
pub const MAX_VOTES_PER_WINDOW: usize = 68 * 30;
/// Maximum per-peer known vote hash cache size (`go-bsc` `maxKnownVotes = 5376`).
pub const MAX_KNOWN_VOTES_PER_PEER: usize = 5_376;
/// Sliding 10-second per-peer `GetBlocksByRange` serving rate limit.
pub const RANGE_SERVE_RATE_WINDOW: Duration = Duration::from_secs(10);
pub const MAX_RANGE_SERVES_PER_WINDOW: usize = 32;

pub type RangeBlockItem = (Block, Vec<BscBlobSidecar>);

/// Returns `true` for loopback, RFC1918 private LAN, link-local, or IPv6 ULA addresses.
#[inline]
pub fn is_local_or_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local(),
    }
}

#[derive(Clone)]
pub struct ConnectedBscPeer {
    pub peer_id: H256,
    pub node: Node,
    pub connection: PeerConnection,
    pub negotiated_bsc_version: Option<u8>,
    pub peer_disables_tx_broadcast: bool,
}

struct VoteRateWindow {
    window_start: Instant,
    count: usize,
}

type PendingRangeMap = HashMap<(H256, u64), oneshot::Sender<Vec<RangeBlockItem>>>;

/// Thread-safe registry of connected BSC peers, EVN tx-gossip permissions, and in-flight `bsc/2`
/// `GetBlocksByRange` requests.
pub struct BscPeerRegistry {
    peers: RwLock<HashMap<H256, ConnectedBscPeer>>,
    vote_rates: Mutex<HashMap<H256, VoteRateWindow>>,
    range_serve_rates: Mutex<HashMap<H256, VoteRateWindow>>,
    known_votes: Mutex<HashMap<H256, HashSet<H256>>>,
    pending_range_reqs: Mutex<PendingRangeMap>,
    next_request_id: AtomicU64,
}

impl std::fmt::Debug for BscPeerRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BscPeerRegistry")
            .field("peer_count", &self.peers.read().len())
            .finish()
    }
}

impl Default for BscPeerRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl BscPeerRegistry {
    pub fn new() -> Self {
        Self {
            peers: RwLock::new(HashMap::new()),
            vote_rates: Mutex::new(HashMap::new()),
            range_serve_rates: Mutex::new(HashMap::new()),
            known_votes: Mutex::new(HashMap::new()),
            pending_range_reqs: Mutex::new(HashMap::new()),
            next_request_id: AtomicU64::new(1),
        }
    }

    pub fn peer_count(&self) -> usize {
        self.peers.read().len()
    }

    pub fn is_peer_connected(&self, peer_id: &H256) -> bool {
        self.peers.read().contains_key(peer_id)
    }

    pub fn register_peer(
        &self,
        peer_id: H256,
        node: Node,
        connection: PeerConnection,
        negotiated_bsc_version: Option<u8>,
    ) {
        self.peers.write().insert(
            peer_id,
            ConnectedBscPeer {
                peer_id,
                node,
                connection,
                negotiated_bsc_version,
                peer_disables_tx_broadcast: false,
            },
        );
    }

    pub fn unregister_peer(&self, peer_id: &H256) {
        self.peers.write().remove(peer_id);
        self.vote_rates.lock().remove(peer_id);
        self.range_serve_rates.lock().remove(peer_id);
        self.known_votes.lock().remove(peer_id);
        self.pending_range_reqs
            .lock()
            .retain(|(pid, _), _| pid != peer_id);
    }

    pub fn set_peer_disable_tx_broadcast(&self, peer_id: H256, disabled: bool) {
        if let Some(entry) = self.peers.write().get_mut(&peer_id) {
            entry.peer_disables_tx_broadcast = disabled;
        }
    }

    /// Evaluates whether local mempool transactions may be broadcast to `peer_id` under `evn`:
    /// 1. Whitelisted EVN peers always receive transactions (even if `disable_peer_tx_broadcast` is set).
    /// 2. If the remote peer sent `UpgradeStatus { disable_peer_tx_broadcast: true }`, suppress tx gossip.
    /// 3. If local EVN `disable_peer_tx_broadcast` is enabled, suppress tx gossip to non-whitelisted peers.
    pub fn allow_tx_broadcast(&self, peer_id: H256, evn: &EvnConfig) -> bool {
        if evn.enabled && evn.is_whitelisted(&peer_id) {
            return true;
        }
        if evn.enabled && evn.disable_peer_tx_broadcast {
            return false;
        }
        self.peers
            .read()
            .get(&peer_id)
            .is_none_or(|p| !p.peer_disables_tx_broadcast)
    }

    pub fn peer_bsc_version(&self, peer_id: &H256) -> Option<u8> {
        self.peers
            .read()
            .get(peer_id)
            .and_then(|p| p.negotiated_bsc_version)
    }

    /// Checks and updates the per-peer 30-second sliding vote rate limit. Returns `true` if allowed.
    /// Holds `peers.read()` across insertion so disconnected peers never resurrect leaked entries.
    pub fn check_vote_rate_limit(&self, peer_id: H256, incoming_count: usize) -> bool {
        let peers = self.peers.read();
        if !peers.contains_key(&peer_id) {
            return false;
        }
        let now = Instant::now();
        let mut guard = self.vote_rates.lock();
        let entry = guard.entry(peer_id).or_insert(VoteRateWindow {
            window_start: now,
            count: 0,
        });
        if now.duration_since(entry.window_start) >= VOTE_RATE_WINDOW {
            entry.window_start = now;
            entry.count = 0;
        }
        if entry.count.saturating_add(incoming_count) > MAX_VOTES_PER_WINDOW {
            return false;
        }
        entry.count += incoming_count;
        true
    }

    /// Checks and updates the per-peer 10-second sliding `GetBlocksByRange` serving rate limit.
    pub fn check_range_serve_rate_limit(&self, peer_id: H256) -> bool {
        let peers = self.peers.read();
        if !peers.contains_key(&peer_id) {
            return false;
        }
        let now = Instant::now();
        let mut guard = self.range_serve_rates.lock();
        let entry = guard.entry(peer_id).or_insert(VoteRateWindow {
            window_start: now,
            count: 0,
        });
        if now.duration_since(entry.window_start) >= RANGE_SERVE_RATE_WINDOW {
            entry.window_start = now;
            entry.count = 0;
        }
        if entry.count >= MAX_RANGE_SERVES_PER_WINDOW {
            return false;
        }
        entry.count += 1;
        true
    }

    /// Marks `vote_hashes` as already known by `peer_id` so they are never echoed back to it.
    /// Holds `peers.read()` across insertion so disconnected peers never resurrect leaked entries.
    pub fn mark_known_votes(&self, peer_id: H256, vote_hashes: &[H256]) {
        if vote_hashes.is_empty() {
            return;
        }
        let peers = self.peers.read();
        if !peers.contains_key(&peer_id) {
            return;
        }
        let mut guard = self.known_votes.lock();
        let set = guard.entry(peer_id).or_default();
        if set.len().saturating_add(vote_hashes.len()) > MAX_KNOWN_VOTES_PER_PEER {
            set.clear();
        }
        for &vh in vote_hashes {
            set.insert(vh);
        }
    }

    /// Broadcasts Fast Finality BLS votes over `bsc/1` or `bsc/2` to all connected BSC peers
    /// except `exclude_peer`, deduplicating against each peer's `known_votes` set.
    pub async fn broadcast_votes(&self, votes: Vec<VoteEnvelope>, exclude_peer: Option<H256>) {
        if votes.is_empty() {
            return;
        }
        let hashed_votes: Vec<(H256, VoteEnvelope)> =
            votes.into_iter().map(|v| (v.hash(), v)).collect();
        let targets: Vec<(H256, PeerConnection)> = self
            .peers
            .read()
            .values()
            .filter(|p| {
                p.negotiated_bsc_version.is_some() && Some(p.peer_id) != exclude_peer
            })
            .map(|p| (p.peer_id, p.connection.clone()))
            .collect();

        for (target_pid, mut conn) in targets {
            let unseen: Vec<VoteEnvelope> = {
                let mut guard = self.known_votes.lock();
                let set = guard.entry(target_pid).or_default();
                if set.len().saturating_add(hashed_votes.len()) > MAX_KNOWN_VOTES_PER_PEER {
                    set.clear();
                }
                hashed_votes
                    .iter()
                    .filter_map(|(vh, vote)| {
                        if set.insert(*vh) {
                            Some(vote.clone())
                        } else {
                            None
                        }
                    })
                    .collect()
            };
            if unseen.is_empty() {
                continue;
            }
            let msg =
                Message::BscSubprotocol(VotesPacket { votes: unseen }.into_subprotocol_message());
            let _ = conn.outgoing_message(msg).await;
        }
    }

    /// Broadcasts a newly sealed or verified block via `eth/68` `NewBlock` (`0x07`) to peers
    /// (sending full `NewBlock` to sqrt(N) peers and `NewBlockHashes` (`0x01`) to the rest).
    pub async fn propagate_block(
        &self,
        block: Block,
        total_difficulty: U256,
        raw_sidecars: Option<Bytes>,
        exclude_peer: Option<H256>,
    ) {
        let targets: Vec<PeerConnection> = self
            .peers
            .read()
            .values()
            .filter(|p| Some(p.peer_id) != exclude_peer)
            .map(|p| p.connection.clone())
            .collect();
        if targets.is_empty() {
            return;
        }

        let full_count = ((targets.len() as f64).sqrt().ceil() as usize).max(1);
        let block_hash = block.header.hash();
        let block_num = block.header.number;
        let full_msg = Message::NewBlock(Box::new(NewBlockMessage {
            block,
            total_difficulty,
            raw_sidecars,
        }));
        let hash_msg = Message::NewBlockHashes(NewBlockHashes {
            hashes: vec![(block_hash, block_num)],
        });

        for (idx, mut conn) in targets.into_iter().enumerate() {
            let out = if idx < full_count {
                full_msg.clone()
            } else {
                hash_msg.clone()
            };
            let _ = conn.outgoing_message(out).await;
        }
    }

    /// Completes a pending `bsc/2` `GetBlocksByRange` request if `(peer_id, request_id)` matches,
    /// returning `Err(items)` by value when unmatched (avoiding a 64-block deep clone).
    pub fn fulfill_range_response(
        &self,
        peer_id: H256,
        request_id: u64,
        items: Vec<RangeBlockItem>,
    ) -> Result<(), Vec<RangeBlockItem>> {
        if let Some(tx) = self.pending_range_reqs.lock().remove(&(peer_id, request_id)) {
            let _ = tx.send(items);
            Ok(())
        } else {
            Err(items)
        }
    }

    /// Requests up to `count` (`<= 64`) blocks ending at `(start_height, start_hash)` from up to 4
    /// `bsc/2`-capable peers (`preferred_peer` first, falling back across rotated connected `bsc/2` peers).
    pub async fn request_blocks_by_range(
        &self,
        preferred_peer: Option<H256>,
        start_height: u64,
        start_hash: H256,
        count: u64,
        timeout: Duration,
    ) -> Option<Vec<RangeBlockItem>> {
        let count = count.clamp(1, MAX_REQUEST_RANGE_BLOCKS_COUNT);
        let candidates: Vec<ConnectedBscPeer> = {
            let guard = self.peers.read();
            let mut list = Vec::with_capacity(5);
            if let Some(pid) = preferred_peer
                && let Some(p) = guard.get(&pid)
                && p.negotiated_bsc_version == Some(BSC_PROTO_V2 as u8)
            {
                list.push(p.clone());
            }
            // Prioritize sub-millisecond loopback / private-LAN `bsc/2` peers next.
            for p in guard.values() {
                if p.negotiated_bsc_version == Some(BSC_PROTO_V2 as u8)
                    && is_local_or_private_ip(p.node.ip)
                    && !list.iter().any(|c| c.peer_id == p.peer_id)
                {
                    list.push(p.clone());
                }
            }
            let others: Vec<ConnectedBscPeer> = guard
                .values()
                .filter(|p| {
                    p.negotiated_bsc_version == Some(BSC_PROTO_V2 as u8)
                        && !list.iter().any(|c| c.peer_id == p.peer_id)
                })
                .cloned()
                .collect();
            if !others.is_empty() {
                let offset =
                    (self.next_request_id.load(Ordering::Relaxed) as usize) % others.len();
                for idx in 0..others.len() {
                    if list.len() >= 5 {
                        break;
                    }
                    list.push(others[(offset + idx) % others.len()].clone());
                }
            }
            list
        };
        if candidates.is_empty() {
            return None;
        }

        let per_peer_timeout = timeout.min(Duration::from_millis(1_600));
        for peer in candidates {
            let request_id = self.next_request_id.fetch_add(1, Ordering::Relaxed);
            let (tx, rx) = oneshot::channel();
            self.pending_range_reqs
                .lock()
                .insert((peer.peer_id, request_id), tx);

            let pkt = GetBlocksByRangePacket {
                request_id,
                start_block_height: start_height,
                start_block_hash: start_hash,
                count,
            };
            let mut conn = peer.connection;
            if conn
                .outgoing_message(Message::BscSubprotocol(pkt.into_subprotocol_message()))
                .await
                .is_err()
            {
                self.pending_range_reqs
                    .lock()
                    .remove(&(peer.peer_id, request_id));
                continue;
            }

            match tokio::time::timeout(per_peer_timeout, rx).await {
                Ok(Ok(items)) if validate_range_response(&items, start_height, start_hash, count) => {
                    return Some(items);
                }
                _ => {
                    self.pending_range_reqs
                        .lock()
                        .remove(&(peer.peer_id, request_id));
                }
            }
        }
        None
    }

    /// Requests up to `limit` contiguous headers starting at `start` (`NewToOld` when `reverse`
    /// is `true`) directly from `preferred_peer` (falling back to another connected peer if
    /// `preferred_peer` is unavailable), verifying hash anchoring and parent-hash linkage.
    pub async fn request_headers_from_peer(
        &self,
        preferred_peer: Option<H256>,
        start: H256,
        limit: u64,
        reverse: bool,
        timeout: Duration,
    ) -> Option<Vec<BlockHeader>> {
        let mut candidates: Vec<ConnectedBscPeer> = Vec::new();
        {
            let guard = self.peers.read();
            if let Some(pid) = preferred_peer
                && let Some(p) = guard.get(&pid)
            {
                candidates.push(p.clone());
            }
            for p in guard.values() {
                if is_local_or_private_ip(p.node.ip)
                    && !candidates.iter().any(|c| c.peer_id == p.peer_id)
                {
                    candidates.push(p.clone());
                }
            }
            for p in guard.values() {
                if !candidates.iter().any(|c| c.peer_id == p.peer_id) && candidates.len() < 5 {
                    candidates.push(p.clone());
                }
            }
        }

        for mut peer in candidates {
            let req = Message::GetBlockHeaders(GetBlockHeaders {
                id: rand::random(),
                startblock: start.into(),
                limit,
                skip: 0,
                reverse,
            });
            if let Ok(Message::BlockHeaders(BlockHeaders { block_headers, .. })) =
                peer.connection.outgoing_request(req, timeout).await
                && !block_headers.is_empty()
                && block_headers[0].hash() == start
            {
                let chained = block_headers.windows(2).all(|pair| {
                    if reverse {
                        pair[0].parent_hash == pair[1].hash()
                            && pair[0].number == pair[1].number.saturating_add(1)
                    } else {
                        pair[1].parent_hash == pair[0].hash()
                            && pair[1].number == pair[0].number.saturating_add(1)
                    }
                });
                if chained {
                    return Some(block_headers);
                }
            }
        }
        None
    }
}

/// Verifies that a `bsc/2` `BlocksByRange` reply is bounded, anchored to the requested
/// `(start_height, start_hash)`, and forms a contiguous descending parent-hash chain.
fn validate_range_response(
    items: &[RangeBlockItem],
    start_height: u64,
    start_hash: H256,
    count: u64,
) -> bool {
    if items.is_empty() || (items.len() as u64) > count {
        return false;
    }
    let first = &items[0].0.header;
    if first.number != start_height {
        return false;
    }
    if !start_hash.is_zero() && first.hash() != start_hash {
        return false;
    }
    items.windows(2).all(|pair| {
        let newer = &pair[0].0.header;
        let older = &pair[1].0.header;
        newer.parent_hash == older.hash() && newer.number == older.number.saturating_add(1)
    })
}
