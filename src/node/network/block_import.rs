//! Beacon-less BSC block import, `bsc/2` missing-ancestor synchronization, Parlia + Fast Finality
//! fork-choice evaluation, local BLS vote casting, and peer block propagation.

use std::{sync::Arc, time::Duration};

use ethereum_types::H256;
use ethrex_blockchain::{error::ChainError, fork_choice::apply_fork_choice};
use ethrex_common::types::Block;
use ethrex_crypto::NativeCrypto;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::{
    consensus::parlia::{
        BscForkChoiceRule, HeaderForForkchoice, SnapshotProvider, VoteData,
    },
    hardforks::BscHardforks,
    shared::BscNodeContext,
};

use super::{bsc_protocol::MAX_REQUEST_RANGE_BLOCKS_COUNT, evn::BscPeerRegistry};

const IMPORT_QUEUE_CAP: usize = 512;
const RANGE_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug)]
pub enum ImportEvent {
    PeerBlock {
        peer_id: H256,
        block: Box<Block>,
    },
    PeerHashes {
        peer_id: H256,
        hashes: Vec<(H256, u64)>,
    },
}

/// Outcome of importing a single block into [`BscBlockImporter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockImportStatus {
    /// Block became the new canonical head.
    ImportedCanonical { number: u64, hash: H256 },
    /// Block is valid and stored on a side fork (did not beat current canonical head).
    ImportedSideFork { number: u64, hash: H256 },
    /// Block was already present in local storage.
    AlreadyKnown { number: u64, hash: H256 },
}

/// Autonomous beacon-less BSC block importer & fork-choice coordinator.
#[derive(Clone, Debug)]
pub struct BscBlockImporter {
    ctx: BscNodeContext,
    peers: Arc<BscPeerRegistry>,
    tx: mpsc::Sender<ImportEvent>,
}

impl BscBlockImporter {
    /// Creates a [`BscBlockImporter`] and spawns its background P2P import worker until `cancel` fires.
    pub fn spawn(
        ctx: BscNodeContext,
        peers: Arc<BscPeerRegistry>,
        cancel: CancellationToken,
    ) -> Self {
        let (tx, rx) = mpsc::channel(IMPORT_QUEUE_CAP);
        let importer = Self { ctx, peers, tx };
        let worker_clone = importer.clone();
        tokio::spawn(async move {
            worker_clone.run_worker(rx, cancel).await;
        });
        importer
    }

    pub fn enqueue_peer_block(&self, peer_id: H256, block: Block) {
        let _ = self.tx.try_send(ImportEvent::PeerBlock {
            peer_id,
            block: Box::new(block),
        });
    }

    pub fn enqueue_peer_hashes(&self, peer_id: H256, hashes: Vec<(H256, u64)>) {
        if !hashes.is_empty() {
            let _ = self.tx.try_send(ImportEvent::PeerHashes { peer_id, hashes });
        }
    }

    async fn run_worker(
        self,
        mut rx: mpsc::Receiver<ImportEvent>,
        cancel: CancellationToken,
    ) {
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                maybe_ev = rx.recv() => {
                    let Some(ev) = maybe_ev else { break; };
                    match ev {
                        ImportEvent::PeerBlock { peer_id, block } => {
                            if let Err(err) = self.handle_peer_block(peer_id, *block).await {
                                tracing::debug!("[bsc_import] peer={peer_id:?} block import err={err}");
                            }
                        }
                        ImportEvent::PeerHashes { peer_id, hashes } => {
                            for (hash, number) in hashes {
                                if self.ctx.store.get_block_header_by_hash(hash).ok().flatten().is_none() {
                                    let _ = self.sync_and_import_target(peer_id, number, hash).await;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    async fn handle_peer_block(&self, peer_id: H256, block: Block) -> eyre::Result<()> {
        let block_hash = block.header.hash();
        if self
            .ctx
            .store
            .get_block_header_by_hash(block_hash)
            .ok()
            .flatten()
            .is_some()
        {
            return Ok(());
        }

        // Fetch missing ancestors via `bsc/2` `GetBlocksByRange` if parent is unknown.
        if block.header.number > 0
            && self
                .ctx
                .store
                .get_block_header_by_hash(block.header.parent_hash)
                .ok()
                .flatten()
                .is_none()
        {
            self.sync_and_import_target(
                peer_id,
                block.header.number - 1,
                block.header.parent_hash,
            )
            .await?;
        }

        self.import_block(block, Some(peer_id)).await?;
        Ok(())
    }

    /// Walks backwards via `bsc/2` `GetBlocksByRange` in chunks of up to 128 blocks until connecting
    /// to a locally stored ancestor, then imports all fetched blocks in ascending height order.
    pub async fn sync_and_import_target(
        &self,
        preferred_peer: H256,
        target_height: u64,
        target_hash: H256,
    ) -> eyre::Result<()> {
        let local_head = self.ctx.store.get_latest_block_number().unwrap_or(0);
        let max_gap = target_height.saturating_sub(local_head).saturating_add(32);
        // Cap single interactive catch-up burst to 2,048 blocks so deep sync delegates to SyncManager.
        if max_gap > 2_048 {
            return Ok(());
        }

        let mut chain_desc: Vec<Block> = Vec::new();
        let mut cursor_height = target_height;
        let mut cursor_hash = target_hash;

        loop {
            if self
                .ctx
                .store
                .get_block_header_by_hash(cursor_hash)
                .ok()
                .flatten()
                .is_some()
            {
                break;
            }
            let batch_count = cursor_height
                .saturating_sub(local_head.saturating_sub(8))
                .clamp(1, MAX_REQUEST_RANGE_BLOCKS_COUNT);

            let Some(fetched) = self
                .peers
                .request_blocks_by_range(
                    Some(preferred_peer),
                    cursor_height,
                    cursor_hash,
                    batch_count,
                    RANGE_REQUEST_TIMEOUT,
                )
                .await
            else {
                return Err(eyre::eyre!(
                    "failed to fetch missing ancestor range ending at #{cursor_height} ({cursor_hash:?})"
                ));
            };
            if fetched.is_empty() {
                break;
            }

            // `go-bsc` returns blocks in descending order `[start, start-1, ...]`; handle both
            // descending and ascending peer orderings cleanly.
            let mut sorted = fetched;
            sorted.sort_by_key(|b| std::cmp::Reverse(b.header.number));

            let mut connected = false;
            for blk in sorted {
                let parent_known = self
                    .ctx
                    .store
                    .get_block_header_by_hash(blk.header.parent_hash)
                    .ok()
                    .flatten()
                    .is_some();
                cursor_height = blk.header.number.saturating_sub(1);
                cursor_hash = blk.header.parent_hash;
                chain_desc.push(blk);
                if parent_known || cursor_height == 0 {
                    connected = true;
                    break;
                }
            }
            if connected || chain_desc.len() > 2_048 {
                break;
            }
        }

        for blk in chain_desc.into_iter().rev() {
            self.import_block(blk, Some(preferred_peer)).await?;
        }
        Ok(())
    }

    /// Validates, executes, stores, and applies Parlia + Fast Finality fork-choice to `block`.
    pub async fn import_block(
        &self,
        mut block: Block,
        origin_peer: Option<H256>,
    ) -> eyre::Result<BlockImportStatus> {
        // Normalize Cancun+ empty withdrawals (`Some(vec![])`) if peer omitted body withdrawals list.
        if block.header.withdrawals_root.is_some() && block.body.withdrawals.is_none() {
            block.body.withdrawals = Some(Vec::new());
        } else if block.header.withdrawals_root.is_none() {
            block.body.withdrawals = None;
        }

        let block_hash = block.header.hash();
        let block_number = block.header.number;

        if self
            .ctx
            .store
            .get_block_header_by_hash(block_hash)
            .ok()
            .flatten()
            .is_some()
        {
            return Ok(BlockImportStatus::AlreadyKnown {
                number: block_number,
                hash: block_hash,
            });
        }

        let included_hashes: Vec<H256> = block
            .body
            .transactions
            .iter()
            .map(|tx| tx.hash(&NativeCrypto))
            .collect();

        let blockchain = self.ctx.blockchain.clone();
        let block_for_exec = block.clone();
        tokio::task::spawn_blocking(move || blockchain.add_block_pipeline(block_for_exec, None))
            .await
            .map_err(|e| eyre::eyre!("block execution join error: {e}"))?
            .map_err(|e: ChainError| eyre::eyre!("block #{block_number} ({block_hash:?}) rejected: {e}"))?;

        // Serialize canonical forkchoice evaluation & updates.
        let _fc_guard = self.ctx.forkchoice_lock.lock().await;

        let new_snap = self
            .ctx
            .snapshot_provider
            .snapshot(block_hash)
            .map_err(|e| eyre::eyre!("snapshot lookup after import failed: {e}"))?
            .ok_or_else(|| eyre::eyre!("missing snapshot after importing {block_hash:?}"))?;
        let new_td = self
            .ctx
            .store
            .get_block_total_difficulty(block_hash)
            .ok()
            .flatten()
            .unwrap_or(block.header.difficulty);

        let cur_head_num = self.ctx.store.get_latest_block_number().unwrap_or(0);
        let cur_head_hdr = self
            .ctx
            .store
            .get_block_header(cur_head_num)
            .ok()
            .flatten()
            .unwrap_or_else(|| self.ctx.chain_spec.genesis_header().clone());
        let cur_head_hash = cur_head_hdr.hash();
        let cur_justified = self
            .ctx
            .snapshot_provider
            .snapshot(cur_head_hash)
            .ok()
            .flatten()
            .map(|s| s.get_justified_number())
            .unwrap_or(0);
        let cur_td = self
            .ctx
            .store
            .get_block_total_difficulty(cur_head_hash)
            .ok()
            .flatten()
            .unwrap_or(cur_head_hdr.difficulty);

        let incoming_fc =
            HeaderForForkchoice::from_header(&block.header, new_snap.get_justified_number(), new_td);
        let current_fc =
            HeaderForForkchoice::from_header(&cur_head_hdr, cur_justified, cur_td);

        let should_switch = block.header.parent_hash == cur_head_hash
            || BscForkChoiceRule::is_need_reorg(&incoming_fc, &current_fc);

        if !should_switch {
            return Ok(BlockImportStatus::ImportedSideFork {
                number: block_number,
                hash: block_hash,
            });
        }

        let safe_hash = if new_snap.vote_data.target_hash.is_zero() {
            self.ctx.chain_spec.genesis_hash()
        } else {
            new_snap.vote_data.target_hash
        };
        let finalized_hash = if new_snap.vote_data.source_hash.is_zero() {
            self.ctx.chain_spec.genesis_hash()
        } else {
            new_snap.vote_data.source_hash
        };

        apply_fork_choice(
            &self.ctx.store,
            block_hash,
            safe_hash,
            finalized_hash,
            None,
        )
        .await
        .map_err(|e| eyre::eyre!("apply_fork_choice failed at #{block_number}: {e:?}"))?;

        if !included_hashes.is_empty() {
            let _ = self
                .ctx
                .blockchain
                .mempool
                .remove_included_transactions(included_hashes);
        }

        self.ctx.vote_pool.on_new_head(block_number, 256);

        // Cast & gossip a Fast Finality BLS vote if this node has an active validator BLS signer.
        if self.ctx.chain_spec.is_luban_active_at_block(block_number)
            && let Some(bls_signer) = &self.ctx.bls_signer
        {
            let voter_snap = self
                .ctx
                .snapshot_provider
                .snapshot(block.header.parent_hash)
                .ok()
                .flatten()
                .unwrap_or_else(|| new_snap.clone());
            let our_vote_addr = bls_signer.vote_address();
            let is_active_voter = voter_snap
                .validators_map
                .values()
                .any(|info| info.vote_addr == our_vote_addr);
            if is_active_voter {
                let (src_num, src_hash) = (
                    new_snap.vote_data.target_number,
                    new_snap.vote_data.target_hash,
                );
                if block_number > src_num {
                    let vote = bls_signer.sign_vote(VoteData {
                        source_number: src_num,
                        source_hash: src_hash,
                        target_number: block_number,
                        target_hash: block_hash,
                    });
                    let _ = self.ctx.vote_pool.insert_verified(vote.clone(), block_number);
                    self.peers.broadcast_votes(vec![vote], None).await;
                }
            }
        }

        tracing::info!(
            "[bsc_import] imported canonical block={} hash={:?} coinbase={:?} txs={} gas_used={} justified={} finalized={}",
            block_number,
            block_hash,
            block.header.coinbase,
            block.body.transactions.len(),
            block.header.gas_used,
            new_snap.get_justified_number(),
            new_snap.get_finalized_number()
        );

        self.peers.propagate_block(block, new_td, origin_peer).await;

        Ok(BlockImportStatus::ImportedCanonical {
            number: block_number,
            hash: block_hash,
        })
    }
}
