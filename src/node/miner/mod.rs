//! Turn-based Parlia PoSA block producer (`BscMiner`), supporting single-validator devnets,
//! multi-validator epoch transitions, Fast Finality `VoteAttestation` inclusion, and live
//! `miner_*` RPC control.

pub mod signer;

use std::{
    collections::BTreeMap,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ethereum_types::{Address, Bloom, H256};
use ethrex_blockchain::vm::StoreVmDatabase;
use ethrex_common::types::{
    Block, BlockBody, BlockHeader, Receipt, Transaction, compute_receipts_root,
    compute_transactions_root,
};
use ethrex_crypto::NativeCrypto;
use tokio_util::sync::CancellationToken;

use crate::{
    consensus::{
        eip4844::{is_blob_eligible_block, next_block_excess_blob_gas_with_mendel},
        parlia::{
            EMPTY_OMMERS_HASH, EMPTY_REQUESTS_HASH, EMPTY_WITHDRAWALS_HASH,
            K_ANCESTOR_GENERATION_DEPTH_DEFAULT, K_ANCESTOR_GENERATION_DEPTH_FERMI,
            SnapshotProvider,
            snapshot::next_epoch_length,
            util::{calculate_difficulty, set_millisecond_timestamp},
        },
    },
    hardforks::{BscHardforks, EthereumHardfork},
    node::network::block_import::BscBlockImporter,
    shared::BscNodeContext,
};

pub use self::signer::{DEV_VALIDATOR_PRIVKEY_HEX, MinerSigner};

/// Parlia PoSA validator block producer.
#[derive(Debug, Clone)]
pub struct BscMiner {
    ctx: BscNodeContext,
    signer: MinerSigner,
    importer: BscBlockImporter,
}

impl BscMiner {
    pub fn new(ctx: BscNodeContext, signer: MinerSigner, importer: BscBlockImporter) -> Self {
        Self {
            ctx,
            signer,
            importer,
        }
    }

    pub fn signer(&self) -> &MinerSigner {
        &self.signer
    }

    /// Spawns the background turn-based PoSA mining loop until `cancel` fires.
    pub fn spawn(self, cancel: CancellationToken) {
        tokio::spawn(async move {
            self.run_loop(cancel).await;
        });
    }

    /// Runs the turn-based PoSA mining loop directly inside the caller's tracked task.
    pub async fn spawn_async(self, cancel: CancellationToken) {
        self.run_loop(cancel).await;
    }

    async fn run_loop(self, cancel: CancellationToken) {
        let mut poll = tokio::time::interval(Duration::from_millis(50));
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = poll.tick() => {
                    if !self.ctx.mining.is_mining() {
                        continue;
                    }
                    let now_ms = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_millis() as u64)
                        .unwrap_or(0);
                    match self.try_mine_ready_block(now_ms).await {
                        Ok(Some(blk)) => {
                            tracing::info!(
                                "[bsc_miner] sealed block={} hash={:?} txs={} gas_used={} diff={}",
                                blk.header.number,
                                blk.header.hash(),
                                blk.body.transactions.len(),
                                blk.header.gas_used,
                                blk.header.difficulty
                            );
                        }
                        Ok(None) => {}
                        Err(err) => {
                            tracing::warn!("[bsc_miner] mining step failed: {err}");
                        }
                    }
                }
            }
        }
    }

    /// Checks whether the local validator is authorized and `now_ms >= min_block_timestamp_ms`;
    /// if ready, assembles, seals, imports, and broadcasts the next block.
    pub async fn try_mine_ready_block(&self, now_ms: u64) -> eyre::Result<Option<Block>> {
        let head_num = self.ctx.store.get_latest_block_number().unwrap_or(0);
        let Some(parent_header) = self.ctx.store.get_block_header(head_num)? else {
            return Ok(None);
        };
        let parent_hash = parent_header.hash();
        let Some(parent_snap) = self.ctx.snapshot_provider.snapshot(parent_hash)? else {
            return Ok(None);
        };

        let child_num = parent_header.number + 1;
        let validator = self.signer.address();
        if !parent_snap.validators_map.contains_key(&validator)
            || parent_snap.sign_recently_at(validator, child_num)
        {
            return Ok(None);
        }
        let mut probe_header = BlockHeader {
            number: child_num,
            parent_hash,
            coinbase: validator,
            ..Default::default()
        };
        let is_lorentz_probe = self
            .ctx
            .chain_spec
            .is_lorentz_active_at_timestamp(child_num, now_ms / 1_000);
        set_millisecond_timestamp(&mut probe_header, now_ms, is_lorentz_probe);

        let min_ms =
            self.ctx
                .parlia
                .min_block_timestamp_ms(&parent_snap, &parent_header, &probe_header, validator);
        if now_ms < min_ms {
            return Ok(None);
        }

        let block = self.mine_one_block(Some(now_ms)).await?;
        Ok(Some(block))
    }

    /// Deterministically mines, seals, and imports a single child block on top of the current
    /// canonical head (`timestamp_override_ms = None` uses `max(wall_clock_ms, min_block_timestamp_ms)`).
    pub async fn mine_one_block(&self, timestamp_override_ms: Option<u64>) -> eyre::Result<Block> {
        let miner = self.clone();
        let sealed_block = tokio::task::spawn_blocking(move || {
            miner.assemble_and_seal_block(timestamp_override_ms)
        })
        .await
        .map_err(|e| eyre::eyre!("miner block assembly task failed: {e}"))??;

        // Import sealed block through the standard validation + fork-choice pipeline!
        self.importer.import_block(sealed_block.clone(), None).await?;
        Ok(sealed_block)
    }

    fn assemble_and_seal_block(&self, timestamp_override_ms: Option<u64>) -> eyre::Result<Block> {
        let head_num = self.ctx.store.get_latest_block_number().unwrap_or(0);
        let parent_header = self
            .ctx
            .store
            .get_block_header(head_num)?
            .ok_or_else(|| eyre::eyre!("missing canonical head header #{head_num}"))?;
        let parent_hash = parent_header.hash();
        let parent_snap = self
            .ctx
            .snapshot_provider
            .snapshot(parent_hash)?
            .ok_or_else(|| eyre::eyre!("missing parent snapshot for {parent_hash:?}"))?;

        let child_number = parent_header.number + 1;
        let validator = self.signer.address();
        if !parent_snap.validators_map.contains_key(&validator) {
            return Err(eyre::eyre!(
                "local signer {validator:?} is not in active validator set {:?}",
                parent_snap.validators
            ));
        }
        if parent_snap.sign_recently_at(validator, child_number) {
            return Err(eyre::eyre!(
                "local signer {validator:?} signed too recently at height #{head_num}"
            ));
        }
        let spec = &self.ctx.chain_spec;

        // Compute legal timestamp in milliseconds.
        let draft_for_min = BlockHeader {
            number: child_number,
            parent_hash,
            coinbase: validator,
            timestamp: parent_header.timestamp + 1,
            ..Default::default()
        };
        let min_ms =
            self.ctx
                .parlia
                .min_block_timestamp_ms(&parent_snap, &parent_header, &draft_for_min, validator);
        let wall_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(min_ms);
        let target_ms = match timestamp_override_ms {
            Some(ts_ms) => ts_ms.max(min_ms),
            None => wall_ms.max(min_ms),
        };
        let target_secs = target_ms / 1_000;
        let is_lorentz = spec.is_lorentz_active_at_timestamp(child_number, target_secs);
        let is_maxwell = spec.is_maxwell_active_at_timestamp(child_number, target_secs);
        let is_fermi = spec.is_fermi_active_at_timestamp(child_number, target_secs);
        let is_bohr = spec.is_bohr_active_at_timestamp(child_number, target_secs);
        let is_cancun = spec.is_cancun_active_at_timestamp(child_number, target_secs);
        let is_pascal = spec.is_pascal_active_at_timestamp(child_number, target_secs);
        let is_london = spec
            .hardforks
            .eth_fork(EthereumHardfork::London)
            .active_at_block(child_number);

        let child_epoch =
            next_epoch_length(parent_snap.epoch_num, child_number, is_lorentz, is_maxwell);
        let gas_limit = self.clamp_next_gas_limit(parent_header.gas_limit, is_lorentz);

        // Open parent EVM state once to read epoch headers (if any) and execute transactions.
        let vm_db = StoreVmDatabase::new(self.ctx.store.clone(), parent_header.clone())?;
        let mut vm = self.ctx.blockchain.new_evm(vm_db)?;

        let mut header = BlockHeader {
            parent_hash,
            ommers_hash: EMPTY_OMMERS_HASH,
            coinbase: validator,
            state_root: H256::zero(),
            transactions_root: H256::zero(),
            receipts_root: H256::zero(),
            logs_bloom: Bloom::zero(),
            difficulty: calculate_difficulty(
                parent_snap.inturn_validator_for(child_number),
                validator,
            ),
            number: child_number,
            gas_limit,
            gas_used: 0,
            timestamp: target_secs,
            extra_data: Default::default(),
            prev_randao: H256::zero(),
            nonce: 0,
            base_fee_per_gas: is_london.then_some(0),
            withdrawals_root: is_cancun.then_some(EMPTY_WITHDRAWALS_HASH),
            blob_gas_used: is_cancun.then_some(0),
            excess_blob_gas: next_block_excess_blob_gas_with_mendel(
                spec,
                parent_header.number,
                parent_header.timestamp,
                parent_header.excess_blob_gas,
                parent_header.blob_gas_used,
                child_number,
                target_secs,
            ),
            parent_beacon_block_root: is_bohr.then_some(H256::zero()),
            requests_hash: is_pascal.then_some(EMPTY_REQUESTS_HASH),
            block_access_list_hash: None,
            slot_number: None,
            ..Default::default()
        };
        set_millisecond_timestamp(&mut header, target_ms, is_lorentz);

        // Query epoch validator set & turn_length on parent state if `child_number % child_epoch == 0`.
        let (epoch_validators, epoch_turn_length) = if child_number.is_multiple_of(child_epoch) {
            self.ctx.executor.apply_builtin_contract_upgrades(
                &header,
                &parent_header,
                true,
                &mut vm.db,
                &NativeCrypto,
            )?;
            let (vals, votes) = self.ctx.executor.query_validators_at_parent(
                &parent_header,
                &mut vm.db,
                &NativeCrypto,
            )?;
            let is_luban_transition = self
                .ctx
                .chain_spec
                .is_luban_transition_at_block(child_number);
            let mut pairs: Vec<_> = vals
                .into_iter()
                .zip(votes)
                .map(|(a, va)| {
                    (
                        a,
                        if is_luban_transition {
                            crate::consensus::parlia::VoteAddress::ZERO
                        } else {
                            va
                        },
                    )
                })
                .collect();
            pairs.sort_by_key(|(a, _)| *a);
            let tl = if is_bohr {
                Some(self.ctx.executor.query_turn_length_at_parent(
                    &header,
                    &mut vm.db,
                    &NativeCrypto,
                )?)
            } else {
                None
            };
            (Some(pairs), tl)
        } else {
            (None, None)
        };

        // Try to assemble a BLS Fast Finality VoteAttestation from `VotePool`.
        let attestation = self.select_best_attestation(&parent_header, &parent_snap, is_fermi);
        let vanity = self.ctx.mining.extra_data();
        header.extra_data = self.ctx.parlia.assemble_unsealed_extra_data(
            child_number,
            target_secs,
            child_epoch,
            &vanity,
            epoch_validators.as_deref(),
            epoch_turn_length,
            attestation.as_ref(),
        );

        // Gather & order candidate mempool transactions.
        let candidates = self.select_candidate_transactions(child_number, target_secs);

        // Execute 3-phase BSC block in `Mining` mode.
        let outcome = self.ctx.executor.execute_for_mining(
            &header,
            &candidates,
            &parent_header,
            self.signer.secret_key(),
            validator,
            &mut vm.db,
            &NativeCrypto,
        )?;
        let account_updates = vm.get_state_transitions()?;
        let state_root = self
            .ctx
            .store
            .preview_account_updates_state_root(parent_hash, &account_updates)?
            .ok_or_else(|| eyre::eyre!("failed to compute post-execution state root"))?;

        header.state_root = state_root;
        header.gas_used = outcome.gas_used;
        if is_cancun {
            header.blob_gas_used = Some(outcome.blob_gas_used);
        }
        header.transactions_root =
            compute_transactions_root(&outcome.included_txs, &NativeCrypto);
        header.receipts_root = compute_receipts_root(&outcome.receipts, &NativeCrypto);
        header.logs_bloom = compute_logs_bloom(&outcome.receipts);

        // Sign trailing 65-byte ECDSA proposer seal in `header.extra_data`.
        self.ctx
            .parlia
            .seal_header(&mut header, self.signer.secret_key());

        let sealed_block = Block::new(
            header,
            BlockBody {
                transactions: outcome.included_txs,
                ommers: Vec::new(),
                withdrawals: is_cancun.then(Vec::new),
            },
        );

        // Capture any EIP-4844 blob sidecars for locally mined Cancun+ blocks before the
        // importer removes included transactions from the mempool.
        if is_cancun {
            let block_hash = sealed_block.header.hash();
            let mut sidecars = Vec::new();
            for (tx_idx, tx) in sealed_block.body.transactions.iter().enumerate() {
                if matches!(tx, Transaction::EIP4844Transaction(_)) {
                    let tx_hash = tx.hash(&NativeCrypto);
                    if let Ok(Some(bundle)) = self.ctx.blockchain.mempool.get_blobs_bundle(tx_hash) {
                        sidecars.push(crate::rpc::blob_sidecars::BscBlobSidecar {
                            blobs: bundle
                                .blobs
                                .into_iter()
                                .map(|b| bytes::Bytes::from(b.to_vec()))
                                .collect(),
                            commitments: bundle
                                .commitments
                                .into_iter()
                                .map(|c| bytes::Bytes::from(c.to_vec()))
                                .collect(),
                            proofs: bundle
                                .proofs
                                .into_iter()
                                .map(|p| bytes::Bytes::from(p.to_vec()))
                                .collect(),
                            block_number: sealed_block.header.number,
                            block_hash,
                            tx_index: tx_idx as u64,
                            tx_hash,
                        });
                    }
                }
            }
            self.ctx
                .blob_sidecars
                .put(&self.ctx.store, sealed_block.header.number, block_hash, sidecars);
        }

        Ok(sealed_block)
    }

    fn clamp_next_gas_limit(&self, parent_gas_limit: u64, is_lorentz: bool) -> u64 {
        let desired = self.ctx.mining.target_gas_limit();
        if desired == 0 || desired == parent_gas_limit {
            return parent_gas_limit;
        }
        let divisor = if is_lorentz { 1_024 } else { 256 };
        let max_delta = (parent_gas_limit / divisor).saturating_sub(1);
        if desired > parent_gas_limit {
            (parent_gas_limit + max_delta).min(desired)
        } else {
            parent_gas_limit.saturating_sub(max_delta).max(desired).max(5_000)
        }
    }

    fn select_best_attestation(
        &self,
        parent_header: &BlockHeader,
        parent_snap: &crate::consensus::parlia::Snapshot,
        is_fermi: bool,
    ) -> Option<crate::consensus::parlia::VoteAttestation> {
        let total_expected_src = parent_snap.justified_number_and_hash(self.ctx.chain_spec.genesis_hash());
        let max_depth = if is_fermi {
            K_ANCESTOR_GENERATION_DEPTH_FERMI
        } else {
            K_ANCESTOR_GENERATION_DEPTH_DEFAULT
        };
        let mut target_hdr = parent_header.clone();
        for _step in 0..max_depth {
            if target_hdr.number <= total_expected_src.0 {
                break;
            }
            let target_hash = target_hdr.hash();
            let voter_snap = if target_hdr.number == 0 {
                parent_snap.clone()
            } else {
                self.ctx
                    .snapshot_provider
                    .snapshot(target_hdr.parent_hash)
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| parent_snap.clone())
            };
            let ordered_keys = voter_snap.ordered_vote_addresses();
            if let Some(att) = self.ctx.vote_pool.assemble_attestation(
                target_hdr.number,
                target_hash,
                Some(total_expected_src),
                &ordered_keys,
            ) {
                return Some(att);
            }
            if target_hdr.number == 0 {
                break;
            }
            target_hdr = self
                .ctx
                .store
                .get_block_header_by_hash(target_hdr.parent_hash)
                .ok()
                .flatten()?;
        }
        None
    }

    fn select_candidate_transactions(&self, block_number: u64, timestamp: u64) -> Vec<Transaction> {
        let Ok(raw_txs) = self.ctx.blockchain.mempool.content() else {
            return Vec::new();
        };
        if raw_txs.is_empty() {
            return Vec::new();
        }
        let min_price = self.ctx.mining.min_gas_price();
        let blob_eligible = is_blob_eligible_block(&self.ctx.chain_spec, block_number, timestamp);

        // Group transactions by sender in ascending nonce order, then interleave senders sorted
        // by highest effective fee (`baseFee == 0` on BSC, so legacy `gas_price` or EIP-1559
        // `min(max_fee, max_priority_fee)`).
        let mut by_sender: BTreeMap<Address, Vec<Transaction>> = BTreeMap::new();
        for tx in raw_txs {
            if !blob_eligible && matches!(tx, Transaction::EIP4844Transaction(_)) {
                continue;
            }
            let eff_price = effective_bsc_gas_price(&tx);
            if eff_price < min_price {
                continue;
            }
            let Ok(sender) = tx.sender(&NativeCrypto) else {
                continue;
            };
            by_sender.entry(sender).or_default().push(tx);
        }

        let mut queues: Vec<std::collections::VecDeque<Transaction>> = by_sender
            .into_values()
            .map(|mut list| {
                list.sort_by_key(|tx| tx.nonce());
                list.into_iter().collect()
            })
            .collect();

        let mut ordered = Vec::new();
        while !queues.is_empty() {
            let best_idx = queues
                .iter()
                .enumerate()
                .max_by_key(|(_, q)| q.front().map(effective_bsc_gas_price).unwrap_or_default())
                .map(|(i, _)| i)
                .unwrap();
            if let Some(tx) = queues[best_idx].pop_front() {
                ordered.push(tx);
            }
            if queues[best_idx].is_empty() {
                queues.swap_remove(best_idx);
            }
        }
        ordered
    }
}

fn effective_bsc_gas_price(tx: &Transaction) -> ethereum_types::U256 {
    // On BSC `baseFeePerGas == 0`, so effective gas price is `gas_price` for legacy/2930 or
    // `min(max_fee_per_gas, max_priority_fee_per_gas)` for EIP-1559/4844/7702.
    match (tx.max_fee_per_gas(), tx.max_priority_fee()) {
        (Some(max_fee), Some(tip)) => max_fee.min(tip),
        _ => tx.gas_price(),
    }
}

fn compute_logs_bloom(receipts: &[Receipt]) -> Bloom {
    let mut bloom = Bloom::zero();
    for receipt in receipts {
        for log in &receipt.logs {
            bloom.accrue(ethereum_types::BloomInput::Raw(log.address.as_bytes()));
            for topic in &log.topics {
                bloom.accrue(ethereum_types::BloomInput::Raw(topic.as_bytes()));
            }
        }
    }
    bloom
}
