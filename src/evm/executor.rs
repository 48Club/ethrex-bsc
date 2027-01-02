//! BNB Smart Chain 3-phase block executor (`BscBlockExecutor`) and [`ethrex_blockchain::ChainExtension`]
//! adapter (`BscChainExtension`), supporting both FullNode/SnapSync `Import` verification and local
//! PoSA validator `Mining` assembly on top of `ethrex-levm`.

use std::{collections::HashMap, str::FromStr, sync::Arc};

use bytes::Bytes;
use ethereum_types::{Address, H160, H256, U256};
use ethrex_blockchain::{ChainExtension, error::InvalidBlockError};
use ethrex_common::{
    constants::EMPTY_KECCAK_HASH,
    types::{
        Block, BlockHeader, Code, EIP1559Transaction, Fork, LegacyTransaction, Receipt,
        Transaction, TxKind,
    },
};
use ethrex_crypto::{Crypto, NativeCrypto};
use ethrex_levm::{
    EVMConfig, Environment,
    errors::{ExecutionReport, TxResult},
};
use ethrex_rlp::encode::RLPEncode;
use ethrex_storage::Store;
use ethrex_vm::{
    BlockExecutionResult, Evm, EvmError, GeneralizedDatabase,
    backends::{VMType, levm::LEVM},
    system_contracts::{HISTORY_STORAGE_ADDRESS, SYSTEM_ADDRESS as ETH_EIP2935_SYSTEM_ADDRESS},
};
use secp256k1::{Message, SECP256K1, SecretKey};
use sha3::{Digest, Keccak256};

use crate::{
    chainspec::BscChainSpec,
    consensus::{
        eip4844::calc_blob_fee,
        parlia::{
            DIFF_INTURN, FINALITY_REWARD_INTERVAL, HeaderVerifier, Parlia, SYSTEM_GAS_RESERVE,
            SYSTEM_TX_GAS_LIMIT, Snapshot, SnapshotProvider, VoteAddress, VoteAttestation,
            util::{calculate_millisecond_timestamp, is_breathe_block},
        },
        payment_lane::{
            GETTER_GAS_LIMIT, LaneError, LaneLiveState, LaneParentState, LaneState,
            PAYMENT_LANE_CONTRACT,
        },
    },
    hardforks::BscHardforks,
    system_contracts::{
        MAX_SYSTEM_REWARD, SLASH_CONTRACT, SYSTEM_ADDRESS, SYSTEM_REWARD_CONTRACT, SystemContract,
        feynman_fork::{ValidatorElectionInfo, get_top_validators_by_voting_power},
        get_upgrade_system_contracts, is_system_transaction,
    },
};

use super::{
    blacklist,
    diff_index::{BlockDiffRecord, BscDiffManager, SignedBalanceDelta, TxBalanceDiff},
    patch::HertzPatchManager,
    precompiles::BscCustomPrecompiles,
};

/// Optional per-block diff collector active only when `--diffblock` is enabled or during replay.
struct DiffCollector {
    pre_balances: HashMap<Address, U256>,
    expected_spend: HashMap<Address, U256>,
    expected_receive: HashMap<Address, U256>,
    tx_balance_diffs: Vec<TxBalanceDiff>,
}

impl DiffCollector {
    fn seed_from_db(db: &GeneralizedDatabase) -> Self {
        let mut pre_balances = HashMap::with_capacity(db.current_accounts_state.len());
        for (addr, acc) in &db.current_accounts_state {
            pre_balances.insert(*addr, acc.info.balance);
        }
        Self {
            pre_balances,
            expected_spend: HashMap::new(),
            expected_receive: HashMap::new(),
            tx_balance_diffs: Vec::new(),
        }
    }

    fn record_user_tx_balance_theory(
        &mut self,
        from: Address,
        to: TxKind,
        value: U256,
        gas_used: u64,
        eff_gas_price: U256,
        succeeded: bool,
    ) {
        let gas_cost = U256::from(gas_used).saturating_mul(eff_gas_price);
        let s = self.expected_spend.entry(from).or_default();
        *s = s.saturating_add(gas_cost);
        if succeeded {
            *s = s.saturating_add(value);
            if let TxKind::Call(dest) = to {
                let r = self.expected_receive.entry(dest).or_default();
                *r = r.saturating_add(value);
            }
        }
    }

    fn record_tx(
        &mut self,
        db: &GeneralizedDatabase,
        tx_hash: H256,
        tx_to: TxKind,
        record_deltas: bool,
    ) {
        let mut deltas = Vec::new();
        for (addr, acc) in &db.current_accounts_state {
            let after = acc.info.balance;
            let before = self.pre_balances.get(addr).copied().unwrap_or_else(|| {
                db.initial_accounts_state
                    .get(addr)
                    .map(|a| a.info.balance)
                    .unwrap_or_default()
            });
            if after != before {
                self.pre_balances.insert(*addr, after);
                if record_deltas && let Some(delta) = SignedBalanceDelta::from_balances(before, after)
                {
                    deltas.push((*addr, delta));
                }
            } else {
                self.pre_balances.entry(*addr).or_insert(after);
            }
        }
        if record_deltas && !deltas.is_empty() {
            self.tx_balance_diffs.push(TxBalanceDiff {
                tx_hash,
                tx_to: match tx_to {
                    TxKind::Call(a) => Some(a),
                    TxKind::Create => None,
                },
                deltas,
            });
        }
    }

    fn into_record(
        self,
        block_number: u64,
        block_hash: H256,
        db: &GeneralizedDatabase,
    ) -> BlockDiffRecord {
        let mut dirty_accounts: Vec<Address> = db
            .current_accounts_state
            .iter()
            .filter(|(_, acc)| !acc.is_unmodified())
            .map(|(addr, _)| *addr)
            .collect();
        dirty_accounts.sort();
        dirty_accounts.dedup();

        // Compute `unexplained_balance_accounts` matching `go-bsc` `needToReplay`.
        let mut unexplained_balance_accounts: Vec<Address> = dirty_accounts
            .iter()
            .copied()
            .filter(|addr| {
                let init = db
                    .initial_accounts_state
                    .get(addr)
                    .map(|a| a.info.balance)
                    .unwrap_or_default();
                let fin = db
                    .current_accounts_state
                    .get(addr)
                    .map(|a| a.info.balance)
                    .unwrap_or(init);
                let rec = self.expected_receive.get(addr).copied().unwrap_or_default();
                let sp = self.expected_spend.get(addr).copied().unwrap_or_default();
                let (lhs, l_ovf) = init.overflowing_add(rec);
                let (rhs, r_ovf) = fin.overflowing_add(sp);
                l_ovf != r_ovf || lhs != rhs
            })
            .collect();
        unexplained_balance_accounts.sort();
        unexplained_balance_accounts.dedup();

        BlockDiffRecord {
            block_number,
            block_hash,
            dirty_accounts,
            unexplained_balance_accounts,
            tx_balance_diffs: self.tx_balance_diffs,
        }
    }
}

/// Additional finality reward ratio per extra vote beyond 2/3 quorum (`COLLECT_ADDITIONAL_VOTES_REWARD_RATIO = 100`).
const COLLECT_ADDITIONAL_VOTES_REWARD_RATIO: usize = 100;
/// Pre-Kepler `SystemRewardContract` share shift (`1 / 16` = `>> 4`).
const SYSTEM_REWARD_SHIFT: u32 = 4;

/// BEP-702 CAS20 sentinel addresses seeded with `[0xEF]` at Jenner transition.
pub const CAS20_ACTIVATION_REGISTRY: Address = H160([
    0x70, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
]);
pub const CAS20_POLICY_REGISTRY: Address = H160([
    0x70, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02,
]);
pub const CAS20_MARKER_BYTECODE: [u8; 1] = [0xEF];

/// Canonical EIP-2935 history storage runtime bytecode (deployed at Pascal/Prague transition).
const EIP2935_HISTORY_STORAGE_CODE_HEX: &str =
    "3373fffffffffffffffffffffffffffffffffffffffe14604657602036036042575f35600143038111604257611fff81430311604257611fff9006545f5260205ff35b5f5ffd5b5f35611fff60014303065500";

/// Execution mode for [`BscBlockExecutor`].
pub enum BscExecutionMode<'a> {
    /// Validate and execute an incoming peer/sync block against its trailing system transactions.
    Import,
    /// Assemble a new PoSA block locally, signing generated system transactions with `signer_key`
    /// and optionally skipping mempool txs that fail admission rather than aborting the block.
    Mining {
        signer_key: &'a SecretKey,
        signer_address: Address,
    },
}

/// Output of [`BscBlockExecutor::execute_for_mining`].
#[derive(Debug)]
pub struct AssembledBlockOutcome {
    pub included_txs: Vec<Transaction>,
    pub receipts: Vec<Receipt>,
    pub gas_used: u64,
    pub blob_gas_used: u64,
}

/// Computes the EIP-155 legacy signing hash used by `go-bsc` (`p.signer.Hash`) to match system
/// transaction templates against signed system transactions in an imported block.
pub fn system_tx_signing_hash(tx: &Transaction, chain_id: u64) -> H256 {
    match tx {
        Transaction::LegacyTransaction(legacy) => {
            let mut buf = Vec::with_capacity(256);
            ethrex_rlp::structs::Encoder::new(&mut buf)
                .encode_field(&legacy.nonce)
                .encode_field(&legacy.gas_price)
                .encode_field(&legacy.gas)
                .encode_field(&legacy.to)
                .encode_field(&legacy.value)
                .encode_field(&legacy.data)
                .encode_field(&chain_id)
                .encode_field(&0u8)
                .encode_field(&0u8)
                .finish();
            H256::from_slice(&Keccak256::digest(&buf))
        }
        Transaction::EIP1559Transaction(tx1559) => {
            let mut payload = Vec::with_capacity(256);
            payload.push(0x02);
            ethrex_rlp::structs::Encoder::new(&mut payload)
                .encode_field(&tx1559.chain_id)
                .encode_field(&tx1559.nonce)
                .encode_field(&tx1559.max_priority_fee_per_gas)
                .encode_field(&tx1559.max_fee_per_gas)
                .encode_field(&tx1559.gas_limit)
                .encode_field(&tx1559.to)
                .encode_field(&tx1559.value)
                .encode_field(&tx1559.data)
                .encode_field(&tx1559.access_list)
                .finish();
            H256::from_slice(&Keccak256::digest(&payload))
        }
        other => other.hash(&NativeCrypto),
    }
}

/// Signs an unsigned legacy system transaction template with `secret_key` using EIP-155 `v = rec_id + 35 + 2 * chain_id`.
pub fn sign_legacy_system_tx(
    mut legacy: LegacyTransaction,
    nonce: u64,
    chain_id: u64,
    secret_key: &SecretKey,
) -> Transaction {
    legacy.nonce = nonce;
    let unsigned = Transaction::LegacyTransaction(legacy.clone());
    let sighash = system_tx_signing_hash(&unsigned, chain_id);
    let msg = Message::from_digest(*sighash.as_fixed_bytes());
    let sig = SECP256K1.sign_ecdsa_recoverable(&msg, secret_key);
    let (rec_id, compact) = sig.serialize_compact();
    let v = (i32::from(rec_id) as u64) + 35 + chain_id * 2;
    legacy.v = U256::from(v);
    legacy.r = U256::from_big_endian(&compact[..32]);
    legacy.s = U256::from_big_endian(&compact[32..64]);
    Transaction::LegacyTransaction(legacy)
}

/// Returns cumulative `totalDifficulty` for `(header, block_hash)` in `O(1)` when persisted,
/// or walks backward across locally stored parent headers (e.g. post-`SnapSync` `[anchor..=pivot]`,
/// even across `> 16,384` Fermi blocks) without fabricating `2 * block_number`.
/// Persists bounded checkpoints every 256 blocks plus the target `(block_hash, td)` so memory
/// stays strictly bounded while subsequent calls resolve in `O(1)`.
pub fn resolve_or_backfill_total_difficulty(
    store: &Store,
    header: &BlockHeader,
    block_hash: H256,
) -> U256 {
    if let Ok(Some(td)) = store.get_block_total_difficulty(block_hash) {
        return td;
    }
    const CHECKPOINT_STRIDE: u64 = 256;
    const TAIL_PERSIST_LEN: usize = 4_096;

    let mut cur_number = header.number;
    let mut cur_parent = header.parent_hash;
    let mut sum_diff = header.difficulty;
    let mut base_td = U256::zero();
    let mut found_anchor = cur_number == 0;
    let mut tail_desc: Vec<(H256, U256)> = vec![(block_hash, header.difficulty)];
    let mut checkpoints_desc: Vec<(H256, U256)> = Vec::new();

    while cur_number > 0 {
        if let Ok(Some(known_td)) = store.get_block_total_difficulty(cur_parent) {
            base_td = known_td;
            found_anchor = true;
            break;
        }
        if let Ok(Some(parent_hdr)) = store.get_block_header_by_hash(cur_parent) {
            if tail_desc.len() < TAIL_PERSIST_LEN {
                tail_desc.push((cur_parent, parent_hdr.difficulty));
            } else if parent_hdr.number.is_multiple_of(CHECKPOINT_STRIDE) {
                checkpoints_desc.push((cur_parent, sum_diff));
            }
            sum_diff = sum_diff.saturating_add(parent_hdr.difficulty);
            cur_number = parent_hdr.number;
            cur_parent = parent_hdr.parent_hash;
            if cur_number == 0 {
                found_anchor = true;
                break;
            }
        } else {
            break;
        }
    }

    if !found_anchor && base_td.is_zero() {
        // Fallback only when a pruned database genuinely lacks both anchor TD and parent headers.
        base_td = U256::from(cur_number.saturating_sub(1).saturating_mul(2));
    }

    let total_td = base_td.saturating_add(sum_diff);
    for (cp_hash, diff_above) in checkpoints_desc {
        let cp_td = total_td.saturating_sub(diff_above);
        let _ = store.set_block_total_difficulty(cp_hash, cp_td);
    }
    let mut running_from_top = total_td;
    for (h, diff) in tail_desc {
        let _ = store.set_block_total_difficulty(h, running_from_top);
        running_from_top = running_from_top.saturating_sub(diff);
    }
    total_td
}

/// Converts opcode `0x44` (`DIFFICULTY` / `PREVRANDAO`) value for BSC (`header.difficulty` as 32B big-endian).
#[inline]
pub fn bsc_opcode_44_prev_randao(difficulty: U256) -> H256 {
    H256::from(difficulty.to_big_endian())
}

/// Builds the block-level `EVMConfig` and optional `base_blob_fee_per_gas` for `header` on `spec`.
pub fn evm_config_for_bsc_header(
    spec: &BscChainSpec,
    header: &BlockHeader,
) -> (EVMConfig, Option<U256>) {
    let fork: Fork = spec
        .genesis
        .config
        .fork_at(header.number, header.timestamp);
    let blob_schedule = spec
        .blob_params_at(header.number, header.timestamp)
        .unwrap_or(spec.genesis.config.blob_schedule.cancun);
    let evm_cfg = EVMConfig::new(fork, blob_schedule);
    let base_blob_fee = if spec.is_cancun_active_at_timestamp(header.number, header.timestamp) {
        let excess = header.excess_blob_gas.unwrap_or(0);
        Some(U256::from(calc_blob_fee(blob_schedule, excess)))
    } else {
        None
    };
    (evm_cfg, base_blob_fee)
}

/// Stateless/per-block BSC execution engine driving `LEVM` over `GeneralizedDatabase`.
pub struct BscBlockExecutor {
    chain_spec: Arc<BscChainSpec>,
    parlia: Parlia,
    header_verifier: Arc<HeaderVerifier>,
    snapshot_provider: Arc<dyn SnapshotProvider>,
    store: Store,
    system_contracts: SystemContract,
    diff_manager: BscDiffManager,
}

impl std::fmt::Debug for BscBlockExecutor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BscBlockExecutor")
            .field("chain_id", &self.chain_spec.chain_id)
            .field("diff_enabled", &self.diff_manager.is_enabled())
            .finish_non_exhaustive()
    }
}

impl BscBlockExecutor {
    pub fn new(
        chain_spec: Arc<BscChainSpec>,
        header_verifier: Arc<HeaderVerifier>,
        snapshot_provider: Arc<dyn SnapshotProvider>,
        store: Store,
    ) -> Self {
        Self::with_diff_manager(
            chain_spec,
            header_verifier,
            snapshot_provider,
            store,
            BscDiffManager::disabled(),
        )
    }

    pub fn with_diff_manager(
        chain_spec: Arc<BscChainSpec>,
        header_verifier: Arc<HeaderVerifier>,
        snapshot_provider: Arc<dyn SnapshotProvider>,
        store: Store,
        diff_manager: BscDiffManager,
    ) -> Self {
        let parlia = Parlia::new(chain_spec.clone());
        let system_contracts = SystemContract::new(chain_spec.clone());
        Self {
            chain_spec,
            parlia,
            header_verifier,
            snapshot_provider,
            store,
            system_contracts,
            diff_manager,
        }
    }

    pub fn diff_manager(&self) -> &BscDiffManager {
        &self.diff_manager
    }

    /// Replays `block` against its parent header state to construct a [`BlockDiffRecord`]
    /// (used only as a fallback when a retained block within `--diffblock` is absent from the index).
    pub fn replay_block_diff(&self, block: &Block) -> Result<BlockDiffRecord, EvmError> {
        let parent_header = self
            .store
            .get_block_header_by_hash(block.header.parent_hash)
            .map_err(|e| EvmError::Custom(e.to_string()))?
            .ok_or_else(|| {
                EvmError::Custom(format!(
                    "parent header not found for block {}",
                    block.header.number
                ))
            })?;
        let vm_db: ethrex_vm::DynVmDatabase = Box::new(
            ethrex_blockchain::vm::StoreVmDatabase::new(self.store.clone(), parent_header.clone())
                .map_err(|e| EvmError::Custom(e.to_string()))?,
        );
        let mut db = GeneralizedDatabase::new(Arc::new(vm_db));
        let mut collector = Some(DiffCollector::seed_from_db(&db));
        let _ = self.execute_inner(
            &block.header,
            &block.body.transactions,
            &parent_header,
            BscExecutionMode::Import,
            &mut db,
            &NativeCrypto,
            &mut collector,
        )?;
        let Some(col) = collector else {
            return Err(EvmError::Custom("diff collector missing after replay".into()));
        };
        Ok(col.into_record(block.header.number, block.header.hash(), &db))
    }

    pub fn chain_spec(&self) -> &Arc<BscChainSpec> {
        &self.chain_spec
    }

    pub fn snapshot_provider(&self) -> &Arc<dyn SnapshotProvider> {
        &self.snapshot_provider
    }

    pub fn header_verifier(&self) -> &Arc<HeaderVerifier> {
        &self.header_verifier
    }

    /// Queries active `(validators, vote_addresses)` on `parent_header`'s post-state (used by
    /// PoSA miner when preparing an epoch boundary header `number % epoch == 0`).
    pub fn query_validators_at_parent(
        &self,
        parent_header: &BlockHeader,
        db: &mut GeneralizedDatabase,
        crypto: &dyn Crypto,
    ) -> Result<(Vec<Address>, Vec<VoteAddress>), EvmError> {
        let is_luban = self
            .chain_spec
            .is_luban_active_at_block(parent_header.number);
        let (to, data) = if is_luban {
            self.system_contracts.get_current_validators()
        } else {
            self.system_contracts
                .get_current_validators_before_luban(parent_header.number)
        };
        let out = self.read_only_system_view_call(parent_header, db, to, data, crypto, false)?;
        if is_luban {
            self.system_contracts
                .unpack_data_into_validator_set(&out)
                .ok_or_else(|| EvmError::Custom("failed to unpack getMiningValidators()".into()))
        } else {
            let vals = self
                .system_contracts
                .unpack_data_into_validator_set_before_luban(&out)
                .ok_or_else(|| EvmError::Custom("failed to unpack getValidators()".into()))?;
            let count = vals.len();
            Ok((vals, vec![VoteAddress::ZERO; count]))
        }
    }

    /// Queries `turnLength` on `parent_header`'s post-state (used by PoSA miner at Bohr+ epoch blocks).
    pub fn query_turn_length_at_parent(
        &self,
        parent_header: &BlockHeader,
        db: &mut GeneralizedDatabase,
        crypto: &dyn Crypto,
    ) -> Result<u8, EvmError> {
        if !self
            .chain_spec
            .is_bohr_active_at_timestamp(parent_header.number, parent_header.timestamp)
        {
            return Ok(1);
        }
        let (to, data) = self.system_contracts.get_turn_length();
        let out = self.read_only_system_view_call(parent_header, db, to, data, crypto, false)?;
        let tl = self
            .system_contracts
            .unpack_data_into_turn_length(&out)
            .map(|v| (v.low_u64() & 0xff) as u8)
            .unwrap_or(1);
        Ok(tl)
    }

    /// Executes a read-only system view call against parent `db.store` using an isolated
    /// `GeneralizedDatabase` (copying any block-begin bytecode upgrades from `db`) so the live
    /// block execution cache is never touched or polluted.
    fn read_only_system_view_call(
        &self,
        env_header: &BlockHeader,
        db: &mut GeneralizedDatabase,
        to: Address,
        data: Bytes,
        crypto: &dyn Crypto,
        disallow_state_changes: bool,
    ) -> Result<Bytes, EvmError> {
        let mut view_db = GeneralizedDatabase::new(Arc::clone(&db.store));
        // Carry forward any in-block contract bytecode upgrades installed by `apply_builtin_contract_upgrades`.
        for (hash, code) in &db.codes {
            view_db.codes.entry(*hash).or_insert_with(|| code.clone());
        }
        for (addr, acc) in &db.current_accounts_state {
            if !matches!(acc.status, ethrex_levm::account::AccountStatus::Unmodified)
                && let Ok(view_acc) = view_db.get_account_mut(*addr)
            {
                view_acc.info.code_hash = acc.info.code_hash;
                if let Some(code) = db.codes.get(&acc.info.code_hash) {
                    view_db
                        .codes
                        .entry(acc.info.code_hash)
                        .or_insert_with(|| code.clone());
                }
            }
        }
        view_db.custom_precompiles = Some(Arc::new(BscCustomPrecompiles::for_block(
            &self.chain_spec,
            env_header.number,
            env_header.timestamp,
            calculate_millisecond_timestamp(env_header),
        )));

        let tx = Transaction::LegacyTransaction(LegacyTransaction {
            nonce: 0,
            gas_price: U256::zero(),
            gas: GETTER_GAS_LIMIT,
            to: TxKind::Call(to),
            value: U256::zero(),
            data,
            ..Default::default()
        });
        let (evm_cfg, base_blob_fee) = evm_config_for_bsc_header(&self.chain_spec, env_header);
        let mut env = LEVM::setup_tx_env(
            &tx,
            Address::zero(),
            env_header,
            evm_cfg,
            self.chain_spec.chain_id,
            VMType::L1,
            base_blob_fee,
        )?;
        env.is_bsc_system_tx = true;
        env.disable_nonce_check = true;
        env.disable_balance_check = true;
        env.disable_gas_allowance_check = true;
        env.prev_randao = Some(bsc_opcode_44_prev_randao(env_header.difficulty));

        let report = LEVM::execute_tx_with_env(&tx, env, &mut view_db, VMType::L1, crypto, None)?;

        if disallow_state_changes {
            let has_state_mutation =
                view_db.current_accounts_state.iter().any(|(addr, acc)| {
                    if !acc.storage.dirty_slots().is_empty()
                        || matches!(
                            acc.status,
                            ethrex_levm::account::AccountStatus::Destroyed
                                | ethrex_levm::account::AccountStatus::DestroyedModified
                        )
                    {
                        return true;
                    }
                    if *addr != Address::zero()
                        && !db.current_accounts_state.contains_key(addr)
                        && matches!(acc.status, ethrex_levm::account::AccountStatus::Modified)
                    {
                        let orig = view_db.store.get_account_state(*addr).unwrap_or_default();
                        return acc.info.nonce != orig.nonce
                            || acc.info.balance != orig.balance
                            || acc.info.code_hash != orig.code_hash;
                    }
                    false
                });
            if !report.logs.is_empty() || has_state_mutation {
                return Err(EvmError::Custom(format!(
                    "STATIC_VIOLATION: BSC read-only system view call to {to:?} mutated state or emitted logs"
                )));
            }
        }

        if !report.is_success() || report.output.is_empty() {
            return Err(EvmError::Custom(format!(
                "BSC read-only system view call to {to:?} failed or returned empty data"
            )));
        }
        Ok(report.output)
    }

    /// Prewarms user transactions on affected pre-HertzFix blocks (`NeedBadSharedStorage`) to
    /// populate the shared `(address, slot) -> parent_value` cache used when reading recreated
    /// `SELFDESTRUCT` storage slots.
    pub(crate) fn build_bad_shared_storage_cache(
        chain_spec: &BscChainSpec,
        header: &BlockHeader,
        transactions: &[Transaction],
        store: &Arc<dyn ethrex_levm::db::Database>,
        crypto: &dyn Crypto,
    ) -> Option<Arc<rustc_hash::FxHashMap<(Address, H256), U256>>> {
        if !HertzPatchManager::needs_bad_shared_storage(chain_spec.chain_id, header.number) {
            return None;
        }
        let (evm_cfg, base_blob_fee) = evm_config_for_bsc_header(chain_spec, header);
        let mut shared = rustc_hash::FxHashMap::default();
        for tx in transactions {
            let Ok(sender) = tx.sender(crypto) else {
                continue;
            };
            if is_system_transaction(tx, sender, header.coinbase) {
                continue;
            }
            let mut scratch_db = GeneralizedDatabase::new(Arc::clone(store));
            scratch_db.custom_precompiles = Some(Arc::new(BscCustomPrecompiles::for_block(
                chain_spec,
                header.number,
                header.timestamp,
                calculate_millisecond_timestamp(header),
            )));
            let Ok(mut env) = LEVM::setup_tx_env(
                tx,
                sender,
                header,
                evm_cfg,
                chain_spec.chain_id,
                VMType::L1,
                base_blob_fee,
            ) else {
                continue;
            };
            env.fee_sink_override = Some(SYSTEM_ADDRESS);
            env.prev_randao = Some(bsc_opcode_44_prev_randao(header.difficulty));
            env.prohibit_coinbase_execution = true;
            env.disable_nonce_check = true;
            env.disable_balance_check = true;
            env.disable_gas_allowance_check = true;
            let _ = LEVM::execute_tx_with_env(tx, env, &mut scratch_db, VMType::L1, crypto, None);
            for (addr, acc) in &scratch_db.current_accounts_state {
                for slot in acc.storage.keys() {
                    if let Ok(parent_val) = store.get_storage_value(*addr, *slot) {
                        shared.entry((*addr, *slot)).or_insert(parent_val);
                    }
                }
            }
        }
        Some(Arc::new(shared))
    }

    /// Replaces runtime bytecode at `address` inside `db` (preserving existing balance, nonce, and storage).
    fn install_contract_bytecode(
        db: &mut GeneralizedDatabase,
        address: Address,
        bytecode: Bytes,
        set_nonce_to_one: bool,
        crypto: &dyn Crypto,
    ) -> Result<(), EvmError> {
        let code = Code::from_bytecode(bytecode, crypto);
        let code_hash = code.hash;
        if let Some(recorder) = db.bal_recorder_mut() {
            recorder.record_code_change(address, code.code_bytes());
            if set_nonce_to_one {
                recorder.record_nonce_change(address, 1);
            }
        }
        let acc = db.get_account_mut(address).map_err(EvmError::from)?;
        acc.info.code_hash = code_hash;
        if set_nonce_to_one {
            acc.info.nonce = 1;
        }
        db.codes.entry(code_hash).or_insert(code);
        Ok(())
    }

    /// Applies pre-Feynman (at block start) or post-Feynman (at block end) built-in system contract
    /// bytecode upgrades, Prague `HISTORY_STORAGE_ADDRESS` deployment, and Jenner CAS20 registry sentinels.
    pub(crate) fn apply_builtin_contract_upgrades(
        &self,
        header: &BlockHeader,
        parent_header: &BlockHeader,
        at_block_begin: bool,
        db: &mut GeneralizedDatabase,
        crypto: &dyn Crypto,
    ) -> Result<(), EvmError> {
        Self::apply_builtin_contract_upgrades_for_chain(
            &self.chain_spec,
            header,
            parent_header,
            at_block_begin,
            db,
            crypto,
        )
    }

    pub(crate) fn apply_builtin_contract_upgrades_for_chain(
        chain_spec: &BscChainSpec,
        header: &BlockHeader,
        parent_header: &BlockHeader,
        at_block_begin: bool,
        db: &mut GeneralizedDatabase,
        crypto: &dyn Crypto,
    ) -> Result<(), EvmError> {
        let is_feynman_on_parent =
            chain_spec.is_feynman_active_at_timestamp(header.number, parent_header.timestamp);

        if at_block_begin {
            if !is_feynman_on_parent {
                Self::upgrade_scheduled_contracts_for_chain(
                    chain_spec,
                    header,
                    parent_header,
                    db,
                    crypto,
                )?;
            }

            let prague_transition = chain_spec.is_london_active_at_block(header.number)
                && chain_spec
                    .hardforks
                    .eth_fork(crate::hardforks::EthereumHardfork::Prague)
                    .as_timestamp()
                    .is_some_and(|ts| parent_header.timestamp < ts && header.timestamp >= ts);
            if chain_spec.is_pascal_transition_at_timestamp(
                header.number,
                header.timestamp,
                parent_header.timestamp,
            ) || prague_transition
            {
                let raw = hex::decode(EIP2935_HISTORY_STORAGE_CODE_HEX)
                    .expect("valid EIP-2935 bytecode hex");
                Self::install_contract_bytecode(
                    db,
                    HISTORY_STORAGE_ADDRESS.address,
                    Bytes::from(raw),
                    true,
                    crypto,
                )?;
            }

            if chain_spec.is_jenner_transition_at_timestamp(
                header.number,
                header.timestamp,
                parent_header.timestamp,
            ) {
                for reg in [CAS20_ACTIVATION_REGISTRY, CAS20_POLICY_REGISTRY] {
                    let existing_hash = db.get_account(reg).map_err(EvmError::from)?.info.code_hash;
                    if existing_hash.is_zero() || existing_hash == *EMPTY_KECCAK_HASH {
                        Self::install_contract_bytecode(
                            db,
                            reg,
                            Bytes::from_static(&CAS20_MARKER_BYTECODE),
                            false,
                            crypto,
                        )?;
                    }
                }
            }
        } else if is_feynman_on_parent {
            Self::upgrade_scheduled_contracts_for_chain(
                chain_spec,
                header,
                parent_header,
                db,
                crypto,
            )?;
        }

        Ok(())
    }

    fn upgrade_scheduled_contracts_for_chain(
        chain_spec: &BscChainSpec,
        header: &BlockHeader,
        parent_header: &BlockHeader,
        db: &mut GeneralizedDatabase,
        crypto: &dyn Crypto,
    ) -> Result<(), EvmError> {
        let upgrades = get_upgrade_system_contracts(
            chain_spec,
            header.number,
            header.timestamp,
            parent_header.timestamp,
        )
        .map_err(|e| EvmError::Custom(format!("get_upgrade_system_contracts failed: {e}")))?;

        for (addr, maybe_code) in upgrades {
            if let Some(code) = maybe_code {
                Self::install_contract_bytecode(db, addr, code, false, crypto)?;
            }
        }
        Ok(())
    }

    /// Executes an imported BSC block (`ExecutionMode::Import`), validating all Parlia pre/post
    /// consensus rules and updating the snapshot & cumulative TD caches.
    pub fn execute_imported_block(
        &self,
        block: &Block,
        parent_header: &BlockHeader,
        db: &mut GeneralizedDatabase,
        crypto: &dyn Crypto,
    ) -> Result<BlockExecutionResult, EvmError> {
        let mut diff_collector = None;
        let outcome = self.execute_inner(
            &block.header,
            &block.body.transactions,
            parent_header,
            BscExecutionMode::Import,
            db,
            crypto,
            &mut diff_collector,
        )?;
        Ok(BlockExecutionResult {
            receipts: outcome.receipts,
            requests: Vec::new(),
            block_gas_used: outcome.gas_used,
            burned_fees: None,
            tx_gas_breakdowns: Vec::new(),
            precomputed_receipts_root_and_bloom: None,
        })
    }

    /// Executes candidate transactions in `Mining` mode, signing generated Parlia system
    /// transactions and returning the complete transaction list (user txs + signed system txs),
    /// receipts, `gas_used`, and `blob_gas_used`.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_for_mining(
        &self,
        unsealed_header: &BlockHeader,
        candidate_txs: &[Transaction],
        parent_header: &BlockHeader,
        signer_key: &SecretKey,
        signer_address: Address,
        db: &mut GeneralizedDatabase,
        crypto: &dyn Crypto,
    ) -> Result<AssembledBlockOutcome, EvmError> {
        let mut diff_collector: Option<DiffCollector> = None;
        self.execute_inner(
            unsealed_header,
            candidate_txs,
            parent_header,
            BscExecutionMode::Mining {
                signer_key,
                signer_address,
            },
            db,
            crypto,
            &mut diff_collector,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_inner(
        &self,
        header: &BlockHeader,
        transactions: &[Transaction],
        parent_header: &BlockHeader,
        mode: BscExecutionMode<'_>,
        db: &mut GeneralizedDatabase,
        crypto: &dyn Crypto,
        diff_collector_out: &mut Option<DiffCollector>,
    ) -> Result<AssembledBlockOutcome, EvmError> {
        let is_import = matches!(mode, BscExecutionMode::Import);
        let record_diff_on_commit = is_import && diff_collector_out.is_none() && self.diff_manager.is_enabled();
        if !is_import {
            // Enable `BackupHook` during local PoSA block assembly so skipped invalid mempool
            // transactions or reverted `slash()` calls can roll back cleanly if needed.
            db.keep_tx_backup = true;
        }

        // Install fork-gated BSC custom precompiles (`0x64..0x69`, `0x70`, Haber `0x100`).
        db.custom_precompiles = Some(Arc::new(BscCustomPrecompiles::for_block(
            &self.chain_spec,
            header.number,
            header.timestamp,
            calculate_millisecond_timestamp(header),
        )));

        let parent_hash = parent_header.hash();
        let parent_snap = self
            .snapshot_provider
            .snapshot(parent_hash)
            .map_err(|e| EvmError::Custom(format!("parent snapshot error: {e}")))?
            .ok_or_else(|| {
                EvmError::Custom(format!("missing parent Parlia snapshot for {parent_hash:?}"))
            })?;

        let child_snap = if is_import {
            let (_att, snap) = self
                .header_verifier
                .verify_header_and_apply_snapshot(
                    header,
                    parent_header,
                    &parent_snap,
                    self.snapshot_provider.as_ref(),
                    false,
                )
                .map_err(|e| EvmError::Custom(format!("Parlia header verification failed: {e}")))?;
            snap
        } else {
            let mut preview = parent_snap.clone();
            preview.epoch_num = parent_snap.epoch_num;
            preview
        };

        // 1. Pre-execution reads on untouched parent post-state:
        //    - Epoch boundary `getMiningValidators()` & `getTurnLength()` (verified in post-check)
        let active_epoch = parent_snap.epoch_num;
        let expected_epoch_validators = if is_import
            && header.number > 0
            && header.number.is_multiple_of(active_epoch)
        {
            Some(self.query_validators_at_parent(parent_header, db, crypto)?)
        } else {
            None
        };
        let expected_turn_length = if is_import
            && header.number > 0
            && header.number.is_multiple_of(active_epoch)
            && self
                .chain_spec
                .is_bohr_active_at_timestamp(parent_header.number, parent_header.timestamp)
        {
            Some(self.query_turn_length_at_parent(parent_header, db, crypto)?)
        } else {
            None
        };

        // 2. Apply block-begin system contract upgrades, Prague EIP-2935 deploy/ring-buffer write,
        //    and Jenner CAS20 registry sentinels before user/PaymentLane execution.
        self.apply_builtin_contract_upgrades(header, parent_header, true, db, crypto)?;

        let mut lane = if self
            .chain_spec
            .is_jenner_active_at_timestamp(parent_header.number, parent_header.timestamp)
        {
            struct ParentGetter<'a, 'b> {
                exec: &'a BscBlockExecutor,
                header: &'a BlockHeader,
                db: &'b mut GeneralizedDatabase,
                crypto: &'a dyn Crypto,
            }
            impl LaneParentState for ParentGetter<'_, '_> {
                fn call_payment_lane_getter(&mut self, calldata: Bytes) -> Result<Bytes, LaneError> {
                    self.exec
                        .read_only_system_view_call(
                            self.header,
                            self.db,
                            PAYMENT_LANE_CONTRACT,
                            calldata,
                            self.crypto,
                            true,
                        )
                        .map_err(|e| {
                            let msg = e.to_string();
                            if msg.contains("STATIC_VIOLATION") {
                                LaneError::CorruptConfig(msg)
                            } else {
                                LaneError::CallFailed(msg)
                            }
                        })
                }
            }
            let mut getter = ParentGetter {
                exec: self,
                header,
                db,
                crypto,
            };
            LaneState::resolve(&mut getter, parent_header.state_root, header.gas_limit)
                .map_err(|e| EvmError::Custom(format!("BEP-703 resolve failed: {e}")))?
        } else {
            LaneState::off()
        };

        let is_feynman_breathe = self
            .chain_spec
            .is_feynman_active_at_timestamp(header.number, header.timestamp)
            && is_breathe_block(parent_header.timestamp, header.timestamp)
            && !self.chain_spec.is_feynman_transition_at_timestamp(
                header.number,
                header.timestamp,
                parent_header.timestamp,
            );
        let breathe_election_inputs = if is_feynman_breathe {
            let (to_max, data_max) = self.system_contracts.get_max_elected_validators();
            let raw_max =
                self.read_only_system_view_call(header, db, to_max, data_max, crypto, false)?;
            let max_elected = self
                .system_contracts
                .unpack_data_into_max_elected_validators(&raw_max)
                .ok_or_else(|| EvmError::Custom("unpack maxElectedValidators failed".into()))?;

            let (to_info, data_info) = self.system_contracts.get_validator_election_info();
            let raw_info =
                self.read_only_system_view_call(header, db, to_info, data_info, crypto, false)?;
            let (addrs, powers, vote_raws, _total) = self
                .system_contracts
                .unpack_data_into_validator_election_info(&raw_info)
                .ok_or_else(|| EvmError::Custom("unpack getValidatorElectionInfo failed".into()))?;
            let mut election_info = Vec::with_capacity(addrs.len());
            for ((address, voting_power), vote_address) in
                addrs.into_iter().zip(powers).zip(vote_raws)
            {
                election_info.push(ValidatorElectionInfo {
                    address,
                    voting_power,
                    vote_address,
                });
            }
            Some((max_elected, election_info))
        } else {
            None
        };

        if self
            .chain_spec
            .is_pascal_active_at_timestamp(header.number, header.timestamp)
            || (self.chain_spec.is_london_active_at_block(header.number)
                && self
                    .chain_spec
                    .hardforks
                    .eth_fork(crate::hardforks::EthereumHardfork::Prague)
                    .active_at_timestamp(header.timestamp))
        {
            LEVM::process_block_hash_history(header, db, VMType::L1, crypto)?;
        }

        // Pre-HertzFix `NeedBadSharedStorage` prewarming cache (Mainnet 33,851,236; Chapel 35,547,779 & 35,548,081).
        db.bad_shared_storage_cache = Self::build_bad_shared_storage_cache(
            &self.chain_spec,
            header,
            transactions,
            &db.store,
            crypto,
        );

        // 3. Execute user transactions (queuing trailing system txs in `Import` mode).
        let mut diff_collector = if diff_collector_out.is_some() || record_diff_on_commit {
            Some(DiffCollector::seed_from_db(db))
        } else {
            None
        };
        let (evm_cfg, base_blob_fee) = evm_config_for_bsc_header(&self.chain_spec, header);
        let is_cancun = self
            .chain_spec
            .is_cancun_active_at_timestamp(header.number, header.timestamp);
        let is_nano = self.chain_spec.is_nano_active_at_block(header.number);
        let hertz_patcher = HertzPatchManager::new(
            self.chain_spec.chain_id,
            self.chain_spec.is_hertz_fix_active_at_block(header.number),
        );

        let mut cumulative_gas_used = 0u64;
        let mut total_blob_gas_used = 0u64;
        let mut receipts: Vec<Receipt> = Vec::with_capacity(transactions.len() + 4);
        let mut pending_system_txs: Vec<Transaction> = Vec::new();
        let mut included_txs: Vec<Transaction> = Vec::with_capacity(transactions.len() + 4);

        for tx in transactions {
            let sender = tx
                .sender(crypto)
                .map_err(|e| EvmError::Transaction(format!("sender recovery failed: {e}")))?;

            let is_sys = is_system_transaction(tx, sender, header.coinbase);
            if is_sys {
                if is_import {
                    pending_system_txs.push(tx.clone());
                }
                continue;
            }

            if is_import && !pending_system_txs.is_empty() && is_cancun {
                return Err(EvmError::Custom(
                    "invalid BSC block: normal user tx appears after system tx (Cancun+)".into(),
                ));
            }

            if is_nano && let Err(e) = blacklist::check_tx_basic_blacklist(sender, tx.to()) {
                if is_import {
                    return Err(EvmError::Transaction(e.to_string()));
                }
                continue;
            }

            struct LiveCodeReader<'a>(&'a mut GeneralizedDatabase);
            impl LaneLiveState for LiveCodeReader<'_> {
                fn lane_code_is_empty(&mut self, addr: Address) -> Result<bool, LaneError> {
                    let h = self
                        .0
                        .get_account(addr)
                        .map_err(|e| LaneError::LiveStateRead {
                            address: addr,
                            reason: e.to_string(),
                        })?
                        .info
                        .code_hash;
                    Ok(h.is_zero() || h == *EMPTY_KECCAK_HASH)
                }
            }
            let lane_type = lane
                .classify(&mut LiveCodeReader(db), false, tx)
                .map_err(|e| EvmError::Custom(format!("BEP-703 classify failed: {e}")))?;

            let tx_gas_limit = tx.gas_limit();
            if is_import {
                if tx_gas_limit > header.gas_limit.saturating_sub(cumulative_gas_used) {
                    return Err(EvmError::Transaction(format!(
                        "tx gas_limit {tx_gas_limit} exceeds remaining block gas {}",
                        header.gas_limit.saturating_sub(cumulative_gas_used)
                    )));
                }
                hertz_patcher.patch_before_tx(tx.hash(crypto), db);
            } else {
                let is_feynman_transition = self.chain_spec.is_feynman_transition_at_timestamp(
                    header.number,
                    header.timestamp,
                    parent_header.timestamp,
                );
                let sys_reserve = if header.number == 1
                    || is_feynman_transition
                    || breathe_election_inputs.is_some()
                {
                    20_000_000u64
                } else {
                    SYSTEM_GAS_RESERVE
                };
                let producer_budget = header
                    .gas_limit
                    .saturating_sub(sys_reserve)
                    .saturating_sub(cumulative_gas_used);
                if tx_gas_limit > producer_budget || !lane.admits(producer_budget, lane_type, tx_gas_limit)
                {
                    continue;
                }
            }

            let mut env: Environment = match LEVM::setup_tx_env(
                tx,
                sender,
                header,
                evm_cfg,
                self.chain_spec.chain_id,
                VMType::L1,
                base_blob_fee,
            ) {
                Ok(env) => env,
                Err(err) if !is_import => {
                    tracing::debug!("[miner] skipping tx {:?}: {err}", tx.hash(crypto));
                    continue;
                }
                Err(err) => return Err(err),
            };
            env.fee_sink_override = Some(SYSTEM_ADDRESS);
            env.prev_randao = Some(bsc_opcode_44_prev_randao(header.difficulty));
            // Matches `go-bsc v1.8.3` `EVM.Run` (`core/vm/interpreter.go:96`:
            // `evm.chainConfig.IsInBSC() && evm.Context.Coinbase.Cmp(contract.address) == 0`),
            // keeping consensus execution and RPC/Trace simulation strictly identical.
            env.prohibit_coinbase_execution = true;
            env.eip7702_skip_authority = is_nano.then_some(blacklist::is_blacklisted);

            let report: ExecutionReport =
                match LEVM::execute_tx_with_env(tx, env, db, VMType::L1, crypto, None) {
                    Ok(rep) => rep,
                    Err(err) if !is_import => {
                        let _ = db.undo_last_transaction();
                        tracing::debug!("[miner] skipping invalid tx {:?}: {err}", tx.hash(crypto));
                        continue;
                    }
                    Err(err) => return Err(err),
                };

            cumulative_gas_used = cumulative_gas_used.saturating_add(report.gas_used);
            lane.record_used(lane_type, report.gas_used);
            if is_cancun {
                total_blob_gas_used = total_blob_gas_used
                    .saturating_add((tx.blob_versioned_hashes().len() as u64) * 131_072);
            }

            let succeeded = matches!(report.result, TxResult::Success);
            receipts.push(Receipt::new(
                tx.tx_type(),
                succeeded,
                cumulative_gas_used,
                report.logs,
            ));
            if !is_import {
                included_txs.push(tx.clone());
            }
            if let Some(col) = &mut diff_collector {
                if let Ok(sender) = tx.sender(crypto) {
                    let base_fee = U256::from(header.base_fee_per_gas.unwrap_or(0));
                    let eff_price = match (tx.max_fee_per_gas(), tx.max_priority_fee()) {
                        (Some(max_fee), Some(tip)) => max_fee.min(base_fee.saturating_add(tip)),
                        _ => tx.gas_price(),
                    };
                    col.record_user_tx_balance_theory(
                        sender,
                        tx.to(),
                        tx.value(),
                        report.gas_used,
                        eff_price,
                        succeeded,
                    );
                }
                col.record_tx(db, tx.hash(crypto), tx.to(), !tx.data().is_empty());
            }
        }

        // 4. Post-execution: Feynman+ contract upgrades, Feynman/Genesis contract init, epoch
        //    header verification, out-of-turn slash, fee distribution, Plato finality rewards,
        //    and Feynman+ breathe-block validator election.
        self.apply_builtin_contract_upgrades(header, parent_header, false, db, crypto)?;

        let mut sys_ctx = SystemTxExecCtx {
            chain_spec: &self.chain_spec,
            header,
            evm_cfg,
            base_blob_fee,
            mode: &mode,
            pending_system_txs: &mut pending_system_txs,
            included_txs: &mut included_txs,
            receipts: &mut receipts,
            cumulative_gas_used: &mut cumulative_gas_used,
            db,
            crypto,
            diff_collector: &mut diff_collector,
        };

        if self.chain_spec.is_feynman_transition_at_timestamp(
            header.number,
            header.timestamp,
            parent_header.timestamp,
        ) {
            for tmpl in self.system_contracts.feynman_contracts_txs() {
                sys_ctx.transact_system_tx(tmpl, header.coinbase)?;
            }
        }

        if header.number == 1 {
            for tmpl in self.system_contracts.genesis_contracts_txs() {
                sys_ctx.transact_system_tx(tmpl, header.coinbase)?;
            }
        }

        if is_import {
            self.verify_epoch_header_post_check(
                header,
                child_snap.epoch_num,
                expected_epoch_validators,
                expected_turn_length,
            )?;
        }

        // Out-of-turn validator slash (`SlashIndicator.slash(spoiled)`).
        if header.difficulty != DIFF_INTURN {
            let spoiled = parent_snap.inturn_validator_for(header.number);
            let signed_recently = if self.chain_spec.is_plato_active_at_block(header.number) {
                parent_snap.sign_recently_at(spoiled, header.number)
            } else {
                let cutoff = header
                    .number
                    .saturating_sub(parent_snap.miner_history_check_len() + 1);
                parent_snap
                    .recent_proposers
                    .iter()
                    .any(|(&blk, &v)| blk > cutoff && v == spoiled)
            };
            if !signed_recently {
                // Match `go-bsc` pre-system-tx `Transfer(SYSTEM_ADDRESS -> coinbase)` on Kepler+
                // so out-of-turn `[slash, deposit]` blocks attribute fees identically in `--diffblock`.
                if self
                    .chain_spec
                    .is_kepler_active_at_timestamp(header.number, header.timestamp)
                {
                    let sys_bal = sys_ctx
                        .db
                        .get_account(SYSTEM_ADDRESS)
                        .map_err(EvmError::from)?
                        .info
                        .balance;
                    if !sys_bal.is_zero() {
                        sys_ctx
                            .db
                            .get_account_mut(SYSTEM_ADDRESS)
                            .map_err(EvmError::from)?
                            .info
                            .balance = U256::zero();
                        let coinbase_acc = sys_ctx
                            .db
                            .get_account_mut(header.coinbase)
                            .map_err(EvmError::from)?;
                        coinbase_acc.info.balance = coinbase_acc.info.balance.saturating_add(sys_bal);
                    }
                }
                let slash_tmpl = self.system_contracts.slash(spoiled);
                sys_ctx.transact_system_tx(slash_tmpl, header.coinbase)?;
            }
        }

        // Distribute collected transaction fees from `SYSTEM_ADDRESS` -> `SystemReward` (pre-Kepler)
        // + `BSCValidatorSet.deposit(coinbase)`.
        self.distribute_incoming(header, &mut sys_ctx)?;

        // Plato+ Fast Finality reward distribution every 200 blocks.
        if self.chain_spec.is_plato_active_at_block(header.number)
            && header.number > 0
            && header.number.is_multiple_of(FINALITY_REWARD_INTERVAL)
        {
            self.distribute_finality_reward(header, &mut sys_ctx)?;
        }

        // Feynman+ UTC0 breathe-block `BSCValidatorSet.updateValidatorSetV2`.
        if let Some((max_elected, election_info)) = breathe_election_inputs {
            self.update_validator_set_v2(header.coinbase, max_elected, election_info, &mut sys_ctx)?;
        }

        if is_import && !pending_system_txs.is_empty() {
            return Err(EvmError::Custom(format!(
                "invalid BSC block {}: {} unconsumed trailing system txs",
                header.number,
                pending_system_txs.len()
            )));
        }

        lane.verify(cumulative_gas_used)
            .map_err(|e| EvmError::Custom(format!("BEP-703 verification failed: {e}")))?;

        // Propagate cached BEP-703 metadata when `0x2007` was untouched during execution.
        if is_import
            && lane.is_on()
            && !header.state_root.is_zero()
            && db
                .current_accounts_state
                .get(&crate::consensus::payment_lane::PAYMENT_LANE_CONTRACT)
                .is_none_or(|a| a.is_unmodified())
        {
            lane.inherit_to(header.state_root);
        }

        // Persist Parlia snapshot and cumulative Total Difficulty only after header gas post-checks pass.
        if is_import {
            if header.gas_used != cumulative_gas_used {
                return Err(EvmError::Custom(format!(
                    "invalid BSC block {} gas_used: header={} executed={cumulative_gas_used}",
                    header.number, header.gas_used
                )));
            }
            if let Some(expected_blob_gas) = header.blob_gas_used
                && expected_blob_gas != total_blob_gas_used
            {
                return Err(EvmError::Custom(format!(
                    "invalid BSC block {} blob_gas_used: header={expected_blob_gas} executed={total_blob_gas_used}",
                    header.number
                )));
            }
            let block_hash = header.hash();
            self.snapshot_provider.insert(child_snap);
            let parent_td =
                resolve_or_backfill_total_difficulty(&self.store, parent_header, parent_hash);
            let new_td = parent_td.saturating_add(header.difficulty);
            let _ = self.store.set_block_total_difficulty(block_hash, new_td);

            if let Some(col) = diff_collector {
                if diff_collector_out.is_some() {
                    *diff_collector_out = Some(col);
                } else if record_diff_on_commit {
                    let record = col.into_record(header.number, block_hash, db);
                    self.diff_manager.record_block(record);
                }
            }
        }

        Ok(AssembledBlockOutcome {
            included_txs,
            receipts,
            gas_used: cumulative_gas_used,
            blob_gas_used: total_blob_gas_used,
        })
    }

    fn verify_epoch_header_post_check(
        &self,
        header: &BlockHeader,
        epoch_length: u64,
        expected_validators: Option<(Vec<Address>, Vec<VoteAddress>)>,
        expected_turn_length: Option<u8>,
    ) -> Result<(), EvmError> {
        if header.number == 0 || !header.number.is_multiple_of(epoch_length) {
            return Ok(());
        }
        let Some((vals, votes)) = expected_validators else {
            return Err(EvmError::Custom("missing expected epoch validators".into()));
        };
        let is_luban = self.chain_spec.is_luban_active_at_block(header.number);
        let is_luban_transition = self.chain_spec.is_luban_transition_at_block(header.number);

        let mut pairs: Vec<(Address, VoteAddress)> = vals
            .into_iter()
            .zip(votes)
            .map(|(a, va)| {
                (
                    a,
                    if is_luban_transition {
                        VoteAddress::ZERO
                    } else {
                        va
                    },
                )
            })
            .collect();
        pairs.sort_by_key(|(a, _)| *a);

        let mut expected_bytes = Vec::with_capacity(pairs.len() * 68);
        for (addr, va) in &pairs {
            expected_bytes.extend_from_slice(addr.as_bytes());
            if is_luban {
                expected_bytes.extend_from_slice(va.as_slice());
            }
        }
        let actual_bytes = self
            .parlia
            .get_validator_bytes_from_header(header, epoch_length)
            .map_err(|e| EvmError::Custom(format!("parse epoch validators failed: {e}")))?
            .ok_or_else(|| EvmError::Custom("missing validator bytes in epoch header".into()))?;
        if expected_bytes.as_slice() != actual_bytes {
            return Err(EvmError::Custom(format!(
                "epoch validator bytes mismatch at block {}",
                header.number
            )));
        }

        if self
            .chain_spec
            .is_bohr_active_at_timestamp(header.number, header.timestamp)
        {
            let hdr_tl = self
                .parlia
                .get_turn_length_from_header(header, epoch_length)
                .map_err(|e| EvmError::Custom(format!("parse epoch turn_length failed: {e}")))?;
            if hdr_tl != expected_turn_length || hdr_tl.is_none() {
                return Err(EvmError::Custom(format!(
                    "epoch turn_length mismatch at block {}: header={hdr_tl:?} expected={expected_turn_length:?}",
                    header.number
                )));
            }
        }
        Ok(())
    }

    fn distribute_incoming(
        &self,
        header: &BlockHeader,
        sys_ctx: &mut SystemTxExecCtx<'_, '_>,
    ) -> Result<(), EvmError> {
        let block_reward = sys_ctx
            .db
            .get_account(SYSTEM_ADDRESS)
            .map_err(EvmError::from)?
            .info
            .balance;
        if block_reward.is_zero() {
            return Ok(());
        }

        // Match `go-bsc` `Parlia.distributeIncoming` (`parlia.go:2059-2088`) using exact `U256`:
        // pre-Kepler, transfer ONLY `rewards = balance >> 4` before `distributeToSystem(rewards)`,
        // then sweep the remaining `SYSTEM_ADDRESS` balance before `distributeToValidator`.
        if !self
            .chain_spec
            .is_kepler_active_at_timestamp(header.number, header.timestamp)
        {
            let sys_reward_bal = sys_ctx
                .db
                .get_account(SYSTEM_REWARD_CONTRACT)
                .map_err(EvmError::from)?
                .info
                .balance;
            if sys_reward_bal < U256::from(MAX_SYSTEM_REWARD) {
                let to_sys = block_reward >> SYSTEM_REWARD_SHIFT;
                if !to_sys.is_zero() {
                    sys_ctx
                        .db
                        .get_account_mut(SYSTEM_ADDRESS)
                        .map_err(EvmError::from)?
                        .info
                        .balance = block_reward.saturating_sub(to_sys);
                    let coinbase_acc = sys_ctx
                        .db
                        .get_account_mut(header.coinbase)
                        .map_err(EvmError::from)?;
                    coinbase_acc.info.balance = coinbase_acc.info.balance.saturating_add(to_sys);

                    let tmpl = self.system_contracts.distribute_to_system(to_sys);
                    sys_ctx.transact_system_tx(tmpl, header.coinbase)?;
                }
            }
        }

        let remaining = sys_ctx
            .db
            .get_account(SYSTEM_ADDRESS)
            .map_err(EvmError::from)?
            .info
            .balance;
        if !remaining.is_zero() {
            sys_ctx
                .db
                .get_account_mut(SYSTEM_ADDRESS)
                .map_err(EvmError::from)?
                .info
                .balance = U256::zero();
            let coinbase_acc = sys_ctx
                .db
                .get_account_mut(header.coinbase)
                .map_err(EvmError::from)?;
            coinbase_acc.info.balance = coinbase_acc.info.balance.saturating_add(remaining);
        }

        let tmpl = self
            .system_contracts
            .distribute_to_validator(header.coinbase, remaining);
        sys_ctx.transact_system_tx(tmpl, header.coinbase)
    }

    fn distribute_finality_reward(
        &self,
        header: &BlockHeader,
        sys_ctx: &mut SystemTxExecCtx<'_, '_>,
    ) -> Result<(), EvmError> {
        let mut accumulated_weights: HashMap<Address, U256> = HashMap::new();
        let start = header.number.saturating_sub(FINALITY_REWARD_INTERVAL).max(1);
        let mut cursor = header.parent_hash;

        for _ in (start..header.number).rev() {
            let Some(anc_hdr) = self.snapshot_provider.header_by_hash(cursor) else {
                return Err(EvmError::Custom(format!(
                    "missing ancestor header {cursor:?} for finality reward distribution"
                )));
            };
            let anc_parent_snap = self
                .snapshot_provider
                .snapshot(anc_hdr.parent_hash)
                .map_err(|e| EvmError::Custom(e.to_string()))?
                .ok_or_else(|| {
                    EvmError::Custom(format!(
                        "missing snapshot for {:?} during finality reward",
                        anc_hdr.parent_hash
                    ))
                })?;

            if let Some(att) = self
                .parlia
                .get_vote_attestation_from_header(&anc_hdr, anc_parent_snap.epoch_num)
                .map_err(|e| EvmError::Custom(e.to_string()))?
            {
                self.accumulate_attestation_weights(&att, &anc_hdr, &mut accumulated_weights)?;
            }
            cursor = anc_hdr.parent_hash;
        }

        let mut validators: Vec<Address> = accumulated_weights.keys().copied().collect();
        validators.sort();
        let weights: Vec<U256> = validators.iter().map(|v| accumulated_weights[v]).collect();
        let tmpl = self
            .system_contracts
            .distribute_finality_reward(validators, weights);
        sys_ctx.transact_system_tx(tmpl, header.coinbase)
    }

    fn accumulate_attestation_weights(
        &self,
        att: &VoteAttestation,
        attesting_header: &BlockHeader,
        accumulated_weights: &mut HashMap<Address, U256>,
    ) -> Result<(), EvmError> {
        let Some(justified_hdr) = self
            .snapshot_provider
            .header_by_hash(att.data.target_hash)
        else {
            tracing::warn!(
                block = attesting_header.number,
                target = ?att.data.target_hash,
                "skipping finality reward attestation with missing justified header"
            );
            return Ok(());
        };
        let Some(target_parent_snap) = self
            .snapshot_provider
            .snapshot(justified_hdr.parent_hash)
            .map_err(|e| EvmError::Custom(e.to_string()))?
        else {
            tracing::warn!(
                block = attesting_header.number,
                parent = ?justified_hdr.parent_hash,
                "skipping finality reward attestation with missing parent snapshot"
            );
            return Ok(());
        };

        let validators = &target_parent_snap.validators;
        let voted_bits = att.vote_address_set.count_ones() as usize;
        if voted_bits > validators.len() {
            tracing::warn!(
                block = attesting_header.number,
                voted_bits,
                validator_count = validators.len(),
                "skipping finality reward attestation with vote popcount exceeding validators"
            );
            return Ok(());
        }

        let mut valid_vote_count = 0usize;
        for (idx, val) in validators.iter().copied().enumerate() {
            if (att.vote_address_set & (1u64 << idx)) != 0 {
                *accumulated_weights.entry(val).or_insert_with(U256::zero) += U256::one();
                valid_vote_count += 1;
            }
        }

        let quorum = (validators.len() * 2).div_ceil(3);
        if valid_vote_count > quorum {
            let bonus = ((valid_vote_count - quorum) * COLLECT_ADDITIONAL_VOTES_REWARD_RATIO) / 100;
            *accumulated_weights
                .entry(attesting_header.coinbase)
                .or_insert_with(U256::zero) += U256::from(bonus);
        }
        Ok(())
    }

    fn update_validator_set_v2(
        &self,
        coinbase: Address,
        max_elected: U256,
        election_info: Vec<ValidatorElectionInfo>,
        sys_ctx: &mut SystemTxExecCtx<'_, '_>,
    ) -> Result<(), EvmError> {
        let elected = get_top_validators_by_voting_power(election_info, max_elected);
        let tmpl = self.system_contracts.update_validator_set_v2(
            elected.validators,
            elected.voting_powers,
            elected.vote_addrs,
        );
        sys_ctx.transact_system_tx(tmpl, coinbase)
    }
}

struct SystemTxExecCtx<'a, 'b> {
    chain_spec: &'a BscChainSpec,
    header: &'a BlockHeader,
    evm_cfg: EVMConfig,
    base_blob_fee: Option<U256>,
    mode: &'a BscExecutionMode<'a>,
    pending_system_txs: &'b mut Vec<Transaction>,
    included_txs: &'b mut Vec<Transaction>,
    receipts: &'b mut Vec<Receipt>,
    cumulative_gas_used: &'b mut u64,
    db: &'b mut GeneralizedDatabase,
    crypto: &'a dyn Crypto,
    diff_collector: &'b mut Option<DiffCollector>,
}

impl SystemTxExecCtx<'_, '_> {
    fn transact_system_tx(
        &mut self,
        template_tx: Transaction,
        sender: Address,
    ) -> Result<(), EvmError> {
        let Transaction::LegacyTransaction(mut template_legacy) = template_tx else {
            return Err(EvmError::Custom(
                "BSC system transaction template must be LegacyTransaction".into(),
            ));
        };
        let sender_nonce = self
            .db
            .get_account(sender)
            .map_err(EvmError::from)?
            .info
            .nonce;
        template_legacy.nonce = sender_nonce;
        template_legacy.gas = SYSTEM_TX_GAS_LIMIT;
        template_legacy.gas_price = U256::zero();

        let is_slash = template_legacy.to == TxKind::Call(SLASH_CONTRACT);
        let unsigned_tx = Transaction::LegacyTransaction(template_legacy.clone());
        let expected_sighash = system_tx_signing_hash(&unsigned_tx, self.chain_spec.chain_id);

        let actual_tx = match self.mode {
            BscExecutionMode::Import => {
                let matches_next = self.pending_system_txs.first().is_some_and(|next| {
                    system_tx_signing_hash(next, self.chain_spec.chain_id) == expected_sighash
                });
                if !matches_next {
                    if is_slash
                        && self
                            .pending_system_txs
                            .first()
                            .is_none_or(|next| next.to() != TxKind::Call(SLASH_CONTRACT))
                    {
                        tracing::debug!(
                            "[bsc_executor] out-of-turn slash tx omitted at block {}",
                            self.header.number
                        );
                        return Ok(());
                    }
                    let next_desc = self.pending_system_txs.first().map(|next| {
                        format!(
                            "to={:?} nonce={} gas={:#x} value={:#x} data_len={}",
                            next.to(),
                            next.nonce(),
                            next.gas_limit(),
                            next.value(),
                            next.data().len()
                        )
                    });
                    return Err(EvmError::Custom(format!(
                        "system tx mismatch at block {} targeting {:?} (expected nonce={} gas={:#x} value={:#x} data_len={}, got {:?})",
                        self.header.number,
                        template_legacy.to,
                        template_legacy.nonce,
                        template_legacy.gas,
                        template_legacy.value,
                        template_legacy.data.len(),
                        next_desc
                    )));
                }
                self.pending_system_txs.remove(0)
            }
            BscExecutionMode::Mining {
                signer_key,
                signer_address,
            } => {
                debug_assert_eq!(*signer_address, sender);
                sign_legacy_system_tx(
                    template_legacy.clone(),
                    sender_nonce,
                    self.chain_spec.chain_id,
                    signer_key,
                )
            }
        };

        // Construct normalized execution tx with `gas_limit = SYSTEM_TX_GAS_LIMIT` (`u64::MAX / 2`)
        // and `gas_price = 0` (even if the validator encoded an EIP-1559 0-tip system tx on wire).
        let exec_tx = Transaction::LegacyTransaction(LegacyTransaction {
            nonce: sender_nonce,
            gas_price: U256::zero(),
            gas: SYSTEM_TX_GAS_LIMIT,
            to: template_legacy.to.clone(),
            value: template_legacy.value,
            data: template_legacy.data.clone(),
            ..Default::default()
        });

        let mut env = LEVM::setup_tx_env(
            &exec_tx,
            sender,
            self.header,
            self.evm_cfg,
            self.chain_spec.chain_id,
            VMType::L1,
            self.base_blob_fee,
        )?;
        env.is_bsc_system_tx = true;
        env.prev_randao = Some(bsc_opcode_44_prev_randao(self.header.difficulty));
        env.prohibit_coinbase_execution = false;

        let report =
            LEVM::execute_tx_with_env(&exec_tx, env, self.db, VMType::L1, self.crypto, None)?;
        let succeeded = matches!(report.result, TxResult::Success);

        if !succeeded {
            if is_slash {
                if matches!(self.mode, BscExecutionMode::Mining { .. }) {
                    // Omitted when mining if `slash()` reverted (matching go-bsc `slashSpoiledValidator`).
                    self.db.undo_last_transaction().map_err(EvmError::from)?;
                    return Ok(());
                }
                // In `Import` mode, `go-bsc` omits reverted `slash()` txs from receipts/nonce/gas,
                // so a block that includes a reverting `slash()` tx is invalid.
                return Err(EvmError::Custom(format!(
                    "reverted BSC slash system tx must not be included in block {}",
                    self.header.number
                )));
            } else {
                return Err(EvmError::Custom(format!(
                    "mandatory BSC system tx to {:?} failed at block {}",
                    template_legacy.to, self.header.number
                )));
            }
        }

        *self.cumulative_gas_used = self.cumulative_gas_used.saturating_add(report.gas_used);
        self.receipts.push(Receipt::new(
            actual_tx.tx_type(),
            succeeded,
            *self.cumulative_gas_used,
            report.logs,
        ));
        let actual_tx_hash = actual_tx.hash(self.crypto);
        if matches!(self.mode, BscExecutionMode::Mining { .. }) {
            self.included_txs.push(actual_tx);
        }
        if let Some(col) = self.diff_collector.as_mut() {
            col.record_user_tx_balance_theory(
                sender,
                template_legacy.to.clone(),
                template_legacy.value,
                report.gas_used,
                U256::zero(),
                succeeded,
            );
            col.record_tx(
                self.db,
                actual_tx_hash,
                template_legacy.to,
                !template_legacy.data.is_empty(),
            );
        }
        Ok(())
    }
}

/// Maximum allowed big-endian `prevRandao` override on BSC (`MaxBSCMilliRemainder = 1000` in `go-bsc`).
pub const MAX_BSC_MILLI_REMAINDER: u64 = 1_000;
/// Default `go-bsc` `--rpc.txfeecap` (`1.0` BNB = `10^18` wei).
pub const DEFAULT_RPC_TX_FEE_CAP_WEI: u128 = 1_000_000_000_000_000_000;

/// [`ethrex_blockchain::ChainExtension`] implementation wiring Parlia validation, BSC precompiles,
/// RPC override/fee/mempool rules, and 3-phase system contract execution into `ethrex_blockchain::Blockchain`.
#[derive(Debug, Clone)]
pub struct BscChainExtension {
    executor: Arc<BscBlockExecutor>,
    rpc_tx_fee_cap_wei: Option<U256>,
    allow_unprotected_txs: bool,
    head_notifier: crate::shared::HeadNotifierSlot,
    events: Option<Arc<crate::shared::BscEventHub>>,
    vote_pool: Option<Arc<crate::consensus::parlia::VotePool>>,
}

impl BscChainExtension {
    pub fn new(executor: Arc<BscBlockExecutor>) -> Self {
        Self::with_rpc_policy(
            executor,
            Some(U256::from(DEFAULT_RPC_TX_FEE_CAP_WEI)),
            false,
        )
    }

    pub fn with_rpc_policy(
        executor: Arc<BscBlockExecutor>,
        rpc_tx_fee_cap_wei: Option<U256>,
        allow_unprotected_txs: bool,
    ) -> Self {
        Self::with_rpc_policy_and_notifier(
            executor,
            rpc_tx_fee_cap_wei,
            allow_unprotected_txs,
            crate::shared::HeadNotifierSlot::default(),
        )
    }

    pub fn with_rpc_policy_and_notifier(
        executor: Arc<BscBlockExecutor>,
        rpc_tx_fee_cap_wei: Option<U256>,
        allow_unprotected_txs: bool,
        head_notifier: crate::shared::HeadNotifierSlot,
    ) -> Self {
        Self {
            executor,
            rpc_tx_fee_cap_wei: rpc_tx_fee_cap_wei.filter(|c| !c.is_zero()),
            allow_unprotected_txs,
            head_notifier,
            events: None,
            vote_pool: None,
        }
    }

    pub fn with_event_hub(
        mut self,
        events: Arc<crate::shared::BscEventHub>,
        vote_pool: Arc<crate::consensus::parlia::VotePool>,
    ) -> Self {
        self.events = Some(events);
        self.vote_pool = Some(vote_pool);
        self
    }

    pub fn executor(&self) -> &Arc<BscBlockExecutor> {
        &self.executor
    }
}

fn format_ether_2dp(wei: U256) -> String {
    let one_ether = U256::from(1_000_000_000_000_000_000u64);
    let centi_ether = U256::from(10_000_000_000_000_000u64);
    let whole = wei / one_ether;
    let frac = ((wei % one_ether) + (centi_ether / 2)) / centi_ether;
    if frac >= U256::from(100u64) {
        format!("{}.00", whole + 1)
    } else {
        format!("{whole}.{:02}", frac.low_u64())
    }
}

fn is_eip155_protected(tx: &Transaction) -> bool {
    match tx {
        Transaction::LegacyTransaction(legacy) => {
            let v = legacy.v;
            v != U256::from(27u64) && v != U256::from(28u64) && !v.is_zero() && v != U256::one()
        }
        _ => true,
    }
}

impl ChainExtension for BscChainExtension {
    fn validate_block_pre_execution(
        &self,
        block: &Block,
        parent_header: &BlockHeader,
        _chain_config: &ethrex_common::types::ChainConfig,
    ) -> Result<(), InvalidBlockError> {
        let verifier = self.executor.header_verifier();
        verifier
            .validate_header_fields(&block.header, parent_header, false)
            .map_err(|e| InvalidBlockError::InvalidTransaction(e.to_string()))?;
        verifier
            .validate_block_body_bsc(block)
            .map_err(|e| InvalidBlockError::InvalidTransaction(e.to_string()))?;
        Ok(())
    }

    fn execute_block(
        &self,
        block: &Block,
        parent_header: &BlockHeader,
        db: &mut GeneralizedDatabase,
        crypto: &dyn Crypto,
    ) -> Result<BlockExecutionResult, EvmError> {
        self.executor
            .execute_imported_block(block, parent_header, db, crypto)
    }

    fn skip_standard_requests_hash_validation(&self) -> bool {
        // BEP-675 allows builders/validators on BSC Pascal+ to place custom commitments in
        // `header.requests_hash`; `HeaderVerifier::validate_header_fields` enforces presence/absence.
        true
    }

    fn configure_evm(&self, evm: &mut Evm, store: &Store) {
        let latest_num = store.get_latest_block_number().unwrap_or(0);
        let (ts, ms) = store
            .get_block_header(latest_num)
            .ok()
            .flatten()
            .map(|h| (h.timestamp, calculate_millisecond_timestamp(&h)))
            .unwrap_or((self.executor.chain_spec().genesis.timestamp, 0));
        evm.db.custom_precompiles = Some(Arc::new(BscCustomPrecompiles::for_chain_block_with_store(
            self.executor.chain_spec().clone(),
            store.clone(),
            latest_num,
            ts,
            ms,
        )));
    }

    fn apply_block_overrides(
        &self,
        header: &mut BlockHeader,
        has_time_override: bool,
        explicit_prev_randao: Option<H256>,
    ) -> Result<(), ethrex_blockchain::error::BlockOverrideError> {
        use ethrex_blockchain::error::BlockOverrideError;
        if let Some(randao) = explicit_prev_randao {
            let val = U256::from_big_endian(randao.as_bytes());
            if val >= U256::from(MAX_BSC_MILLI_REMAINDER) {
                return Err(BlockOverrideError::ServerError(format!(
                    "block override \"prevRandao\" on BSC must be less than {MAX_BSC_MILLI_REMAINDER}, got {val}"
                )));
            }
            let remainder = val.low_u64();
            if header
                .timestamp
                .checked_mul(1_000)
                .and_then(|ms| ms.checked_add(remainder))
                .is_none()
            {
                return Err(BlockOverrideError::InvalidBlockTimestamp(format!(
                    "block override milliTimestamp overflow: time={}, remainder={remainder}",
                    header.timestamp
                )));
            }
            let mut mix = [0u8; 32];
            mix[24..32].copy_from_slice(&remainder.to_be_bytes());
            header.prev_randao = H256::from(mix);
            header.hash = Default::default();
        } else if has_time_override {
            if header.timestamp.checked_mul(1_000).is_none() {
                return Err(BlockOverrideError::InvalidBlockTimestamp(format!(
                    "block override milliTimestamp overflow: time={}",
                    header.timestamp
                )));
            }
            // Matches `go-bsc` `BlockOverrides.Apply` / `MakeHeader`: overriding `Time` without
            // `PrevRandao` resets `MixDigest` so `MilliTimestamp = Time * 1000`.
            header.prev_randao = H256::zero();
            header.hash = Default::default();
        }
        Ok(())
    }

    fn is_custom_precompile(&self, address: &Address, header: &BlockHeader) -> Option<bool> {
        if crate::evm::precompiles::cas20::is_cas20_precompile_h160(address) {
            return Some(false);
        }
        use ethrex_vm::CustomPrecompiles;
        BscCustomPrecompiles::for_block(
            self.executor.chain_spec(),
            header.number,
            header.timestamp,
            calculate_millisecond_timestamp(header),
        )
        .is_precompile(address)
    }

    fn calc_next_base_fee(
        &self,
        _parent: &BlockHeader,
        _chain_config: &ethrex_common::types::ChainConfig,
        _gas_ceil: u64,
    ) -> Option<u64> {
        // `go-bsc` `eip1559.CalcBaseFee` always returns `0` when `config.IsInBSC()`.
        Some(0)
    }

    fn calc_next_excess_blob_gas(
        &self,
        parent: &BlockHeader,
        child_timestamp: u64,
        _chain_config: &ethrex_common::types::ChainConfig,
    ) -> Option<u64> {
        crate::consensus::eip4844::next_block_excess_blob_gas_with_mendel(
            self.executor.chain_spec(),
            parent.number,
            parent.timestamp,
            parent.excess_blob_gas,
            parent.blob_gas_used,
            parent.number.saturating_add(1),
            child_timestamp,
        )
    }

    fn default_simulated_difficulty(&self, parent: &BlockHeader) -> Option<U256> {
        Some(if parent.difficulty.is_zero() {
            DIFF_INTURN
        } else {
            parent.difficulty
        })
    }

    fn validate_mempool_transaction(
        &self,
        tx: &Transaction,
        sender: Address,
        head_header: &BlockHeader,
    ) -> Result<(), String> {
        let spec = self.executor.chain_spec();
        let head_num = head_header.number;
        let head_ts = head_header.timestamp;
        match tx {
            Transaction::LegacyTransaction(_) => {}
            Transaction::EIP2930Transaction(_) => {
                if !spec.is_berlin_active_at_block(head_num) {
                    return Err("eip-2930 transaction type is not supported before Berlin".into());
                }
            }
            Transaction::EIP1559Transaction(_) => {
                if !spec.is_london_active_at_block(head_num) {
                    return Err("eip-1559 transaction type is not supported before London".into());
                }
            }
            Transaction::EIP4844Transaction(_) => {
                if !spec.is_cancun_active_at_timestamp(head_num, head_ts) {
                    return Err("blob transaction type is not supported before Cancun".into());
                }
            }
            Transaction::EIP7702Transaction(_) => {
                if !spec.is_pascal_active_at_timestamp(head_num, head_ts) {
                    return Err("eip-7702 transaction type is not supported before Pascal".into());
                }
            }
            _ => return Err("transaction type not supported on BSC".into()),
        }
        let tx_to = match tx.to() {
            TxKind::Call(a) => Some(a),
            TxKind::Create => None,
        };
        if spec.is_nano_active_at_block(head_num)
            && (blacklist::is_blacklisted(&sender)
                || tx_to.is_some_and(|to| blacklist::is_blacklisted(&to)))
        {
            return Err("sender or to in black list".to_string());
        }
        Ok(())
    }

    fn validate_rpc_transaction(&self, tx: &Transaction) -> Result<(), String> {
        if let Some(cap) = self.rpc_tx_fee_cap_wei {
            let fee = tx.gas_fee_cap().saturating_mul(U256::from(tx.gas_limit()));
            if fee > cap {
                return Err(format!(
                    "tx fee ({} ether) exceeds the configured cap ({} ether)",
                    format_ether_2dp(fee),
                    format_ether_2dp(cap)
                ));
            }
        }
        if !self.allow_unprotected_txs && !is_eip155_protected(tx) {
            return Err(
                "only replay-protected (EIP-155) transactions allowed over RPC".to_string(),
            );
        }
        Ok(())
    }

    fn rpc_header_extras(
        &self,
        header: &BlockHeader,
        block_hash: H256,
        store: &Store,
    ) -> (Option<U256>, Option<u64>) {
        let td = Some(resolve_or_backfill_total_difficulty(
            store, header, block_hash,
        ));
        let ms = Some(calculate_millisecond_timestamp(header));
        (td, ms)
    }

    fn simulated_header_extras(
        &self,
        header: &BlockHeader,
        parent_total_difficulty: Option<U256>,
    ) -> (Option<U256>, Option<u64>) {
        // Match `go-bsc` `simBlockResult.MarshalJSON` -> `RPCMarshalBlock`: includes
        // `totalDifficulty` and omits `milliTimestamp`.
        let td = Some(
            parent_total_difficulty
                .unwrap_or_default()
                .saturating_add(header.difficulty),
        );
        (td, None)
    }

    fn new_head_header_extras(&self, _header: &BlockHeader) -> (Option<U256>, Option<u64>) {
        // Match `go-bsc` `types.Header.MarshalJSON()`: omits `totalDifficulty` and `milliTimestamp`.
        (None, None)
    }

    fn required_blob_sidecar_version(&self, _fork: Fork) -> Option<u8> {
        // BSC does not enable EIP-7594 PeerDAS v1 cell proofs even when Osaka EVM opcodes are active.
        Some(0)
    }

    fn sync_safe_and_finalized_numbers(
        &self,
        head_hash: H256,
        pending_canonical: &[(u64, H256)],
        store: &Store,
    ) -> (Option<u64>, Option<u64>) {
        let is_known_canonical = |num: u64, hash: H256| -> bool {
            !hash.is_zero()
                && (pending_canonical
                    .iter()
                    .any(|&(n, h)| n == num && h == hash)
                    || store.get_canonical_block_hash_sync(num).ok().flatten() == Some(hash))
        };
        let genesis_hash = self.executor.chain_spec().genesis_hash();
        let genesis_ok = is_known_canonical(0, genesis_hash);
        let Some(snap) = self
            .executor
            .snapshot_provider()
            .snapshot(head_hash)
            .ok()
            .flatten()
        else {
            let fallback = genesis_ok.then_some(0);
            return (fallback, fallback);
        };
        let resolve_vote = |num: u64, hash: H256| -> Option<u64> {
            if hash.is_zero() {
                genesis_ok.then_some(0)
            } else if is_known_canonical(num, hash) {
                Some(num)
            } else {
                None
            }
        };
        let safe = resolve_vote(snap.vote_data.target_number, snap.vote_data.target_hash);
        let mut finalized = resolve_vote(snap.vote_data.source_number, snap.vote_data.source_hash);
        if let (Some(f), Some(s)) = (finalized, safe)
            && f > s
        {
            finalized = Some(s);
        }
        (safe, finalized)
    }

    fn on_canonical_head_advanced(&self, version: u64, head: &BlockHeader) {
        if self.executor.store.is_snap_sync_active()
            || !self
                .executor
                .store
                .has_state_root_memoized(head.state_root)
                .unwrap_or(false)
        {
            return;
        }
        self.head_notifier.notify_versioned(version, head.clone());
        if let (Some(events), Some(vote_pool)) = (&self.events, &self.vote_pool) {
            events.on_canonical_head_committed(
                &self.executor.store,
                self.executor.snapshot_provider().as_ref(),
                vote_pool,
                head,
            );
        }
    }
}

#[allow(dead_code)]
fn _keep_imports_used() {
    let _ = Address::from_str("0x0000000000000000000000000000000000000000");
    let _ = ETH_EIP2935_SYSTEM_ADDRESS;
    let _ = Snapshot::default();
    let _ = EIP1559Transaction::default();
    let _ = NativeCrypto;
    let mut b = Vec::new();
    0u8.encode(&mut b);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chainspec::bsc_mainnet;

    #[test]
    fn test_mainnet_block_141961270_deposit_system_tx_matches_template() {
        let spec = Arc::new(bsc_mainnet());
        let sys = SystemContract::new(spec.clone());
        let validator = Address::from_str("0x7e1fdf03eb3ac35bf0256694d7fbe6b6d7b3e0c8").unwrap();
        let reward = U256::from(0xce215c9ba9e7fu64);

        let Transaction::LegacyTransaction(mut tmpl) =
            sys.distribute_to_validator(validator, reward)
        else {
            panic!("expected legacy system tx template");
        };
        tmpl.nonce = 0x42d295;
        tmpl.gas = SYSTEM_TX_GAS_LIMIT;
        tmpl.gas_price = U256::zero();
        assert_eq!(SYSTEM_TX_GAS_LIMIT, 0x7fff_ffff_ffff_ffff);

        // Exact deposit system tx[119] from BSC Mainnet block #141,961,270.
        let onchain_tx = Transaction::LegacyTransaction(LegacyTransaction {
            nonce: 0x42d295,
            gas_price: U256::zero(),
            gas: 0x7fff_ffff_ffff_ffff,
            to: TxKind::Call(
                Address::from_str("0x0000000000000000000000000000000000001000").unwrap(),
            ),
            value: reward,
            data: Bytes::from(
                hex::decode(
                    "f340fa010000000000000000000000007e1fdf03eb3ac35bf0256694d7fbe6b6d7b3e0c8",
                )
                .unwrap(),
            ),
            v: U256::from(0x94u64),
            r: U256::from_str("0xc60ea382e1ce7a0e4d46645aff459a680b42be40a1e197d00a293923601a03d")
                .unwrap(),
            s: U256::from_str("0x7d50e1d9cce378fb00db09abfbf1509e1ceef89ec2f977fd68ca00a535618f9f")
                .unwrap(),
            ..Default::default()
        });

        let recovered = onchain_tx.sender(&NativeCrypto).unwrap();
        assert_eq!(recovered, validator);
        assert!(is_system_transaction(&onchain_tx, recovered, validator));

        let expected_hash =
            system_tx_signing_hash(&Transaction::LegacyTransaction(tmpl), spec.chain_id);
        let actual_hash = system_tx_signing_hash(&onchain_tx, spec.chain_id);
        assert_eq!(expected_hash, actual_hash);
    }
}
