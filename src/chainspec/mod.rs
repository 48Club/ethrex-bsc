//! BNB Smart Chain specifications, genesis header construction, and EIP-2124 `ForkId` alignment.

use std::collections::BTreeMap;

use bytes::Bytes;
use ethereum_types::{Address, Bloom, H256, U256};
use ethrex_common::types::{
    Block, BlockBody, BlockHeader, ForkBlobSchedule, ForkId, Genesis, GenesisAccount,
    compute_receipts_root, compute_transactions_root, compute_withdrawals_root,
};

/// `keccak256(rlp([]))` — standard empty ommers hash.
pub const EMPTY_OMMERS_HASH: H256 = H256([
    0x1d, 0xcc, 0x4d, 0xe8, 0xde, 0xc7, 0x5d, 0x7a, 0xab, 0x85, 0xb5, 0x67, 0xb6, 0xcc, 0xd4, 0x1a,
    0xd3, 0x12, 0x45, 0x1b, 0x94, 0x8a, 0x74, 0x13, 0xf0, 0xa1, 0x42, 0xfd, 0x40, 0xd4, 0x93, 0x47,
]);

/// `sha256(b"")` — EIP-7685 empty execution requests hash.
pub const EMPTY_REQUESTS_HASH: H256 = H256([
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
]);
use ethrex_crypto::NativeCrypto;
use ethrex_p2p::types::Node;
use ethrex_storage::{Store, error::StoreError};

use crate::hardforks::{
    BscHardfork, BscHardforks, ChainHardforks, EthereumHardfork, ForkCondition,
};

pub mod bootnodes;
pub mod bsc;
pub mod bsc_chapel;
pub mod bsc_rialto;
pub mod parser;

pub use bsc::bsc_mainnet;
pub use bsc_chapel::bsc_testnet;
pub use bsc_rialto::bsc_qanet;

/// Parlia consensus configuration from `genesis.config.parlia`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParliaParams {
    /// Initial block period in seconds (3s prior to Lorentz).
    pub period: u64,
    /// Initial epoch length in blocks (200 prior to Maxwell).
    pub epoch: u64,
}

impl Default for ParliaParams {
    fn default() -> Self {
        Self { period: 3, epoch: 200 }
    }
}

/// Complete BNB Smart Chain specification wrapping an `ethrex` [`Genesis`] and BSC [`ChainHardforks`].
#[derive(Debug, Clone)]
pub struct BscChainSpec {
    pub chain_id: u64,
    pub genesis: Genesis,
    pub hardforks: ChainHardforks,
    pub parlia: ParliaParams,
    genesis_header: BlockHeader,
    genesis_hash: H256,
}

impl PartialEq for BscChainSpec {
    fn eq(&self, other: &Self) -> bool {
        self.chain_id == other.chain_id
            && self.genesis_hash == other.genesis_hash
            && self.hardforks == other.hardforks
            && self.parlia == other.parlia
    }
}

impl BscChainSpec {
    /// Builds a [`BscChainSpec`] from a raw `go-bsc` / `reth-bsc` genesis JSON string and
    /// [`ChainHardforks`] schedule, synchronizing `ethrex`'s `ChainConfig` fields and computing
    /// the exact BSC genesis header & hash.
    pub fn from_raw_genesis_and_hardforks(
        genesis_json: &str,
        hardforks: ChainHardforks,
        parlia: ParliaParams,
    ) -> eyre::Result<Self> {
        let mut raw_val: serde_json::Value = serde_json::from_str(genesis_json)
            .map_err(|e| eyre::eyre!("parse BSC genesis JSON: {e}"))?;
        if let Some(root_obj) = raw_val.as_object_mut() {
            root_obj.entry("coinbase").or_insert_with(|| {
                serde_json::Value::String("0x0000000000000000000000000000000000000000".into())
            });
            root_obj
                .entry("nonce")
                .or_insert_with(|| serde_json::Value::String("0x0".into()));
            root_obj
                .entry("timestamp")
                .or_insert_with(|| serde_json::Value::String("0x0".into()));
            root_obj
                .entry("extraData")
                .or_insert_with(|| serde_json::Value::String("0x".into()));
            root_obj
                .entry("difficulty")
                .or_insert_with(|| serde_json::Value::String("0x1".into()));
            if !root_obj.contains_key("mixhash") && !root_obj.contains_key("mixHash") {
                root_obj.insert(
                    "mixHash".into(),
                    serde_json::Value::String(
                        "0x0000000000000000000000000000000000000000000000000000000000000000".into(),
                    ),
                );
            }
            root_obj
                .entry("alloc")
                .or_insert_with(|| serde_json::Value::Object(Default::default()));
            if let Some(config_obj) = root_obj
                .get_mut("config")
                .and_then(|c| c.as_object_mut())
            {
                config_obj
                    .entry("depositContractAddress")
                    .or_insert_with(|| {
                        serde_json::Value::String(
                            "0x0000000000000000000000000000000000000000".to_string(),
                        )
                    });
            }
        }
        let mut genesis: Genesis = serde_json::from_value(raw_val)
            .map_err(|e| eyre::eyre!("deserialize BSC genesis JSON: {e}"))?;

        Self::sync_ethrex_chain_config(&mut genesis, &hardforks);
        let chain_id = genesis.config.chain_id;
        let genesis_header = Self::make_bsc_genesis_header(&genesis, &hardforks);
        let genesis_hash = genesis_header.hash();

        Ok(Self {
            chain_id,
            genesis,
            hardforks,
            parlia,
            genesis_header,
            genesis_hash,
        })
    }

    /// Synchronizes `ethrex_common::types::ChainConfig` with `hardforks` so `LEVM` and `ethrex`
    /// storage/mempool apply the exact BSC EVM fork rules and Cancun blob schedule.
    fn sync_ethrex_chain_config(genesis: &mut Genesis, hardforks: &ChainHardforks) {
        let cfg = &mut genesis.config;
        // BSC is PoSA, never post-Merge PoS via TTD.
        cfg.terminal_total_difficulty = None;
        cfg.terminal_total_difficulty_passed = false;
        cfg.deposit_contract_address = Address::zero();

        cfg.homestead_block = hardforks.eth_fork(EthereumHardfork::Homestead).as_block();
        cfg.eip150_block = hardforks.eth_fork(EthereumHardfork::Tangerine).as_block();
        cfg.eip155_block = cfg.eip155_block.or(Some(0));
        cfg.eip158_block = hardforks.eth_fork(EthereumHardfork::SpuriousDragon).as_block();
        cfg.byzantium_block = hardforks.eth_fork(EthereumHardfork::Byzantium).as_block();
        cfg.constantinople_block = hardforks.eth_fork(EthereumHardfork::Constantinople).as_block();
        cfg.petersburg_block = hardforks.eth_fork(EthereumHardfork::Petersburg).as_block();
        cfg.istanbul_block = hardforks.eth_fork(EthereumHardfork::Istanbul).as_block();
        cfg.muir_glacier_block = hardforks.eth_fork(EthereumHardfork::MuirGlacier).as_block();
        cfg.berlin_block = hardforks.eth_fork(EthereumHardfork::Berlin).as_block();
        cfg.london_block = hardforks.eth_fork(EthereumHardfork::London).as_block();

        cfg.shanghai_time = hardforks
            .eth_fork(EthereumHardfork::Shanghai)
            .as_timestamp()
            .or_else(|| hardforks.fork(BscHardfork::Kepler).as_timestamp());
        cfg.cancun_time = hardforks
            .fork(BscHardfork::Cancun)
            .as_timestamp()
            .or_else(|| hardforks.eth_fork(EthereumHardfork::Cancun).as_timestamp());
        cfg.prague_time = hardforks
            .fork(BscHardfork::Pascal)
            .as_timestamp()
            .or_else(|| hardforks.eth_fork(EthereumHardfork::Prague).as_timestamp());
        cfg.osaka_time = hardforks.fork(BscHardfork::Osaka).as_timestamp();

        // BSC keeps Cancun's blob parameters `{ target: 3, max: 6, update_fraction: 3_338_477 }`
        // unchanged across Prague and Osaka (no EIP-7691 / BPO increases).
        let bsc_blob_params = ForkBlobSchedule {
            base_fee_update_fraction: 3_338_477,
            target: 3,
            max: 6,
        };
        cfg.blob_schedule.cancun = bsc_blob_params;
        cfg.blob_schedule.prague = bsc_blob_params;
        cfg.blob_schedule.osaka = bsc_blob_params;

        // On BSC, baseFeePerGas is ALWAYS 0 when London is active (never 1 Gwei INITIAL_BASE_FEE).
        if cfg.is_london_activated(0) && genesis.base_fee_per_gas.is_none() {
            genesis.base_fee_per_gas = Some(0);
        }
    }

    /// Constructs the exact BSC genesis [`BlockHeader`] matching `go-bsc` and `reth-bsc`
    /// (`withdrawals_root` from Cancun+, `parent_beacon_block_root` from Bohr+, `base_fee = 0`
    /// from London+).
    pub fn make_bsc_genesis_header(genesis: &Genesis, hardforks: &ChainHardforks) -> BlockHeader {
        let london_active = hardforks
            .eth_fork(EthereumHardfork::London)
            .active_at_block(0);
        let cancun_active = london_active
            && (hardforks
                .fork(BscHardfork::Cancun)
                .active_at_timestamp(genesis.timestamp)
                || hardforks
                    .eth_fork(EthereumHardfork::Cancun)
                    .active_at_timestamp(genesis.timestamp));
        let bohr_active = london_active
            && hardforks
                .fork(BscHardfork::Bohr)
                .active_at_timestamp(genesis.timestamp);
        let prague_active = london_active
            && (hardforks
                .fork(BscHardfork::Pascal)
                .active_at_timestamp(genesis.timestamp)
                || hardforks
                    .eth_fork(EthereumHardfork::Prague)
                    .active_at_timestamp(genesis.timestamp));

        let base_fee_per_gas = if london_active {
            Some(genesis.base_fee_per_gas.unwrap_or(0))
        } else {
            genesis.base_fee_per_gas
        };
        let withdrawals_root =
            cancun_active.then(|| compute_withdrawals_root(&[], &NativeCrypto));
        let (blob_gas_used, excess_blob_gas) = if cancun_active {
            (
                Some(genesis.blob_gas_used.unwrap_or(0)),
                Some(genesis.excess_blob_gas.unwrap_or(0)),
            )
        } else {
            (None, None)
        };
        let parent_beacon_block_root = bohr_active.then_some(H256::zero());
        let requests_hash =
            prague_active.then(|| genesis.requests_hash.unwrap_or(EMPTY_REQUESTS_HASH));

        BlockHeader {
            parent_hash: H256::zero(),
            ommers_hash: EMPTY_OMMERS_HASH,
            coinbase: genesis.coinbase,
            state_root: genesis.compute_state_root(),
            transactions_root: compute_transactions_root(&[], &NativeCrypto),
            receipts_root: compute_receipts_root(&[], &NativeCrypto),
            logs_bloom: Bloom::zero(),
            difficulty: genesis.difficulty,
            number: 0,
            gas_limit: genesis.gas_limit,
            gas_used: 0,
            timestamp: genesis.timestamp,
            extra_data: genesis.extra_data.clone(),
            prev_randao: genesis.mix_hash,
            nonce: genesis.nonce,
            base_fee_per_gas,
            withdrawals_root,
            blob_gas_used,
            excess_blob_gas,
            parent_beacon_block_root,
            requests_hash,
            block_access_list_hash: None,
            slot_number: None,
            ..Default::default()
        }
    }

    pub fn genesis_header(&self) -> &BlockHeader {
        &self.genesis_header
    }

    pub fn genesis_hash(&self) -> H256 {
        self.genesis_hash
    }

    pub fn genesis_block(&self) -> Block {
        Block::new(
            self.genesis_header.clone(),
            BlockBody {
                transactions: vec![],
                ommers: vec![],
                withdrawals: self.genesis_header.withdrawals_root.map(|_| vec![]),
            },
        )
    }

    /// Returns active blob parameters at `(block_number, timestamp)`.
    /// BSC keeps Cancun's `{ target: 3, max: 6, base_fee_update_fraction: 3_338_477 }` across Prague+.
    pub fn blob_params_at(&self, block_number: u64, timestamp: u64) -> Option<ForkBlobSchedule> {
        self.is_cancun_active_at_timestamp(block_number, timestamp)
            .then_some(self.genesis.config.blob_schedule.cancun)
    }

    /// Returns `(block_number_forks, timestamp_forks)` for EIP-2124 `ForkId`.
    pub fn fork_schedules(&self) -> (Vec<u64>, Vec<u64>) {
        self.hardforks.fork_schedules(self.genesis.timestamp)
    }

    /// Computes EIP-2124 [`ForkId`] at `(head_block_number, head_timestamp)`.
    pub fn fork_id_at(&self, head_block_number: u64, head_timestamp: u64) -> ForkId {
        let (block_forks, timestamp_forks) = self.fork_schedules();
        ForkId::new_with_forks(
            self.genesis_hash,
            block_forks,
            timestamp_forks,
            head_timestamp,
            head_block_number,
        )
    }

    /// Default bootnodes for known BSC public networks.
    pub fn bootnodes(&self) -> Vec<Node> {
        match self.chain_id {
            bsc::BSC_MAINNET_CHAIN_ID => bootnodes::bsc_mainnet_nodes(),
            bsc_chapel::BSC_CHAPEL_CHAIN_ID => bootnodes::bsc_testnet_nodes(),
            bsc_rialto::RIALTO_CHAIN_ID => bootnodes::bsc_qanet_nodes(),
            _ => Vec::new(),
        }
    }

    /// Initializes an `ethrex` [`Store`] with the exact BSC genesis block, full `ChainConfig`,
    /// genesis total difficulty, and custom BSC `ForkId` schedules.
    pub async fn init_store(&self, store: &mut Store) -> Result<(), StoreError> {
        let (block_forks, timestamp_forks) = self.fork_schedules();
        store.set_custom_fork_schedules(block_forks, timestamp_forks);

        // Prepare a genesis snapshot whose `Genesis::get_block_header()` in ethrex-common
        // produces the exact same optional header fields as BSC's genesis header rules,
        // then restore the full runtime `ChainConfig` immediately afterward.
        let mut block0_genesis = self.genesis.clone();
        if self.genesis_header.withdrawals_root.is_some()
            && block0_genesis.config.shanghai_time.is_none()
        {
            block0_genesis.config.shanghai_time = Some(0);
        }
        if self.genesis_header.withdrawals_root.is_none() {
            block0_genesis.config.shanghai_time = None;
        }
        if self.genesis_header.parent_beacon_block_root.is_none()
            && self.genesis_header.excess_blob_gas.is_none()
        {
            block0_genesis.config.cancun_time = None;
        }
        if self.genesis_header.requests_hash.is_none() {
            block0_genesis.config.prague_time = None;
        }
        store.add_initial_state(block0_genesis.clone()).await?;
        if block0_genesis.get_block().header.hash() != self.genesis_hash {
            // Preserve exact BSC genesis header (e.g. Cancun active at genesis without Bohr
            // `parent_beacon_block_root`) when `ethrex-common`'s `Genesis::get_block_header`
            // derives a slightly different header layout.
            store.add_block_headers(vec![self.genesis_header.clone()]).await?;
            store
                .forkchoice_update(Vec::new(), 0, self.genesis_hash, Some(0), Some(0))
                .await?;
        }
        store.set_chain_config(&self.genesis.config).await?;
        store.set_block_total_difficulty(self.genesis_hash, self.genesis_header.difficulty)?;
        if store.get_latest_block_number()? == 0
            && (store.get_safe_block_number().await?.is_none()
                || store.get_finalized_block_number().await?.is_none())
        {
            store
                .forkchoice_update(Vec::new(), 0, self.genesis_hash, Some(0), Some(0))
                .await?;
        }
        Ok(())
    }

    /// Builds a local devnet chain spec (`turn_length = 1`) for `--chain dev` / E2E tests.
    pub fn local_devnet(
        chain_id: u64,
        validators: &[Address],
        funded_accounts: BTreeMap<Address, U256>,
        period: u64,
        epoch: u64,
    ) -> Self {
        Self::local_devnet_with_turn_length(
            chain_id,
            validators,
            funded_accounts,
            period,
            epoch,
            1,
        )
    }

    /// Builds a local devnet chain spec with a configurable Parlia `turn_length`.
    pub fn local_devnet_with_turn_length(
        chain_id: u64,
        validators: &[Address],
        funded_accounts: BTreeMap<Address, U256>,
        period: u64,
        epoch: u64,
        turn_length: u8,
    ) -> Self {
        assert!(!validators.is_empty(), "at least one validator required");
        assert!(
            turn_length == 1 || (3..=64).contains(&turn_length),
            "Parlia turn_length must be 1 or in 3..=64"
        );
        let mut sorted_validators = validators.to_vec();
        sorted_validators.sort();

        let mut extra = vec![0u8; 32];
        // Luban+ & Bohr+ genesis extraData: 32B vanity + 1B count + N * (20B addr + 48B BLS key) + 1B turn_length + 65B seal.
        extra.push(sorted_validators.len() as u8);
        for v in &sorted_validators {
            extra.extend_from_slice(v.as_bytes());
            extra.extend_from_slice(&[0u8; 48]);
        }
        extra.push(turn_length);
        extra.extend_from_slice(&[0u8; 65]);

        let mut alloc = BTreeMap::new();
        // Pre-deploy devnet system contract stubs so Block 1 genesis `init()`, fee `deposit()`,
        // epoch `getMiningValidators()` / `getTurnLength()`, and Jenner `0x2007` `getPaymentLaneRatio()`
        // execute cleanly out of the box.
        alloc.insert(
            crate::system_contracts::VALIDATOR_CONTRACT,
            GenesisAccount {
                code: build_devnet_validator_contract_bytecode(&sorted_validators, turn_length),
                storage: BTreeMap::new(),
                balance: U256::zero(),
                nonce: 1,
            },
        );
        for sys_addr in [
            crate::system_contracts::SLASH_CONTRACT,
            crate::system_contracts::SYSTEM_REWARD_CONTRACT,
            crate::system_contracts::LIGHT_CLIENT_CONTRACT,
            crate::system_contracts::TOKEN_HUB_CONTRACT,
            crate::system_contracts::RELAYER_INCENTIVIZE_CONTRACT,
            crate::system_contracts::RELAYER_HUB_CONTRACT,
            crate::system_contracts::GOV_HUB_CONTRACT,
            crate::system_contracts::TOKEN_MANAGER_CONTRACT,
            crate::system_contracts::CROSS_CHAIN_CONTRACT,
            crate::system_contracts::STAKING_CONTRACT,
            crate::system_contracts::STAKE_HUB_CONTRACT,
            crate::system_contracts::STAKE_CREDIT_CONTRACT,
            crate::system_contracts::GOVERNOR_CONTRACT,
            crate::system_contracts::GOV_TOKEN_CONTRACT,
            crate::system_contracts::TIMELOCK_CONTRACT,
            crate::system_contracts::TOKEN_RECOVER_PORTAL_CONTRACT,
        ] {
            alloc.insert(
                sys_addr,
                GenesisAccount {
                    code: Bytes::from_static(&[0x00]), // STOP
                    storage: BTreeMap::new(),
                    balance: U256::zero(),
                    nonce: 1,
                },
            );
        }
        // PaymentLaneConfig (0x2007):
        // - `getPaymentLaneRatio()` (calldatasize == 4) -> `uint256(0)` (32 bytes)
        // - `getPaymentContracts(uint256,uint256)` (calldatasize == 68) -> `([], 0)` (96 bytes: offset 0x40, total 0, len 0)
        alloc.insert(
            crate::system_contracts::PAYMENT_LANE_CONTRACT,
            GenesisAccount {
                code: Bytes::from_static(&[
                    0x36, 0x60, 0x04, 0x14, 0x60, 0x0f, 0x57, 0x60, 0x40, 0x5f, 0x52, 0x60, 0x60,
                    0x5f, 0xf3, 0x5b, 0x60, 0x20, 0x5f, 0xf3,
                ]),
                storage: BTreeMap::new(),
                balance: U256::zero(),
                nonce: 1,
            },
        );

        // EIP-2935 HistoryStorageAddress (`0x0000F90827F1C53a10cb7A02335B175320002935`), active from genesis (Pascal at Timestamp 0).
        alloc.insert(
            ethrex_vm::system_contracts::HISTORY_STORAGE_ADDRESS.address,
            GenesisAccount {
                code: Bytes::from(
                    hex::decode("3373fffffffffffffffffffffffffffffffffffffffe14604657602036036042575f35600143038111604257611fff81430311604257611fff9006545f5260205ff35b5f5ffd5b5f35611fff60014303065500")
                        .expect("valid EIP-2935 bytecode"),
                ),
                storage: BTreeMap::new(),
                balance: U256::zero(),
                nonce: 1,
            },
        );

        for (addr, balance) in funded_accounts {
            alloc.insert(
                addr,
                GenesisAccount {
                    code: Bytes::new(),
                    storage: BTreeMap::new(),
                    balance,
                    nonce: 0,
                },
            );
        }

        let hardforks = ChainHardforks::new(
            vec![
                (EthereumHardfork::Frontier, ForkCondition::Block(0)),
                (EthereumHardfork::Homestead, ForkCondition::Block(0)),
                (EthereumHardfork::Tangerine, ForkCondition::Block(0)),
                (EthereumHardfork::SpuriousDragon, ForkCondition::Block(0)),
                (EthereumHardfork::Byzantium, ForkCondition::Block(0)),
                (EthereumHardfork::Constantinople, ForkCondition::Block(0)),
                (EthereumHardfork::Petersburg, ForkCondition::Block(0)),
                (EthereumHardfork::Istanbul, ForkCondition::Block(0)),
                (EthereumHardfork::MuirGlacier, ForkCondition::Block(0)),
                (EthereumHardfork::Berlin, ForkCondition::Block(0)),
                (EthereumHardfork::London, ForkCondition::Block(0)),
                (EthereumHardfork::Shanghai, ForkCondition::Timestamp(0)),
                (EthereumHardfork::Cancun, ForkCondition::Timestamp(0)),
                (EthereumHardfork::Prague, ForkCondition::Timestamp(0)),
                (EthereumHardfork::Osaka, ForkCondition::Timestamp(0)),
            ],
            vec![
                (BscHardfork::Ramanujan, ForkCondition::Block(0)),
                (BscHardfork::Niels, ForkCondition::Block(0)),
                (BscHardfork::MirrorSync, ForkCondition::Block(0)),
                (BscHardfork::Bruno, ForkCondition::Block(0)),
                (BscHardfork::Euler, ForkCondition::Block(0)),
                (BscHardfork::Nano, ForkCondition::Block(0)),
                (BscHardfork::Moran, ForkCondition::Block(0)),
                (BscHardfork::Gibbs, ForkCondition::Block(0)),
                (BscHardfork::Planck, ForkCondition::Block(0)),
                (BscHardfork::Luban, ForkCondition::Block(0)),
                (BscHardfork::Plato, ForkCondition::Block(0)),
                (BscHardfork::Hertz, ForkCondition::Block(0)),
                (BscHardfork::HertzFix, ForkCondition::Block(0)),
                (BscHardfork::Kepler, ForkCondition::Timestamp(0)),
                (BscHardfork::Feynman, ForkCondition::Timestamp(0)),
                (BscHardfork::FeynmanFix, ForkCondition::Timestamp(0)),
                (BscHardfork::Cancun, ForkCondition::Timestamp(0)),
                (BscHardfork::Haber, ForkCondition::Timestamp(0)),
                (BscHardfork::Tycho, ForkCondition::Timestamp(0)),
                (BscHardfork::HaberFix, ForkCondition::Timestamp(0)),
                (BscHardfork::Bohr, ForkCondition::Timestamp(0)),
                (BscHardfork::Pascal, ForkCondition::Timestamp(0)),
                (BscHardfork::Lorentz, ForkCondition::Timestamp(0)),
                (BscHardfork::Maxwell, ForkCondition::Timestamp(0)),
                (BscHardfork::Fermi, ForkCondition::Timestamp(0)),
                (BscHardfork::Osaka, ForkCondition::Timestamp(0)),
                (BscHardfork::Mendel, ForkCondition::Timestamp(0)),
                (BscHardfork::Pasteur, ForkCondition::Timestamp(0)),
                (BscHardfork::Jenner, ForkCondition::Timestamp(0)),
                (BscHardfork::Hooke, ForkCondition::Timestamp(1)),
            ],
        );

        let mut genesis = Genesis {
            config: Default::default(),
            coinbase: Address::zero(),
            difficulty: U256::one(),
            extra_data: Bytes::from(extra),
            gas_limit: 140_000_000,
            nonce: 0,
            mix_hash: H256::zero(),
            timestamp: 1_700_000_000,
            alloc,
            base_fee_per_gas: Some(0),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            requests_hash: Some(EMPTY_REQUESTS_HASH),
            block_access_list_hash: None,
            slot_number: None,
        };
        genesis.config.chain_id = chain_id;
        Self::sync_ethrex_chain_config(&mut genesis, &hardforks);
        let genesis_header = Self::make_bsc_genesis_header(&genesis, &hardforks);
        let genesis_hash = genesis_header.hash();

        Self {
            chain_id,
            genesis,
            hardforks,
            parlia: ParliaParams { period, epoch },
            genesis_header,
            genesis_hash,
        }
    }

    /// Deterministic single-validator devnet using Anvil/Hardhat account #0.
    pub fn devnet_default() -> Self {
        // Hardhat/Anvil account #0: 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266
        let dev_validator: Address = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
            .parse()
            .expect("valid dev validator address");
        let mut funded = BTreeMap::new();
        funded.insert(
            dev_validator,
            U256::from(10_000_000u64) * U256::exp10(18),
        );
        Self::local_devnet(714, &[dev_validator], funded, 1, 200)
    }
}

/// Builds a minimal self-contained EVM runtime bytecode for devnet `0x1000` (`BSCValidatorSet`)
/// answering `getTurnLength() -> uint256(turn_length)` and `getMiningValidators() -> (address[], bytes[])`,
/// while accepting `init()`, `deposit(address)`, `distributeFinalityReward()`, and
/// `updateValidatorSetV2()` cleanly (`STOP`).
fn build_devnet_validator_contract_bytecode(
    sorted_validators: &[Address],
    turn_length: u8,
) -> Bytes {
    use alloy_dyn_abi::DynSolValue;
    use alloy_primitives::Address as AlloyAddress;
    use sha3::{Digest, Keccak256};

    let tl_sel = Keccak256::digest(b"getTurnLength()");
    let mv_sel = Keccak256::digest(b"getMiningValidators()");

    let addrs_val = DynSolValue::Array(
        sorted_validators
            .iter()
            .map(|a| DynSolValue::Address(AlloyAddress::from_slice(a.as_bytes())))
            .collect(),
    );
    let votes_val = DynSolValue::Array(
        sorted_validators
            .iter()
            .map(|_| DynSolValue::Bytes(vec![0u8; 48]))
            .collect(),
    );
    let abi_blob = DynSolValue::Tuple(vec![addrs_val, votes_val]).abi_encode_params();
    let blob_len = abi_blob.len() as u16;
    let [len_hi, len_lo] = blob_len.to_be_bytes();

    let mut code = vec![
        0x5f, // 00: PUSH0
        0x35, // 01: CALLDATALOAD
        0x60, 0xe0, // 02..03: PUSH1 224
        0x1c, // 04: SHR -> [sel]
        0x80, // 05: DUP1 -> [sel, sel]
        0x63, tl_sel[0], tl_sel[1], tl_sel[2], tl_sel[3], // 06..0a: PUSH4 getTurnLength
        0x14, // 0b: EQ
        0x60, 0x19, // 0c..0d: PUSH1 0x19
        0x57, // 0e: JUMPI
        0x63, mv_sel[0], mv_sel[1], mv_sel[2], mv_sel[3], // 0f..13: PUSH4 getMiningValidators
        0x14, // 14: EQ
        0x60, 0x23, // 15..16: PUSH1 0x23
        0x57, // 17: JUMPI
        0x00, // 18: STOP
        // 0x19: getTurnLength() -> return uint256(turn_length)
        0x5b, // 19: JUMPDEST
        0x50, // 1a: POP
        0x60, turn_length, // 1b..1c: PUSH1 turn_length
        0x5f, // 1d: PUSH0
        0x52, // 1e: MSTORE
        0x60, 0x20, // 1f..20: PUSH1 32
        0x5f, // 21: PUSH0
        0xf3, // 22: RETURN
        // 0x23: getMiningValidators() -> CODECOPY + RETURN abi_blob at offset 0x30
        0x5b, // 23: JUMPDEST
        0x61, len_hi, len_lo, // 24..26: PUSH2 blob_len
        0x60, 0x30, // 27..28: PUSH1 0x30
        0x5f, // 29: PUSH0
        0x39, // 2a: CODECOPY
        0x61, len_hi, len_lo, // 2b..2d: PUSH2 blob_len
        0x5f, // 2e: PUSH0
        0xf3, // 2f: RETURN
    ];
    debug_assert_eq!(code.len(), 0x30);
    code.extend_from_slice(&abi_blob);
    Bytes::from(code)
}

pub fn bsc_local() -> BscChainSpec {
    let mut spec = BscChainSpec::from_raw_genesis_and_hardforks(
        include_str!("genesis_local.json"),
        BscHardfork::bsc_local(),
        ParliaParams { period: 3, epoch: 200 },
    )
    .expect("valid BSC Local genesis_local.json");
    // Match `reth-bsc`'s `Chain::from_named(NamedChain::BinanceSmartChain)` on `bsc_local()`.
    spec.chain_id = bsc::BSC_MAINNET_CHAIN_ID;
    spec.genesis.config.chain_id = bsc::BSC_MAINNET_CHAIN_ID;
    spec
}

impl BscHardforks for BscChainSpec {
    fn ethereum_fork_activation(&self, fork: EthereumHardfork) -> ForkCondition {
        self.hardforks.eth_fork(fork)
    }

    fn bsc_fork_activation(&self, fork: BscHardfork) -> ForkCondition {
        self.hardforks.fork(fork)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethrex_common::H32;
    use ethrex_storage::EngineType;

    #[test]
    fn test_blob_params_at_timestamp_unchanged_after_prague() {
        let spec = bsc_testnet();
        let post_london_block = 40_000_000;

        // Before Cancun on Chapel (1713330442)
        assert!(spec.blob_params_at(post_london_block, 1_713_330_441).is_none());

        // At Cancun
        let cancun = spec.blob_params_at(post_london_block, 1_713_330_442).unwrap();
        assert_eq!(cancun.target, 3);
        assert_eq!(cancun.max, 6);

        // After Prague (1740452880) and Osaka (1774319400): still 3 / 6
        let prague = spec.blob_params_at(post_london_block, 1_740_452_880).unwrap();
        assert_eq!(prague.target, 3);
        assert_eq!(prague.max, 6);
        let osaka = spec.blob_params_at(post_london_block, 1_774_319_401).unwrap();
        assert_eq!(osaka.target, 3);
        assert_eq!(osaka.max, 6);
    }

    #[test]
    fn test_bsc_local_fork_id_matches_reth_bsc() {
        let spec = bsc_local();
        let fid = spec.fork_id_at(0, 1_751_250_600);
        assert_eq!(fid.fork_hash, H32::from_slice(&hex::decode("e4d5334c").unwrap()));
        assert_eq!(fid.fork_next, 0);
    }

    #[tokio::test]
    async fn test_init_store_preserves_exact_genesis_hash_and_fork_id() {
        for spec in [bsc_mainnet(), bsc_testnet(), bsc_qanet()] {
            let mut store = Store::new("", EngineType::InMemory).expect("in-memory store");
            spec.init_store(&mut store).await.expect("init store");

            let stored_genesis = store.get_block_header(0).expect("read header 0").unwrap();
            assert_eq!(stored_genesis.hash(), spec.genesis_hash());
            assert_eq!(
                store.get_block_total_difficulty(spec.genesis_hash()).unwrap(),
                Some(spec.genesis_header().difficulty)
            );
            assert_eq!(
                store.get_fork_id().await.unwrap(),
                spec.fork_id_at(0, spec.genesis.timestamp)
            );
        }
    }
}
