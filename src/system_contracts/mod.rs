//! BNB Smart Chain built-in system contracts, ABI codecs, system transaction templates,
//! and hardfork bytecode upgrades (Ramanujan through Jenner).

#![allow(missing_docs)]

use std::{collections::HashMap, sync::Arc};

use abi::{SLASH_INDICATOR_ABI, STAKE_HUB_ABI, VALIDATOR_SET_ABI, VALIDATOR_SET_ABI_BEFORE_LUBAN};
use alloy_dyn_abi::{DynSolValue, FunctionExt, JsonAbiExt};
use alloy_json_abi::JsonAbi;
use alloy_primitives::{Address as AlloyAddress, FixedBytes, U256 as AlloyU256};
use bytes::Bytes;
use ethereum_types::{Address, H160, U256};
use ethrex_common::types::{LegacyTransaction, Transaction, TxKind};
use lazy_static::lazy_static;
use thiserror::Error;
use tracing::{info, trace};

use crate::{
    chainspec::{
        BscChainSpec,
        bsc::{BSC_MAINNET_CHAIN_ID, bsc_mainnet},
        bsc_chapel::{BSC_CHAPEL_CHAIN_ID, bsc_testnet},
        bsc_rialto::{RIALTO_CHAIN_ID, bsc_qanet},
    },
    consensus::parlia::VoteAddress,
    hardforks::{BscHardfork, BscHardforks},
};

mod abi;
mod embedded_contracts;
pub mod feynman_fork;

const fn const_addr(low_u16: u16) -> Address {
    let hi = (low_u16 >> 8) as u8;
    let lo = (low_u16 & 0xff) as u8;
    H160([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, hi, lo])
}

pub const VALIDATOR_CONTRACT: Address = const_addr(0x1000);
pub const SLASH_CONTRACT: Address = const_addr(0x1001);
pub const SYSTEM_REWARD_CONTRACT: Address = const_addr(0x1002);
pub const LIGHT_CLIENT_CONTRACT: Address = const_addr(0x1003);
pub const TOKEN_HUB_CONTRACT: Address = const_addr(0x1004);
pub const RELAYER_INCENTIVIZE_CONTRACT: Address = const_addr(0x1005);
pub const RELAYER_HUB_CONTRACT: Address = const_addr(0x1006);
pub const GOV_HUB_CONTRACT: Address = const_addr(0x1007);
pub const TOKEN_MANAGER_CONTRACT: Address = const_addr(0x1008);
pub const CROSS_CHAIN_CONTRACT: Address = const_addr(0x2000);
pub const STAKING_CONTRACT: Address = const_addr(0x2001);
pub const STAKE_HUB_CONTRACT: Address = const_addr(0x2002);
pub const STAKE_CREDIT_CONTRACT: Address = const_addr(0x2003);
pub const GOVERNOR_CONTRACT: Address = const_addr(0x2004);
pub const GOV_TOKEN_CONTRACT: Address = const_addr(0x2005);
pub const TIMELOCK_CONTRACT: Address = const_addr(0x2006);
pub const PAYMENT_LANE_CONTRACT: Address = const_addr(0x2007);
pub const TOKEN_RECOVER_PORTAL_CONTRACT: Address = const_addr(0x3000);

/// `0xfffffffffffffffffffffffffffffffffffffffe`: BSC `SYSTEM_ADDRESS` fee sink & EIP-2935 caller.
pub const SYSTEM_ADDRESS: Address = H160([
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xfe,
]);

/// `100 BNB` threshold for `SystemRewardContract` (`0x1002`) pre-Kepler 1/16 fee share.
pub const MAX_SYSTEM_REWARD: u128 = 100_000_000_000_000_000_000;

#[inline]
fn to_alloy_addr(addr: Address) -> AlloyAddress {
    AlloyAddress::from_slice(addr.as_bytes())
}

#[inline]
fn from_alloy_addr(addr: AlloyAddress) -> Address {
    Address::from_slice(addr.as_slice())
}

#[inline]
fn to_alloy_u256(val: U256) -> AlloyU256 {
    AlloyU256::from_be_bytes(val.to_big_endian())
}

#[inline]
fn from_alloy_u256(val: AlloyU256) -> U256 {
    U256::from_big_endian(&val.to_be_bytes::<32>())
}

lazy_static! {
    static ref VALIDATOR_SET_ABI_BEFORE_LUBAN_JSON: Arc<JsonAbi> = Arc::new(
        serde_json::from_str(*VALIDATOR_SET_ABI_BEFORE_LUBAN)
            .expect("validator set ABI before Luban JSON is valid")
    );
    static ref VALIDATOR_SET_ABI_JSON: Arc<JsonAbi> = Arc::new(
        serde_json::from_str(*VALIDATOR_SET_ABI).expect("validator set ABI JSON is valid")
    );
    static ref SLASH_INDICATOR_ABI_JSON: Arc<JsonAbi> = Arc::new(
        serde_json::from_str(*SLASH_INDICATOR_ABI).expect("slash indicator ABI JSON is valid")
    );
    static ref STAKE_HUB_ABI_JSON: Arc<JsonAbi> =
        Arc::new(serde_json::from_str(*STAKE_HUB_ABI).expect("stake hub ABI JSON is valid"));

    /// Targets of BSC system transactions. Matches `go-bsc` `systemContracts` in
    /// `consensus/parlia/parlia.go` (excludes TokenManager, Staking, StakeCredit, PaymentLane).
    pub static ref SYSTEM_CONTRACTS_SET: Vec<Address> = vec![
        VALIDATOR_CONTRACT,
        SLASH_CONTRACT,
        SYSTEM_REWARD_CONTRACT,
        LIGHT_CLIENT_CONTRACT,
        TOKEN_HUB_CONTRACT,
        RELAYER_INCENTIVIZE_CONTRACT,
        RELAYER_HUB_CONTRACT,
        GOV_HUB_CONTRACT,
        CROSS_CHAIN_CONTRACT,
        STAKE_HUB_CONTRACT,
        GOVERNOR_CONTRACT,
        GOV_TOKEN_CONTRACT,
        TIMELOCK_CONTRACT,
        TOKEN_RECOVER_PORTAL_CONTRACT,
    ];

    pub(crate) static ref BSC_MAINNET_CONTRACTS: HashMap<String, HashMap<Address, Option<Bytes>>> =
        read_all_system_contracts(BSC_MAINNET_CHAIN_ID);
    pub(crate) static ref BSC_TESTNET_CONTRACTS: HashMap<String, HashMap<Address, Option<Bytes>>> =
        read_all_system_contracts(BSC_CHAPEL_CHAIN_ID);
    pub(crate) static ref BSC_QANET_CONTRACTS: HashMap<String, HashMap<Address, Option<Bytes>>> =
        read_all_system_contracts(RIALTO_CHAIN_ID);
}

/// `(consensusAddresses, votingPowers, voteAddresses, totalLength)` from
/// `StakeHub.getValidatorElectionInfo`.
pub type RawValidatorElectionInfo = (Vec<Address>, Vec<U256>, Vec<Vec<u8>>, U256);

/// `(consensusAddresses, nodeIDsList)` from `StakeHub.getNodeIDs`.
pub type NodeIds = (Vec<Address>, Vec<Vec<[u8; 32]>>);

/// Helper for encoding calls, decoding return data, and building unsigned template system
/// transactions for BSC's Parlia consensus contracts.
#[derive(Clone)]
pub struct SystemContract {
    validator_abi_before_luban: Arc<JsonAbi>,
    validator_abi: Arc<JsonAbi>,
    slash_abi: Arc<JsonAbi>,
    stake_hub_abi: Arc<JsonAbi>,
    chain_spec: Arc<BscChainSpec>,
}

impl SystemContract {
    pub fn new(chain_spec: Arc<BscChainSpec>) -> Self {
        Self {
            validator_abi_before_luban: Arc::clone(&VALIDATOR_SET_ABI_BEFORE_LUBAN_JSON),
            validator_abi: Arc::clone(&VALIDATOR_SET_ABI_JSON),
            slash_abi: Arc::clone(&SLASH_INDICATOR_ABI_JSON),
            stake_hub_abi: Arc::clone(&STAKE_HUB_ABI_JSON),
            chain_spec,
        }
    }

    #[inline]
    fn build_template_system_tx(&self, to: Address, value: U256, data: Bytes, nonce: u64) -> Transaction {
        // EIP-155 unsigned marker: `v = chain_id * 2 + 35`, `r = 0`, `s = 0`.
        let v = U256::from(self.chain_spec.chain_id * 2 + 35);
        Transaction::LegacyTransaction(LegacyTransaction {
            nonce,
            gas_price: U256::zero(),
            gas: u64::MAX / 2,
            to: TxKind::Call(to),
            value,
            data,
            v,
            r: U256::zero(),
            s: U256::zero(),
            ..Default::default()
        })
    }

    /// System call `(to, data)` to query current validators before Luban.
    pub fn get_current_validators_before_luban(&self, block_number: u64) -> (Address, Bytes) {
        let function = if self.chain_spec.is_euler_active_at_block(block_number) {
            self.validator_abi_before_luban
                .function("getMiningValidators")
                .unwrap()
                .first()
                .unwrap()
        } else {
            self.validator_abi_before_luban
                .function("getValidators")
                .unwrap()
                .first()
                .unwrap()
        };
        (
            VALIDATOR_CONTRACT,
            Bytes::from(function.abi_encode_input(&[]).unwrap()),
        )
    }

    pub fn unpack_data_into_validator_set_before_luban(&self, data: &[u8]) -> Option<Vec<Address>> {
        let function = self
            .validator_abi_before_luban
            .function("getValidators")
            .unwrap()
            .first()
            .unwrap();
        let output = function.abi_decode_output(data).ok()?;
        output
            .first()?
            .as_array()?
            .iter()
            .map(|val| val.as_address().map(from_alloy_addr))
            .collect()
    }

    /// System call `(to, data)` to query current validators + BLS vote addresses (Luban+).
    pub fn get_current_validators(&self) -> (Address, Bytes) {
        let function = self
            .validator_abi
            .function("getMiningValidators")
            .unwrap()
            .first()
            .unwrap();
        (
            VALIDATOR_CONTRACT,
            Bytes::from(function.abi_encode_input(&[]).unwrap()),
        )
    }

    pub fn unpack_data_into_validator_set(
        &self,
        data: &[u8],
    ) -> Option<(Vec<Address>, Vec<VoteAddress>)> {
        let function = self
            .validator_abi
            .function("getMiningValidators")
            .unwrap()
            .first()
            .unwrap();
        let output = function.abi_decode_output(data).ok()?;

        let consensus_addresses: Vec<Address> = output
            .first()?
            .as_array()?
            .iter()
            .map(|val| val.as_address().map(from_alloy_addr))
            .collect::<Option<_>>()?;
        let vote_addresses: Vec<VoteAddress> = output
            .get(1)?
            .as_array()?
            .iter()
            .map(|val| {
                let bytes = val.as_bytes()?;
                if bytes.is_empty() {
                    Some(VoteAddress::default())
                } else {
                    VoteAddress::try_from_slice(bytes)
                }
            })
            .collect::<Option<_>>()?;

        Some((consensus_addresses, vote_addresses))
    }

    pub fn get_all_validators(&self) -> (Address, Bytes) {
        let function = self
            .validator_abi
            .function("getValidators")
            .unwrap()
            .first()
            .unwrap();
        (
            VALIDATOR_CONTRACT,
            Bytes::from(function.abi_encode_input(&[]).unwrap()),
        )
    }

    pub fn unpack_all_validators(&self, data: &[u8]) -> Result<Vec<Address>, String> {
        let function = self
            .validator_abi
            .function("getValidators")
            .unwrap()
            .first()
            .unwrap();
        let output = function
            .abi_decode_output(data)
            .map_err(|err| format!("decode getValidators output: {err}"))?;
        let validators = output
            .first()
            .and_then(DynSolValue::as_array)
            .ok_or_else(|| "getValidators returned a non-address-array value".to_string())?;
        validators
            .iter()
            .map(|v| {
                v.as_address()
                    .map(from_alloy_addr)
                    .ok_or_else(|| "getValidators returned a non-address element".to_string())
            })
            .collect()
    }

    pub fn get_num_of_cabinets(&self) -> (Address, Bytes) {
        let function = self
            .validator_abi
            .function("numOfCabinets")
            .unwrap()
            .first()
            .unwrap();
        (
            VALIDATOR_CONTRACT,
            Bytes::from(function.abi_encode_input(&[]).unwrap()),
        )
    }

    pub fn unpack_num_of_cabinets(&self, data: &[u8]) -> Result<U256, String> {
        let function = self
            .validator_abi
            .function("numOfCabinets")
            .unwrap()
            .first()
            .unwrap();
        let output = function
            .abi_decode_output(data)
            .map_err(|err| format!("decode numOfCabinets output: {err}"))?;
        output
            .first()
            .and_then(DynSolValue::as_uint)
            .map(|v| from_alloy_u256(v.0))
            .ok_or_else(|| "numOfCabinets returned a non-uint value".to_string())
    }

    pub fn get_max_elected_validators(&self) -> (Address, Bytes) {
        let function = self
            .stake_hub_abi
            .function("maxElectedValidators")
            .unwrap()
            .first()
            .unwrap();
        (
            STAKE_HUB_CONTRACT,
            Bytes::from(function.abi_encode_input(&[]).unwrap()),
        )
    }

    pub fn unpack_data_into_max_elected_validators(&self, data: &[u8]) -> Option<U256> {
        let function = self
            .stake_hub_abi
            .function("maxElectedValidators")
            .unwrap()
            .first()
            .unwrap();
        let output = function.abi_decode_output(data).ok()?;
        Some(from_alloy_u256(output.first()?.as_uint()?.0))
    }

    pub fn get_validator_election_info(&self) -> (Address, Bytes) {
        self.get_validator_election_info_with(U256::zero(), U256::zero())
    }

    pub fn get_validator_election_info_with(&self, offset: U256, limit: U256) -> (Address, Bytes) {
        let function = self
            .stake_hub_abi
            .function("getValidatorElectionInfo")
            .unwrap()
            .first()
            .unwrap();
        let input = function
            .abi_encode_input(&[
                DynSolValue::from(to_alloy_u256(offset)),
                DynSolValue::from(to_alloy_u256(limit)),
            ])
            .unwrap();
        (STAKE_HUB_CONTRACT, Bytes::from(input))
    }

    pub fn unpack_data_into_validator_election_info(
        &self,
        data: &[u8],
    ) -> Option<RawValidatorElectionInfo> {
        let function = self
            .stake_hub_abi
            .function("getValidatorElectionInfo")
            .unwrap()
            .first()
            .unwrap();
        let output = function.abi_decode_output(data).ok()?;

        let consensus_addrs: Vec<Address> = output
            .first()?
            .as_array()?
            .iter()
            .map(|val| val.as_address().map(from_alloy_addr))
            .collect::<Option<_>>()?;
        let voting_powers: Vec<U256> = output
            .get(1)?
            .as_array()?
            .iter()
            .map(|val| Some(from_alloy_u256(val.as_uint()?.0)))
            .collect::<Option<_>>()?;
        let vote_addresses: Vec<Vec<u8>> = output
            .get(2)?
            .as_array()?
            .iter()
            .map(|val| Some(val.as_bytes()?.to_vec()))
            .collect::<Option<_>>()?;
        let total_length = from_alloy_u256(output.get(3)?.as_uint()?.0);

        Some((consensus_addrs, voting_powers, vote_addresses, total_length))
    }

    pub fn get_turn_length(&self) -> (Address, Bytes) {
        let function = self
            .validator_abi
            .function("getTurnLength")
            .unwrap()
            .first()
            .unwrap();
        (
            VALIDATOR_CONTRACT,
            Bytes::from(function.abi_encode_input(&[]).unwrap()),
        )
    }

    pub fn unpack_data_into_turn_length(&self, data: &[u8]) -> Option<U256> {
        let function = self
            .validator_abi
            .function("getTurnLength")
            .unwrap()
            .first()
            .unwrap();
        let output = function.abi_decode_output(data).ok()?;
        Some(from_alloy_u256(output.first()?.as_uint()?.0))
    }

    pub fn get_node_ids(&self, validators: Vec<Address>) -> (Address, Bytes) {
        let function = self
            .stake_hub_abi
            .function("getNodeIDs")
            .unwrap()
            .first()
            .unwrap();
        let vals: Vec<DynSolValue> = validators
            .into_iter()
            .map(|a| DynSolValue::from(to_alloy_addr(a)))
            .collect();
        let input = function.abi_encode_input(&[DynSolValue::Array(vals)]).unwrap();
        (STAKE_HUB_CONTRACT, Bytes::from(input))
    }

    pub fn unpack_data_into_node_ids(&self, data: &[u8]) -> Option<NodeIds> {
        let function = self
            .stake_hub_abi
            .function("getNodeIDs")
            .unwrap()
            .first()
            .unwrap();
        let output = function.abi_decode_output(data).ok()?;

        let consensus_addrs: Vec<Address> = output
            .first()?
            .as_array()?
            .iter()
            .map(|val| val.as_address().map(from_alloy_addr))
            .collect::<Option<_>>()?;

        let node_ids_list: Vec<Vec<[u8; 32]>> = output
            .get(1)?
            .as_array()?
            .iter()
            .map(|arr| {
                arr.as_array()?
                    .iter()
                    .map(|v| {
                        let (b, _) = v.as_fixed_bytes()?;
                        let out: [u8; 32] = b.try_into().ok()?;
                        Some(out)
                    })
                    .collect::<Option<Vec<[u8; 32]>>>()
            })
            .collect::<Option<_>>()?;

        Some((consensus_addrs, node_ids_list))
    }

    /// System tx template: `SlashIndicator.slash(spoiledValidator)`.
    pub fn slash(&self, address: Address) -> Transaction {
        let function = self.slash_abi.function("slash").unwrap().first().unwrap();
        let input = function
            .abi_encode_input(&[DynSolValue::from(to_alloy_addr(address))])
            .unwrap();
        self.build_template_system_tx(SLASH_CONTRACT, U256::zero(), Bytes::from(input), 0)
    }

    /// System tx template: transfer `system_reward` to `SystemRewardContract` (`0x1002`).
    pub fn distribute_to_system(&self, system_reward: U256) -> Transaction {
        self.build_template_system_tx(SYSTEM_REWARD_CONTRACT, system_reward, Bytes::new(), 0)
    }

    /// System tx template: `ValidatorSet.deposit(coinbase)` with `block_reward` value.
    pub fn distribute_to_validator(&self, address: Address, block_reward: U256) -> Transaction {
        let function = self
            .validator_abi
            .function("deposit")
            .unwrap()
            .first()
            .unwrap();
        let input = function
            .abi_encode_input(&[DynSolValue::from(to_alloy_addr(address))])
            .unwrap();
        self.build_template_system_tx(VALIDATOR_CONTRACT, block_reward, Bytes::from(input), 0)
    }

    /// System tx template: `ValidatorSet.distributeFinalityReward(validators, weights)` (Plato+).
    pub fn distribute_finality_reward(
        &self,
        validators: Vec<Address>,
        weights: Vec<U256>,
    ) -> Transaction {
        let function = self
            .validator_abi
            .function("distributeFinalityReward")
            .unwrap()
            .first()
            .unwrap();
        let validators: Vec<DynSolValue> = validators
            .into_iter()
            .map(|a| DynSolValue::from(to_alloy_addr(a)))
            .collect();
        let weights: Vec<DynSolValue> = weights
            .into_iter()
            .map(|w| DynSolValue::from(to_alloy_u256(w)))
            .collect();
        let input = function
            .abi_encode_input(&[DynSolValue::Array(validators), DynSolValue::Array(weights)])
            .unwrap();
        self.build_template_system_tx(VALIDATOR_CONTRACT, U256::zero(), Bytes::from(input), 0)
    }

    /// System tx template: `ValidatorSet.updateValidatorSetV2(...)` (Feynman+ breathe blocks).
    pub fn update_validator_set_v2(
        &self,
        validators: Vec<Address>,
        voting_powers: Vec<u64>,
        vote_addresses: Vec<Vec<u8>>,
    ) -> Transaction {
        let function = self
            .validator_abi
            .function("updateValidatorSetV2")
            .unwrap()
            .first()
            .unwrap();
        let validators: Vec<DynSolValue> = validators
            .into_iter()
            .map(|a| DynSolValue::from(to_alloy_addr(a)))
            .collect();
        let voting_powers: Vec<DynSolValue> =
            voting_powers.into_iter().map(DynSolValue::from).collect();
        let vote_addresses: Vec<DynSolValue> =
            vote_addresses.into_iter().map(DynSolValue::from).collect();
        let input = function
            .abi_encode_input(&[
                DynSolValue::Array(validators),
                DynSolValue::Array(voting_powers),
                DynSolValue::Array(vote_addresses),
            ])
            .unwrap();
        self.build_template_system_tx(VALIDATOR_CONTRACT, U256::zero(), Bytes::from(input), 0)
    }

    /// Block 1 genesis contract `init()` system transaction templates.
    pub fn genesis_contracts_txs(&self) -> Vec<Transaction> {
        let function = self.validator_abi.function("init").unwrap().first().unwrap();
        let input = Bytes::from(function.abi_encode_input(&[]).unwrap());
        let contracts = [
            VALIDATOR_CONTRACT,
            SLASH_CONTRACT,
            LIGHT_CLIENT_CONTRACT,
            RELAYER_HUB_CONTRACT,
            TOKEN_HUB_CONTRACT,
            RELAYER_INCENTIVIZE_CONTRACT,
            CROSS_CHAIN_CONTRACT,
        ];
        contracts
            .into_iter()
            .map(|contract| {
                self.build_template_system_tx(contract, U256::zero(), input.clone(), 0)
            })
            .collect()
    }

    /// Feynman activation block `initialize()` system transaction templates.
    pub fn feynman_contracts_txs(&self) -> Vec<Transaction> {
        let function = self
            .stake_hub_abi
            .function("initialize")
            .unwrap()
            .first()
            .unwrap();
        let input = Bytes::from(function.abi_encode_input(&[]).unwrap());
        let contracts = [
            STAKE_HUB_CONTRACT,
            GOVERNOR_CONTRACT,
            GOV_TOKEN_CONTRACT,
            TIMELOCK_CONTRACT,
            TOKEN_RECOVER_PORTAL_CONTRACT,
        ];
        contracts
            .into_iter()
            .map(|contract| {
                self.build_template_system_tx(contract, U256::zero(), input.clone(), 0)
            })
            .collect()
    }
}

pub fn encode_add_node_ids_call(node_ids: Vec<[u8; 32]>) -> (Address, Bytes) {
    let function = STAKE_HUB_ABI_JSON
        .function("addNodeIDs")
        .unwrap()
        .first()
        .unwrap();
    let values: Vec<DynSolValue> = node_ids
        .into_iter()
        .map(|id| DynSolValue::FixedBytes(FixedBytes::from(id), 32))
        .collect();
    let input = function.abi_encode_input(&[DynSolValue::Array(values)]).unwrap();
    (STAKE_HUB_CONTRACT, Bytes::from(input))
}

pub fn encode_remove_node_ids_call(node_ids: Vec<[u8; 32]>) -> (Address, Bytes) {
    let function = STAKE_HUB_ABI_JSON
        .function("removeNodeIDs")
        .unwrap()
        .first()
        .unwrap();
    let values: Vec<DynSolValue> = node_ids
        .into_iter()
        .map(|id| DynSolValue::FixedBytes(FixedBytes::from(id), 32))
        .collect();
    let input = function.abi_encode_input(&[DynSolValue::Array(values)]).unwrap();
    (STAKE_HUB_CONTRACT, Bytes::from(input))
}

#[derive(Debug)]
struct SystemContractName {
    name: &'static str,
    address: Address,
}

fn get_all_system_contracts() -> [SystemContractName; 18] {
    [
        SystemContractName { name: "ValidatorContract", address: VALIDATOR_CONTRACT },
        SystemContractName { name: "SlashContract", address: SLASH_CONTRACT },
        SystemContractName { name: "SystemRewardContract", address: SYSTEM_REWARD_CONTRACT },
        SystemContractName { name: "LightClientContract", address: LIGHT_CLIENT_CONTRACT },
        SystemContractName { name: "TokenHubContract", address: TOKEN_HUB_CONTRACT },
        SystemContractName {
            name: "RelayerIncentivizeContract",
            address: RELAYER_INCENTIVIZE_CONTRACT,
        },
        SystemContractName { name: "RelayerHubContract", address: RELAYER_HUB_CONTRACT },
        SystemContractName { name: "GovHubContract", address: GOV_HUB_CONTRACT },
        SystemContractName { name: "TokenManagerContract", address: TOKEN_MANAGER_CONTRACT },
        SystemContractName { name: "CrossChainContract", address: CROSS_CHAIN_CONTRACT },
        SystemContractName { name: "StakingContract", address: STAKING_CONTRACT },
        SystemContractName { name: "StakeHubContract", address: STAKE_HUB_CONTRACT },
        SystemContractName { name: "StakeCreditContract", address: STAKE_CREDIT_CONTRACT },
        SystemContractName { name: "GovTokenContract", address: GOV_TOKEN_CONTRACT },
        SystemContractName { name: "GovernorContract", address: GOVERNOR_CONTRACT },
        SystemContractName { name: "TimelockContract", address: TIMELOCK_CONTRACT },
        SystemContractName {
            name: "TokenRecoverPortalContract",
            address: TOKEN_RECOVER_PORTAL_CONTRACT,
        },
        SystemContractName { name: "PaymentLaneContract", address: PAYMENT_LANE_CONTRACT },
    ]
}

#[derive(Error, Debug)]
pub enum SystemContractError {
    #[error("Invalid spec")]
    InvalidSpec,
    #[error("Invalid hardfork")]
    InvalidHardfork,
}

const fn hardforks_with_system_contracts() -> [BscHardfork; 21] {
    [
        BscHardfork::Ramanujan,
        BscHardfork::Niels,
        BscHardfork::MirrorSync,
        BscHardfork::Bruno,
        BscHardfork::Euler,
        BscHardfork::Gibbs,
        BscHardfork::Moran,
        BscHardfork::Planck,
        BscHardfork::Luban,
        BscHardfork::Plato,
        BscHardfork::Kepler,
        BscHardfork::Feynman,
        BscHardfork::FeynmanFix,
        BscHardfork::HaberFix,
        BscHardfork::Bohr,
        BscHardfork::Pascal,
        BscHardfork::Lorentz,
        BscHardfork::Maxwell,
        BscHardfork::Fermi,
        BscHardfork::Pasteur,
        BscHardfork::Jenner,
    ]
}

const fn hardfork_to_dir_name(hardfork: BscHardfork) -> Result<&'static str, SystemContractError> {
    match hardfork {
        BscHardfork::Bruno => Ok("bruno"),
        BscHardfork::Euler => Ok("euler"),
        BscHardfork::Feynman => Ok("feynman"),
        BscHardfork::FeynmanFix => Ok("feynman_fix"),
        BscHardfork::Gibbs => Ok("gibbs"),
        BscHardfork::Kepler => Ok("kepler"),
        BscHardfork::Luban => Ok("luban"),
        BscHardfork::MirrorSync => Ok("mirror_sync"),
        BscHardfork::Moran => Ok("moran"),
        BscHardfork::Niels => Ok("niels"),
        BscHardfork::Planck => Ok("planck"),
        BscHardfork::Plato => Ok("plato"),
        BscHardfork::Ramanujan => Ok("ramanujan"),
        BscHardfork::HaberFix => Ok("haber_fix"),
        BscHardfork::Bohr => Ok("bohr"),
        BscHardfork::Pascal => Ok("pascal"),
        BscHardfork::Lorentz => Ok("lorentz"),
        BscHardfork::Maxwell => Ok("maxwell"),
        BscHardfork::Fermi => Ok("fermi"),
        BscHardfork::Pasteur => Ok("pasteur"),
        BscHardfork::Jenner => Ok("jenner"),
        _ => Err(SystemContractError::InvalidHardfork),
    }
}

fn read_all_system_contracts(chain_id: u64) -> HashMap<String, HashMap<Address, Option<Bytes>>> {
    let dir = match chain_id {
        BSC_MAINNET_CHAIN_ID => "mainnet",
        BSC_CHAPEL_CHAIN_ID => "chapel",
        RIALTO_CHAIN_ID => "rialto",
        _ => panic!("invalid chain_id for embedded BSC system contracts: {chain_id}"),
    };

    let all_contracts = get_all_system_contracts();
    let hardforks = hardforks_with_system_contracts();

    let mut outer_map = HashMap::new();
    for hardfork in hardforks {
        let parent_dir = hardfork_to_dir_name(hardfork).unwrap();
        let mut inner_map = HashMap::new();
        for c in &all_contracts {
            let key = format!("{parent_dir}_{dir}_{}", c.name);
            if let Some(hex_data) = embedded_contracts::EMBEDDED_CONTRACTS.get(&key)
                && let Ok(bytes) = hex::decode(hex_data)
            {
                inner_map.insert(c.address, Some(Bytes::from(bytes)));
            }
        }
        outer_map.insert(hardfork.name().to_string(), inner_map);
    }
    outer_map
}

pub fn get_system_contract_codes(
    chain_id: u64,
    hardfork: &str,
) -> Result<HashMap<Address, Option<Bytes>>, SystemContractError> {
    let map = match chain_id {
        BSC_MAINNET_CHAIN_ID => &*BSC_MAINNET_CONTRACTS,
        BSC_CHAPEL_CHAIN_ID => &*BSC_TESTNET_CONTRACTS,
        RIALTO_CHAIN_ID => &*BSC_QANET_CONTRACTS,
        _ => return Err(SystemContractError::InvalidSpec),
    };
    Ok(map.get(hardfork).cloned().unwrap_or_default())
}

/// Computes all system contracts whose bytecode must be upgraded at `(block_number, block_time)`
/// in the exact `go-bsc` `upgradeBuildInSystemContract` sequence.
pub fn get_upgrade_system_contracts(
    spec: &BscChainSpec,
    block_number: u64,
    block_time: u64,
    parent_block_time: u64,
) -> Result<HashMap<Address, Option<Bytes>>, SystemContractError> {
    trace!(
        "[system_contracts] checking upgrades block={} ts={} parent_ts={}",
        block_number, block_time, parent_block_time
    );

    let mut m = HashMap::new();
    let apply = |m: &mut HashMap<Address, Option<Bytes>>, fork: BscHardfork| {
        if let Ok(contracts) = get_system_contract_codes(spec.chain_id, fork.name()) {
            for (address, code) in contracts {
                info!(
                    "[system_contracts] upgrade fork={} block={} address={:?}",
                    fork.name(),
                    block_number,
                    address
                );
                m.insert(address, code);
            }
        }
    };

    if spec.is_ramanujan_transition_at_block(block_number) {
        apply(&mut m, BscHardfork::Ramanujan);
    }
    if spec.is_niels_transition_at_block(block_number) {
        apply(&mut m, BscHardfork::Niels);
    }
    if spec.is_mirror_sync_transition_at_block(block_number) {
        apply(&mut m, BscHardfork::MirrorSync);
    }
    if spec.is_bruno_transition_at_block(block_number) {
        apply(&mut m, BscHardfork::Bruno);
    }
    if spec.is_euler_transition_at_block(block_number) {
        apply(&mut m, BscHardfork::Euler);
    }
    if spec.is_gibbs_transition_at_block(block_number) {
        apply(&mut m, BscHardfork::Gibbs);
    }
    if spec.is_moran_transition_at_block(block_number) {
        apply(&mut m, BscHardfork::Moran);
    }
    if spec.is_planck_transition_at_block(block_number) {
        apply(&mut m, BscHardfork::Planck);
    }
    if spec.is_luban_transition_at_block(block_number) {
        apply(&mut m, BscHardfork::Luban);
    }
    if spec.is_plato_transition_at_block(block_number) {
        apply(&mut m, BscHardfork::Plato);
    }
    if spec.is_kepler_transition_at_timestamp(block_number, block_time, parent_block_time) {
        apply(&mut m, BscHardfork::Kepler);
    }
    if spec.is_feynman_transition_at_timestamp(block_number, block_time, parent_block_time) {
        apply(&mut m, BscHardfork::Feynman);
    }
    if spec.is_feynman_fix_transition_at_timestamp(block_number, block_time, parent_block_time) {
        apply(&mut m, BscHardfork::FeynmanFix);
    }
    if spec.is_haber_fix_transition_at_timestamp(block_number, block_time, parent_block_time) {
        apply(&mut m, BscHardfork::HaberFix);
    }
    if spec.is_bohr_transition_at_timestamp(block_number, block_time, parent_block_time) {
        apply(&mut m, BscHardfork::Bohr);
    }
    if spec.is_pascal_transition_at_timestamp(block_number, block_time, parent_block_time) {
        apply(&mut m, BscHardfork::Pascal);
    }
    if spec.is_lorentz_transition_at_timestamp(block_number, block_time, parent_block_time) {
        apply(&mut m, BscHardfork::Lorentz);
    }
    if spec.is_maxwell_transition_at_timestamp(block_number, block_time, parent_block_time) {
        apply(&mut m, BscHardfork::Maxwell);
    }
    if spec.is_fermi_transition_at_timestamp(block_number, block_time, parent_block_time) {
        apply(&mut m, BscHardfork::Fermi);
    }
    if spec.is_pasteur_transition_at_timestamp(block_number, block_time, parent_block_time) {
        apply(&mut m, BscHardfork::Pasteur);
    }
    if spec.is_jenner_transition_at_timestamp(block_number, block_time, parent_block_time) {
        apply(&mut m, BscHardfork::Jenner);
    }

    // Ignore InvalidSpec on custom chain IDs (e.g. local devnet with non-56/97/714 chainId).
    let _ = (bsc_mainnet, bsc_testnet, bsc_qanet);
    Ok(m)
}

#[inline]
pub fn is_invoke_system_contract(addr: &Address) -> bool {
    SYSTEM_CONTRACTS_SET.contains(addr)
}

/// Classifies whether `tx` from `signer` in a block mined by `coinbase` is a BSC Parlia system
/// transaction (`to` in `SYSTEM_CONTRACTS_SET`, `signer == coinbase`, and effective gas price at
/// `base_fee = 0` equals `0`).
pub fn is_system_transaction(tx: &Transaction, signer: Address, coinbase: Address) -> bool {
    let TxKind::Call(to) = tx.to() else {
        return false;
    };
    let effective_gas_price = tx.effective_gas_price(Some(0)).unwrap_or_else(|| tx.gas_price());
    signer == coinbase && is_invoke_system_contract(&to) && effective_gas_price.is_zero()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethrex_common::types::EIP1559Transaction;
    use sha2::{Digest, Sha256};

    use crate::hardforks::ForkCondition;

    #[test]
    fn encode_add_remove_nodeids_call_roundtrip() {
        let id1 = [0x11u8; 32];
        let id2 = [0x22u8; 32];
        let (to_add, data_add) = encode_add_node_ids_call(vec![id1, id2]);
        assert_eq!(to_add, STAKE_HUB_CONTRACT);

        let func = STAKE_HUB_ABI_JSON.function("addNodeIDs").unwrap().first().unwrap();
        let out = func.abi_decode_input(&data_add[4..]).unwrap();
        let arr = out[0].as_array().unwrap();
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0].as_fixed_bytes().unwrap().0, id1);
        assert_eq!(arr[1].as_fixed_bytes().unwrap().0, id2);

        let (to_rm, data_rm) = encode_remove_node_ids_call(vec![id2]);
        assert_eq!(to_rm, STAKE_HUB_CONTRACT);
        let func_rm = STAKE_HUB_ABI_JSON
            .function("removeNodeIDs")
            .unwrap()
            .first()
            .unwrap();
        let out_rm = func_rm.abi_decode_input(&data_rm[4..]).unwrap();
        assert_eq!(out_rm[0].as_array().unwrap()[0].as_fixed_bytes().unwrap().0, id2);
    }

    #[test]
    fn unpacking_unexpected_system_contract_output_returns_none() {
        let contracts = SystemContract::new(Arc::new(bsc_mainnet()));
        assert!(contracts.unpack_data_into_validator_set(&[]).is_none());
        assert!(contracts.unpack_data_into_validator_set_before_luban(&[]).is_none());
        assert!(contracts.unpack_data_into_max_elected_validators(&[]).is_none());
        assert!(contracts.unpack_data_into_validator_election_info(&[]).is_none());
        assert!(contracts.unpack_data_into_turn_length(&[]).is_none());
        assert!(contracts.unpack_data_into_node_ids(&[]).is_none());

        let garbage = [0xffu8; 64];
        assert!(contracts.unpack_data_into_validator_set(&garbage).is_none());
        assert!(contracts.unpack_data_into_validator_set_before_luban(&garbage).is_none());
        assert!(contracts.unpack_data_into_validator_election_info(&garbage).is_none());
        assert!(contracts.unpack_data_into_node_ids(&garbage).is_none());
    }

    #[test]
    fn test_is_system_transaction_uses_effective_gas_price() {
        let coinbase = Address::repeat_byte(0x11);

        let legacy = Transaction::LegacyTransaction(LegacyTransaction {
            to: TxKind::Call(STAKE_HUB_CONTRACT),
            gas_price: U256::zero(),
            ..Default::default()
        });
        assert!(is_system_transaction(&legacy, coinbase, coinbase));

        let eip1559_zero_effective = Transaction::EIP1559Transaction(EIP1559Transaction {
            to: TxKind::Call(STAKE_HUB_CONTRACT),
            max_fee_per_gas: U256::from(1_000_000_000u64),
            max_priority_fee_per_gas: U256::zero(),
            ..Default::default()
        });
        assert!(is_system_transaction(&eip1559_zero_effective, coinbase, coinbase));

        let eip1559_paid = Transaction::EIP1559Transaction(EIP1559Transaction {
            to: TxKind::Call(STAKE_HUB_CONTRACT),
            max_fee_per_gas: U256::from(1_000_000_000u64),
            max_priority_fee_per_gas: U256::one(),
            ..Default::default()
        });
        assert!(!is_system_transaction(&eip1559_paid, coinbase, coinbase));

        let not_coinbase = Address::repeat_byte(0x22);
        assert!(!is_system_transaction(&legacy, not_coinbase, coinbase));

        for non_target in [
            TOKEN_MANAGER_CONTRACT,
            STAKING_CONTRACT,
            STAKE_CREDIT_CONTRACT,
            PAYMENT_LANE_CONTRACT,
        ] {
            let tx = Transaction::LegacyTransaction(LegacyTransaction {
                to: TxKind::Call(non_target),
                gas_price: U256::zero(),
                ..Default::default()
            });
            assert!(!is_system_transaction(&tx, coinbase, coinbase));
        }
    }

    #[test]
    fn test_pasteur_and_jenner_system_contract_upgrades() {
        const WANT_JENNER_SHA256: &str =
            "ebee6a014126a2c3c3549e1b9e8924eff695f3f9c99324ada3104616b164a213";

        for chain_id in [BSC_MAINNET_CHAIN_ID, BSC_CHAPEL_CHAIN_ID, RIALTO_CHAIN_ID] {
            let pasteur = get_system_contract_codes(chain_id, BscHardfork::Pasteur.name()).unwrap();
            assert_eq!(pasteur.len(), 2);
            assert!(!pasteur[&STAKE_HUB_CONTRACT].as_ref().unwrap().is_empty());
            assert!(!pasteur[&GOVERNOR_CONTRACT].as_ref().unwrap().is_empty());

            let jenner = get_system_contract_codes(chain_id, BscHardfork::Jenner.name()).unwrap();
            assert_eq!(jenner.len(), 1);
            let payment_lane = jenner[&PAYMENT_LANE_CONTRACT].as_ref().unwrap();
            assert_eq!(payment_lane.len(), 3540);
            assert_eq!(hex::encode(Sha256::digest(payment_lane)), WANT_JENNER_SHA256);
        }

        let jenner_ts = 1_800_000_000u64;
        let mut spec = bsc_mainnet();
        spec.hardforks
            .insert(BscHardfork::Jenner, ForkCondition::Timestamp(jenner_ts));
        assert!(
            get_upgrade_system_contracts(&spec, 50_000_000, jenner_ts, jenner_ts - 3)
                .unwrap()
                .contains_key(&PAYMENT_LANE_CONTRACT)
        );
        assert!(
            !get_upgrade_system_contracts(&spec, 50_000_000, jenner_ts + 3, jenner_ts)
                .unwrap()
                .contains_key(&PAYMENT_LANE_CONTRACT)
        );
    }
}
