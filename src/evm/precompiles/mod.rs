//! BNB Smart Chain custom precompile registry (`BscCustomPrecompiles`) implementing
//! [`ethrex_vm::CustomPrecompiles`] across all BSC hardforks (Genesis .. Pasteur / Jenner / Hooke).
//!
//! Addresses managed:
//! - `0x64` (`100`): Tendermint header validation (Genesis..Planck, suspended in Nano, Moran..Mendel, deprecated in Pasteur+)
//! - `0x65` (`101`): IAVL Merkle proof validation (Genesis..Planck, suspended in Nano, Moran..Mendel, deprecated in Pasteur+)
//! - `0x66` (`102`): Cross-chain BLS12-381 aggregate signature validation (Luban+)
//! - `0x67` (`103`): CometBFT light-block validation (Luban..Planck pre-Hertz, Hertz..Mendel, Pasteur+ per-byte gas & dedup)
//! - `0x68` (`104`): Double-sign evidence validation (Feynman..Pasteur flat 10k gas, Jenner+ `+16 gas/byte`)
//! - `0x69` (`105`): Tendermint secp256k1 signature recovery (Feynman+)
//! - `0x70` (`112`): BEP-706 `MILLI_TIMESTAMP` (`20` gas, Jenner+)
//! - `0x71` (`113`): BEP-736 `MLDSA65VERIFY` (`9_000` gas, Hooke+)
//! - `0x72` (`114`): BEP-736 `SLHDSASHA2128SVERIFY` (`30_000` gas, Hooke+)
//! - `0x100` (`256`): EIP-7212 `P256VERIFY` at `3_450` gas on Haber..pre-Osaka (Osaka+ defers to
//!   standard EIP-7951 `6_900` gas in `ethrex-levm`).

pub mod bls;
pub mod cas20;
pub mod cometbft;
pub mod compat;
pub mod dedup;
pub mod double_sign;
pub mod error;
pub mod iavl;
pub mod milli_timestamp;
pub mod pq;
pub mod tendermint;
pub mod tm_secp256k1;

use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use bytes::Bytes;
use ethereum_types::{Address, H160, H256};
use ethrex_common::types::{Block, BlockHeader, Transaction, TxKind};
use ethrex_crypto::{Crypto, NativeCrypto};
use ethrex_levm::{
    Environment,
    errors::{ExceptionalHalt, InternalError, PrecompileError, VMError},
};
use ethrex_storage::Store;
use ethrex_vm::{
    CustomPrecompiles, StatefulPrecompileHost, StatefulPrecompileInput, StatefulPrecompileOutcome,
};

use crate::{
    chainspec::BscChainSpec,
    consensus::parlia::util::calculate_millisecond_timestamp,
    evm::{
        blacklist,
        executor::{BscBlockExecutor, bsc_opcode_44_prev_randao},
        patch::HertzPatchManager,
    },
    hardforks::{BscHardfork, BscHardforks, bsc::active_bsc_hardfork_at},
    system_contracts::{
        SYSTEM_ADDRESS, SYSTEM_REWARD_CONTRACT, VALIDATOR_CONTRACT, is_system_transaction,
    },
};

use self::compat::{PrecompileFn, into_levm_result};

const fn precompile_addr(n: u16) -> Address {
    let hi = (n >> 8) as u8;
    let lo = (n & 0xff) as u8;
    H160([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, hi, lo])
}

pub const ADDR_TENDERMINT_HEADER: Address = precompile_addr(0x64);
pub const ADDR_IAVL_PROOF: Address = precompile_addr(0x65);
pub const ADDR_BLS_VERIFY: Address = precompile_addr(0x66);
pub const ADDR_COMETBFT: Address = precompile_addr(0x67);
pub const ADDR_DOUBLE_SIGN: Address = precompile_addr(0x68);
pub const ADDR_TM_SECP256K1: Address = precompile_addr(0x69);
pub const ADDR_MILLI_TIMESTAMP: Address = precompile_addr(0x70);
pub const ADDR_MLDSA65_VERIFY: Address = precompile_addr(0x71);
pub const ADDR_SLHDSA_VERIFY: Address = precompile_addr(0x72);
pub const ADDR_P256VERIFY: Address = precompile_addr(0x0100);

/// EIP-7212 `P256VERIFY` gas cost active on BSC from Haber until Osaka/Mendel (`3_450` gas).
/// From Osaka/Mendel+, EIP-7951 (`6_900` gas) is handled natively by `ethrex-levm`.
pub const HABER_P256VERIFY_GAS: u64 = 3_450;

/// Fork-resolved BSC custom precompile set for a specific block header.
#[derive(Debug, Clone)]
pub struct BscCustomPrecompiles {
    chain_spec: Option<Arc<BscChainSpec>>,
    store: Option<Store>,
    feynman_upgraded: Arc<AtomicBool>,
    explicit_prev_randao: Option<H256>,
    bound_block_hash: Option<H256>,
    spec: BscHardfork,
    is_nano: bool,
    is_moran: bool,
    milli_timestamp: u64,
    timestamp_secs: u64,
    warm_list: Vec<Address>,
}

impl BscCustomPrecompiles {
    /// Builds the active [`BscCustomPrecompiles`] for `(block_number, timestamp, milli_timestamp)`.
    pub fn for_block(
        chain_spec: &BscChainSpec,
        block_number: u64,
        timestamp_secs: u64,
        milli_timestamp: u64,
    ) -> Self {
        let spec = active_bsc_hardfork_at(chain_spec, timestamp_secs, block_number);
        let mut out = Self::new(spec, timestamp_secs, milli_timestamp);
        out.is_nano = chain_spec.is_nano_active_at_block(block_number);
        out.is_moran = chain_spec.is_moran_active_at_block(block_number);
        out
    }

    /// Like [`Self::for_block`], retaining `Arc<BscChainSpec>` so RPC simulation/tracing paths
    /// (`eth_call`, `eth_estimateGas`, `eth_createAccessList`, `debug_trace*`, `eth_simulateV1`)
    /// dynamically re-resolve forks, `0x70` `MILLI_TIMESTAMP`, and BSC `Environment` rules against
    /// any target historical or block-overridden header.
    pub fn for_chain_block(
        chain_spec: Arc<BscChainSpec>,
        block_number: u64,
        timestamp_secs: u64,
        milli_timestamp: u64,
    ) -> Self {
        let mut out = Self::for_block(&chain_spec, block_number, timestamp_secs, milli_timestamp);
        out.chain_spec = Some(chain_spec);
        out
    }

    pub fn for_chain_block_with_store(
        chain_spec: Arc<BscChainSpec>,
        store: Store,
        block_number: u64,
        timestamp_secs: u64,
        milli_timestamp: u64,
    ) -> Self {
        let mut out = Self::for_chain_block(chain_spec, block_number, timestamp_secs, milli_timestamp);
        out.store = Some(store);
        out
    }

    pub fn new(spec: BscHardfork, timestamp_secs: u64, milli_timestamp: u64) -> Self {
        let mut warm_list = Vec::with_capacity(10);
        // 0x64 & 0x65 remain registered precompile addresses across all forks (halting when
        // suspended in Nano or deprecated in Pasteur+, so they are still pre-warmed under EIP-2929).
        warm_list.push(ADDR_TENDERMINT_HEADER);
        warm_list.push(ADDR_IAVL_PROOF);

        if spec >= BscHardfork::Luban {
            warm_list.push(ADDR_BLS_VERIFY);
            warm_list.push(ADDR_COMETBFT);
        }
        if spec >= BscHardfork::Feynman {
            warm_list.push(ADDR_DOUBLE_SIGN);
            warm_list.push(ADDR_TM_SECP256K1);
        }
        if spec >= BscHardfork::Jenner {
            warm_list.push(ADDR_MILLI_TIMESTAMP);
        }
        if spec >= BscHardfork::Hooke {
            warm_list.push(ADDR_MLDSA65_VERIFY);
            warm_list.push(ADDR_SLHDSA_VERIFY);
        }
        if spec >= BscHardfork::Haber && spec < BscHardfork::Osaka {
            warm_list.push(ADDR_P256VERIFY);
        }

        Self {
            chain_spec: None,
            store: None,
            feynman_upgraded: Arc::new(AtomicBool::new(false)),
            explicit_prev_randao: None,
            bound_block_hash: None,
            spec,
            is_nano: spec >= BscHardfork::Nano,
            is_moran: spec >= BscHardfork::Moran,
            milli_timestamp,
            timestamp_secs,
            warm_list,
        }
    }

    fn resolve_revm_fn(&self, address: Address) -> Option<PrecompileFn> {
        if address == ADDR_TENDERMINT_HEADER {
            let p = if self.spec >= BscHardfork::Pasteur {
                tendermint::TENDERMINT_HEADER_VALIDATION_DEPRECATED
            } else if self.is_nano && !self.is_moran {
                tendermint::TENDERMINT_HEADER_VALIDATION_NANO
            } else {
                tendermint::TENDERMINT_HEADER_VALIDATION
            };
            return Some(p.fun);
        }

        if address == ADDR_IAVL_PROOF {
            let p = if self.spec >= BscHardfork::Pasteur {
                iavl::IAVL_PROOF_VALIDATION_DEPRECATED
            } else if self.spec >= BscHardfork::Plato {
                iavl::IAVL_PROOF_VALIDATION_PLATO
            } else if self.spec >= BscHardfork::Planck {
                iavl::IAVL_PROOF_VALIDATION_PLANCK
            } else if self.is_moran {
                iavl::IAVL_PROOF_VALIDATION_MORAN
            } else if self.is_nano {
                iavl::IAVL_PROOF_VALIDATION_NANO
            } else {
                iavl::IAVL_PROOF_VALIDATION
            };
            return Some(p.fun);
        }

        if address == ADDR_BLS_VERIFY && self.spec >= BscHardfork::Luban {
            return Some(bls::BLS_SIGNATURE_VALIDATION.fun);
        }

        if address == ADDR_COMETBFT && self.spec >= BscHardfork::Luban {
            let p = if self.spec >= BscHardfork::Pasteur {
                cometbft::COMETBFT_LIGHT_BLOCK_VALIDATION_PASTEUR
            } else if self.spec >= BscHardfork::Hertz {
                cometbft::COMETBFT_LIGHT_BLOCK_VALIDATION
            } else {
                cometbft::COMETBFT_LIGHT_BLOCK_VALIDATION_BEFORE_HERTZ
            };
            return Some(p.fun);
        }

        if address == ADDR_DOUBLE_SIGN && self.spec >= BscHardfork::Feynman {
            let p = if self.spec >= BscHardfork::Jenner {
                double_sign::DOUBLE_SIGN_EVIDENCE_VALIDATION_JENNER
            } else {
                double_sign::DOUBLE_SIGN_EVIDENCE_VALIDATION
            };
            return Some(p.fun);
        }

        if address == ADDR_TM_SECP256K1 && self.spec >= BscHardfork::Feynman {
            return Some(tm_secp256k1::TM_SECP256K1_SIGNATURE_RECOVER.fun);
        }

        if address == ADDR_MLDSA65_VERIFY && self.spec >= BscHardfork::Hooke {
            return Some(pq::MLDSA65_VERIFY.fun);
        }

        if address == ADDR_SLHDSA_VERIFY && self.spec >= BscHardfork::Hooke {
            return Some(pq::SLHDSA_SHA2_128S_VERIFY.fun);
        }

        None
    }

    fn execute_haber_p256verify(
        calldata: &[u8],
        gas_remaining: &mut u64,
    ) -> Result<Bytes, VMError> {
        if *gas_remaining < HABER_P256VERIFY_GAS {
            *gas_remaining = 0;
            return Err(ExceptionalHalt::from(PrecompileError::NotEnoughGas).into());
        }
        *gas_remaining -= HABER_P256VERIFY_GAS;
        if calldata.len() != 160 {
            return Ok(Bytes::new());
        }
        let msg: &[u8; 32] = calldata[0..32].try_into().unwrap();
        let sig: &[u8; 64] = calldata[32..96].try_into().unwrap();
        let pk: &[u8; 64] = calldata[96..160].try_into().unwrap();
        let valid = NativeCrypto.secp256r1_verify(msg, sig, pk);
        if valid {
            let mut res = [0u8; 32];
            res[31] = 1;
            Ok(Bytes::copy_from_slice(&res))
        } else {
            Ok(Bytes::new())
        }
    }
}

impl CustomPrecompiles for BscCustomPrecompiles {
    fn is_precompile(&self, address: &Address) -> Option<bool> {
        if *address == ADDR_TENDERMINT_HEADER || *address == ADDR_IAVL_PROOF {
            return Some(true);
        }
        if *address == ADDR_BLS_VERIFY || *address == ADDR_COMETBFT {
            return Some(self.spec >= BscHardfork::Luban);
        }
        if *address == ADDR_DOUBLE_SIGN || *address == ADDR_TM_SECP256K1 {
            return Some(self.spec >= BscHardfork::Feynman);
        }
        if *address == ADDR_MILLI_TIMESTAMP {
            return Some(self.spec >= BscHardfork::Jenner);
        }
        if *address == ADDR_MLDSA65_VERIFY || *address == ADDR_SLHDSA_VERIFY {
            return Some(self.spec >= BscHardfork::Hooke);
        }
        if *address == ADDR_P256VERIFY && self.spec >= BscHardfork::Haber && self.spec < BscHardfork::Osaka {
            return Some(true);
        }
        if cas20::is_cas20_precompile_h160(address) {
            return Some(self.spec >= BscHardfork::Jenner);
        }
        None
    }

    fn warm_addresses(&self) -> &[Address] {
        &self.warm_list
    }

    fn is_stateful(&self, address: &Address) -> bool {
        self.spec >= BscHardfork::Jenner && cas20::is_cas20_precompile_h160(address)
    }

    fn is_suppressed_only_on_code_override(&self, address: &Address) -> bool {
        self.spec >= BscHardfork::Jenner && cas20::is_cas20_precompile_h160(address)
    }

    fn skip_zero_beacon_root_call(&self) -> bool {
        true
    }

    fn on_before_replay_block(
        &self,
        db: &mut ethrex_levm::db::gen_db::GeneralizedDatabase,
        block: &Block,
    ) -> Result<(), VMError> {
        self.feynman_upgraded.store(false, Ordering::Relaxed);
        if let Some(chain_spec) = &self.chain_spec {
            if let Some(store) = &self.store
                && let Ok(Some(parent_header)) = store.get_block_header_by_hash(block.header.parent_hash)
            {
                BscBlockExecutor::apply_builtin_contract_upgrades_for_chain(
                    chain_spec,
                    &block.header,
                    &parent_header,
                    true,
                    db,
                    &NativeCrypto,
                )
                .map_err(|e| InternalError::Custom(e.to_string()))?;
            }
            db.bad_shared_storage_cache = BscBlockExecutor::build_bad_shared_storage_cache(
                chain_spec,
                &block.header,
                &block.body.transactions,
                &db.store,
                &NativeCrypto,
            );
        }
        Ok(())
    }

    fn on_before_replay_tx(
        &self,
        db: &mut ethrex_levm::db::gen_db::GeneralizedDatabase,
        header: &BlockHeader,
        tx: &Transaction,
        sender: Address,
    ) -> Result<(), VMError> {
        if let Some(chain_spec) = &self.chain_spec {
            HertzPatchManager::new(
                chain_spec.chain_id,
                chain_spec.is_hertz_fix_active_at_block(header.number),
            )
            .patch_before_tx(tx.hash(&NativeCrypto), db);
        }

        if is_system_transaction(tx, sender, header.coinbase) {
            if !self.feynman_upgraded.swap(true, Ordering::Relaxed)
                && let (Some(chain_spec), Some(store)) = (&self.chain_spec, &self.store)
                && let Ok(Some(parent_header)) = store.get_block_header_by_hash(header.parent_hash)
            {
                BscBlockExecutor::apply_builtin_contract_upgrades_for_chain(
                    chain_spec,
                    header,
                    &parent_header,
                    false,
                    db,
                    &NativeCrypto,
                )
                .map_err(|e| InternalError::Custom(e.to_string()))?;
            }

            // Two-stage `go-bsc` `distributeIncoming` transfer:
            // - `0x1002` (`distributeToSystem`): transfer only `tx.value()` (`block_reward >> 4`).
            // - `0x1000` (`distributeToValidator`, `tx.value() > 0`): sweep remaining `SYSTEM_ADDRESS`.
            // - `0x1001` (`slash`) / `0x2002` / zero-value `0x1000`: leave `SYSTEM_ADDRESS` untouched.
            let sys_bal = db
                .get_account(SYSTEM_ADDRESS)
                .map_err(|e| InternalError::Custom(e.to_string()))?
                .info
                .balance;
            let is_kepler = self
                .chain_spec
                .as_ref()
                .is_some_and(|s| s.is_kepler_active_at_timestamp(header.number, header.timestamp));
            let transfer_amount = if tx.to() == TxKind::Call(SYSTEM_REWARD_CONTRACT) {
                tx.value().min(sys_bal)
            } else if (tx.to() == TxKind::Call(VALIDATOR_CONTRACT) && !tx.value().is_zero())
                || (is_kepler && tx.to() == TxKind::Call(crate::system_contracts::SLASH_CONTRACT))
            {
                sys_bal
            } else {
                ethereum_types::U256::zero()
            };
            if !transfer_amount.is_zero() {
                db.get_account_mut(SYSTEM_ADDRESS)
                    .map_err(|e| InternalError::Custom(e.to_string()))?
                    .info
                    .balance = sys_bal.saturating_sub(transfer_amount);
                let coinbase_acc = db
                    .get_account_mut(header.coinbase)
                    .map_err(|e| InternalError::Custom(e.to_string()))?;
                coinbase_acc.info.balance =
                    coinbase_acc.info.balance.saturating_add(transfer_amount);
            }
        }
        Ok(())
    }

    fn on_after_replay_block(
        &self,
        db: &mut ethrex_levm::db::gen_db::GeneralizedDatabase,
        block: &ethrex_common::types::Block,
    ) -> Result<(), VMError> {
        if !self.feynman_upgraded.swap(true, Ordering::Relaxed)
            && let (Some(chain_spec), Some(store)) = (&self.chain_spec, &self.store)
            && let Ok(Some(parent_header)) = store.get_block_header_by_hash(block.header.parent_hash)
        {
            BscBlockExecutor::apply_builtin_contract_upgrades_for_chain(
                chain_spec,
                &block.header,
                &parent_header,
                false,
                db,
                &NativeCrypto,
            )
            .map_err(|e| InternalError::Custom(e.to_string()))?;
        }
        Ok(())
    }

    fn execute(
        &self,
        address: Address,
        calldata: &[u8],
        gas_remaining: &mut u64,
    ) -> Option<Result<Bytes, VMError>> {
        if address == ADDR_MILLI_TIMESTAMP && self.spec >= BscHardfork::Jenner {
            return Some(milli_timestamp::execute_milli_timestamp(
                self.milli_timestamp,
                self.timestamp_secs,
                calldata,
                gas_remaining,
            ));
        }

        if address == ADDR_P256VERIFY
            && self.spec >= BscHardfork::Haber
            && self.spec < BscHardfork::Osaka
        {
            return Some(Self::execute_haber_p256verify(calldata, gas_remaining));
        }

        let fun = self.resolve_revm_fn(address)?;
        let res = fun(calldata, *gas_remaining, 0);
        Some(into_levm_result(res, gas_remaining))
    }

    fn execute_stateful(
        &self,
        input: StatefulPrecompileInput<'_>,
        host: &mut dyn StatefulPrecompileHost,
    ) -> Option<StatefulPrecompileOutcome> {
        if self.spec < BscHardfork::Jenner {
            return None;
        }
        cas20::execute_cas20_stateful(input, host)
    }

    fn for_header(&self, header: &BlockHeader) -> Option<Arc<dyn CustomPrecompiles>> {
        let target_hash = header.hash();
        if self.bound_block_hash == Some(target_hash) {
            return None;
        }
        let chain_spec = self.chain_spec.as_ref()?;
        let ms = calculate_millisecond_timestamp(header);
        let mut next = Self::for_chain_block(
            chain_spec.clone(),
            header.number,
            header.timestamp,
            ms,
        );
        next.store = self.store.clone();
        next.explicit_prev_randao = self.explicit_prev_randao;
        next.bound_block_hash = Some(target_hash);
        Some(Arc::new(next))
    }

    fn with_explicit_prev_randao(
        &self,
        prev_randao: Option<H256>,
    ) -> Option<Arc<dyn CustomPrecompiles>> {
        let mut cloned = self.clone();
        cloned.explicit_prev_randao = prev_randao;
        Some(Arc::new(cloned))
    }

    fn configure_environment(
        &self,
        env: &mut Environment,
        header: &BlockHeader,
        tx: Option<&Transaction>,
        tx_to: Option<Address>,
        is_onchain_replay: bool,
    ) -> Result<(), VMError> {
        let is_nano = match &self.chain_spec {
            Some(spec) => spec.is_nano_active_at_block(header.number),
            None => self.is_nano,
        };
        env.fee_sink_override = Some(SYSTEM_ADDRESS);
        env.prev_randao = Some(
            self.explicit_prev_randao
                .unwrap_or_else(|| bsc_opcode_44_prev_randao(header.difficulty)),
        );
        env.eip7702_skip_authority = is_nano.then_some(blacklist::is_blacklisted);

        if is_onchain_replay
            && let Some(onchain_tx) = tx
            && is_system_transaction(onchain_tx, env.origin, header.coinbase)
        {
            env.is_bsc_system_tx = true;
            env.prohibit_coinbase_execution = false;
            return Ok(());
        }

        // Matches `go-bsc v1.8.3` `EVM.Run` (`core/vm/interpreter.go:96`:
        // `if evm.chainConfig.IsInBSC() && evm.Context.Coinbase.Cmp(contract.address) == 0`,
        // enforced across all Parlia forks identically to `BscBlockExecutor`) and
        // `StateTransition` (`NanoBlackList` sender/recipient check).
        env.prohibit_coinbase_execution = true;
        if !is_onchain_replay
            && is_nano
            && (blacklist::is_blacklisted(&env.origin)
                || tx_to.is_some_and(|to| blacklist::is_blacklisted(&to)))
        {
            return Err(InternalError::Custom("block blacklist account".to_string()).into());
        }
        Ok(())
    }
}

/// Returns the EIP-7910 `eth_config` precompile `name -> address` map matching `go-bsc v1.8.3`
/// (`vm.ActivePrecompiledContracts`) for the given [`BscHardfork`].
pub fn active_eth_config_precompiles(spec: BscHardfork) -> BTreeMap<String, Address> {
    let mut map = BTreeMap::new();
    for (name, id) in [
        ("ECREC", 0x01u16),
        ("SHA256", 0x02),
        ("RIPEMD160", 0x03),
        ("ID", 0x04),
        ("MODEXP", 0x05),
        ("BN254_ADD", 0x06),
        ("BN254_MUL", 0x07),
        ("BN254_PAIRING", 0x08),
        ("BLAKE2F", 0x09),
    ] {
        map.insert(name.to_string(), precompile_addr(id));
    }
    if spec >= BscHardfork::Cancun {
        map.insert("KZG_POINT_EVALUATION".to_string(), precompile_addr(0x0a));
    }
    if spec >= BscHardfork::Pascal {
        for (name, id) in [
            ("BLS12_G1ADD", 0x0bu16),
            ("BLS12_G1MSM", 0x0c),
            ("BLS12_G2ADD", 0x0d),
            ("BLS12_G2MSM", 0x0e),
            ("BLS12_PAIRING_CHECK", 0x0f),
            ("BLS12_MAP_FP_TO_G1", 0x10),
            ("BLS12_MAP_FP2_TO_G2", 0x11),
        ] {
            map.insert(name.to_string(), precompile_addr(id));
        }
    }
    if spec >= BscHardfork::Haber {
        map.insert("P256VERIFY".to_string(), ADDR_P256VERIFY);
    }

    let tm_name = if spec >= BscHardfork::Pasteur {
        "HEADER_VALIDATE_DEPRECATED"
    } else {
        "HEADER_VALIDATE"
    };
    map.insert(tm_name.to_string(), ADDR_TENDERMINT_HEADER);

    let iavl_name = if spec >= BscHardfork::Pasteur {
        "IAVL_MERKLE_PROOF_VALIDATE_DEPRECATED"
    } else if spec >= BscHardfork::Plato {
        "IAVL_MERKLE_PROOF_VALIDATE_PLATO"
    } else if spec >= BscHardfork::Planck {
        "IAVL_MERKLE_PROOF_VALIDATE_PLANCK"
    } else if spec >= BscHardfork::Moran {
        "IAVL_MERKLE_PROOF_VALIDATE_MORAN"
    } else {
        "IAVL_MERKLE_PROOF_VALIDATE"
    };
    map.insert(iavl_name.to_string(), ADDR_IAVL_PROOF);

    if spec >= BscHardfork::Luban {
        map.insert("BLS_SIGNATURE_VERIFY".to_string(), ADDR_BLS_VERIFY);
        let comet_name = if spec >= BscHardfork::Pasteur {
            "COMET_BFT_LIGHT_BLOCK_VALIDATE_PASTEUR"
        } else if spec >= BscHardfork::Hertz {
            "COMET_BFT_LIGHT_BLOCK_VALIDATE_HERTZ"
        } else {
            "COMET_BFT_LIGHT_BLOCK_VALIDATE"
        };
        map.insert(comet_name.to_string(), ADDR_COMETBFT);
    }
    if spec >= BscHardfork::Feynman {
        map.insert("VERIFY_DOUBLE_SIGN_EVIDENCE".to_string(), ADDR_DOUBLE_SIGN);
        map.insert("SECP256K1_SIGNATURE_RECOVER".to_string(), ADDR_TM_SECP256K1);
    }
    if spec >= BscHardfork::Jenner {
        map.insert("MILLI_TIMESTAMP".to_string(), ADDR_MILLI_TIMESTAMP);
    }
    if spec >= BscHardfork::Hooke {
        map.insert("MLDSA65VERIFY".to_string(), ADDR_MLDSA65_VERIFY);
        map.insert("SLHDSASHA2128SVERIFY".to_string(), ADDR_SLHDSA_VERIFY);
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::BTreeMap, sync::Arc};

    use ethereum_types::U256;
    use ethrex_blockchain::vm::StoreVmDatabase;
    use ethrex_common::types::{
        Fork, Genesis, GenesisAccount, LegacyTransaction, Transaction, TxKind,
    };
    use ethrex_levm::{EVMConfig, db::gen_db::GeneralizedDatabase, vm::VMType};
    use ethrex_storage::{EngineType, Store};
    use ethrex_vm::{TxResult, backends::levm::LEVM};
    use ml_dsa::{Keypair, MlDsa65, Signer};
    use slh_dsa::Sha2_128s;

    #[test]
    fn test_fork_gated_custom_precompile_activation() {
        let pre_luban = BscCustomPrecompiles::new(BscHardfork::Planck, 1_680_000_000, 0);
        assert_eq!(pre_luban.is_precompile(&ADDR_TENDERMINT_HEADER), Some(true));
        assert_eq!(pre_luban.is_precompile(&ADDR_BLS_VERIFY), Some(false));
        assert_eq!(pre_luban.is_precompile(&ADDR_DOUBLE_SIGN), Some(false));
        assert_eq!(pre_luban.is_precompile(&ADDR_MILLI_TIMESTAMP), Some(false));

        let haber = BscCustomPrecompiles::new(BscHardfork::Haber, 1_720_000_000, 0);
        assert_eq!(haber.is_precompile(&ADDR_P256VERIFY), Some(true));
        let mut gas = 4_000;
        let out = haber.execute(ADDR_P256VERIFY, &[0u8; 10], &mut gas).unwrap().unwrap();
        assert!(out.is_empty());
        assert_eq!(gas, 4_000 - HABER_P256VERIFY_GAS);

        let jenner = BscCustomPrecompiles::new(BscHardfork::Jenner, 1_790_000_000, 1_790_000_000_450);
        assert_eq!(jenner.is_precompile(&ADDR_MILLI_TIMESTAMP), Some(true));
        assert_eq!(jenner.is_precompile(&ADDR_MLDSA65_VERIFY), Some(false));
        assert_eq!(jenner.is_precompile(&ADDR_SLHDSA_VERIFY), Some(false));
        assert!(!jenner.warm_addresses().contains(&ADDR_MLDSA65_VERIFY));
        assert!(!jenner.warm_addresses().contains(&ADDR_SLHDSA_VERIFY));
        // On Osaka/Jenner+, 0x100 defers (`None`) to standard EIP-7951 6900-gas P256VERIFY in LEVM
        assert_eq!(jenner.is_precompile(&ADDR_P256VERIFY), None);

        // Pasteur+ deprecates 0x64 & 0x65 (burns gas via PrecompileFault)
        let mut gas = 10_000;
        let res = jenner.execute(ADDR_TENDERMINT_HEADER, &[], &mut gas).unwrap();
        assert!(res.is_err());
        assert_eq!(gas, 0);

        let hooke = BscCustomPrecompiles::new(BscHardfork::Hooke, 1_798_000_000, 1_798_000_000_450);
        assert_eq!(hooke.is_precompile(&ADDR_MLDSA65_VERIFY), Some(true));
        assert_eq!(hooke.is_precompile(&ADDR_SLHDSA_VERIFY), Some(true));
        assert!(hooke.warm_addresses().contains(&ADDR_MLDSA65_VERIFY));
        assert!(hooke.warm_addresses().contains(&ADDR_SLHDSA_VERIFY));
    }

    #[tokio::test]
    async fn hooke_routes_static_calls_at_activation_in_levm() {
        let caller = Address::from_low_u64_be(0xCAFE);
        let router_71 = Address::from_low_u64_be(0x9071);
        let router_72 = Address::from_low_u64_be(0x9072);

        // Router bytecode copying embedded `payload` from code offset `0x20` (avoiding EIP-7623
        // calldata floor clamping), forwarding it via `STATICCALL` to `target_byte` (`0x71`/`0x72`),
        // and returning `RETURNDATASIZE` bytes back to the caller.
        let build_forwarder = |target_byte: u8, payload: &[u8]| -> Bytes {
            let len = payload.len() as u16;
            let [hi, lo] = len.to_be_bytes();
            let mut code = vec![
                0x61, hi, lo, // 00..02: PUSH2 len
                0x60, 0x20, // 03..04: PUSH1 0x20 (code offset)
                0x5f, // 05: PUSH0 (destOffset)
                0x39, // 06: CODECOPY(0, 0x20, len)
                0x5f, // 07: PUSH0 (retSize)
                0x5f, // 08: PUSH0 (retOffset)
                0x61, hi, lo, // 09..0b: PUSH2 len (argsSize)
                0x5f, // 0c: PUSH0 (argsOffset)
                0x60, target_byte, // 0d..0e: PUSH1 target (0x71 or 0x72)
                0x5a, // 0f: GAS
                0xfa, // 10: STATICCALL(gas, target, 0, len, 0, 0)
                0x15, // 11: ISZERO
                0x60, 0x1c, // 12..13: PUSH1 0x1c
                0x57, // 14: JUMPI -> revert
                0x3d, // 15: RETURNDATASIZE
                0x5f, // 16: PUSH0
                0x5f, // 17: PUSH0
                0x3e, // 18: RETURNDATACOPY(0, 0, returndatasize)
                0x3d, // 19: RETURNDATASIZE
                0x5f, // 1a: PUSH0
                0xf3, // 1b: RETURN(0, returndatasize)
                0x5b, // 1c: JUMPDEST
                0x5f, 0x5f, 0xfd, // 1d..1f: REVERT(0, 0)
            ];
            assert_eq!(code.len(), 0x20);
            code.extend_from_slice(payload);
            Bytes::from(code)
        };

        let message = [0x42u8; 32];
        let ml_key = ml_dsa::SigningKey::<MlDsa65>::from_seed(&[0x31; 32].into());
        let ml_sig = ml_key.sign(&message);
        let ml_input = [
            ml_key.verifying_key().encode().as_slice(),
            &message,
            ml_sig.encode().as_slice(),
        ]
        .concat();

        let slh_key = slh_dsa::SigningKey::<Sha2_128s>::slh_keygen_internal(
            &[0x41; 16],
            &[0x42; 16],
            &[0x43; 16],
        );
        let slh_sig = slh_key.try_sign_with_context(&message, &[], None).unwrap();
        let slh_input = [
            slh_key.verifying_key().to_bytes().as_slice(),
            &message,
            slh_sig.to_bytes().as_slice(),
        ]
        .concat();

        let code_71 = build_forwarder(0x71, &ml_input);
        let code_72 = build_forwarder(0x72, &slh_input);

        let run_case = |spec: BscHardfork, to: Address, code_on_target: Option<Bytes>| {
            let code_71 = code_71.clone();
            let code_72 = code_72.clone();
            async move {
                let mut store = Store::new("", EngineType::InMemory).unwrap();
                let mut alloc = BTreeMap::new();
                alloc.insert(
                    caller,
                    GenesisAccount {
                        code: Bytes::new(),
                        storage: Default::default(),
                        balance: U256::from(u64::MAX),
                        nonce: 0,
                    },
                );
                alloc.insert(
                    router_71,
                    GenesisAccount {
                        code: code_71,
                        storage: Default::default(),
                        balance: U256::zero(),
                        nonce: 1,
                    },
                );
                alloc.insert(
                    router_72,
                    GenesisAccount {
                        code: code_72,
                        storage: Default::default(),
                        balance: U256::zero(),
                        nonce: 1,
                    },
                );
                if let Some(target_code) = code_on_target {
                    for target in [ADDR_MLDSA65_VERIFY, ADDR_SLHDSA_VERIFY] {
                        alloc.insert(
                            target,
                            GenesisAccount {
                                code: target_code.clone(),
                                storage: Default::default(),
                                balance: U256::zero(),
                                nonce: 1,
                            },
                        );
                    }
                }
                let genesis = Genesis {
                    alloc,
                    timestamp: 1_800_000_000,
                    gas_limit: 100_000_000,
                    base_fee_per_gas: Some(0),
                    ..Default::default()
                };
                store.add_initial_state(genesis).await.unwrap();
                let header = store.get_block_header(0).unwrap().unwrap();
                let vm_db: ethrex_vm::DynVmDatabase =
                    Box::new(StoreVmDatabase::new(store, header.clone()).unwrap());
                let mut db = GeneralizedDatabase::new(Arc::new(vm_db));
                db.custom_precompiles = Some(Arc::new(BscCustomPrecompiles::new(
                    spec,
                    1_800_000_000,
                    1_800_000_000_000,
                )));

                let tx = Transaction::LegacyTransaction(LegacyTransaction {
                    nonce: 0,
                    gas_price: U256::zero(),
                    gas: 500_000,
                    to: TxKind::Call(to),
                    value: U256::zero(),
                    data: Bytes::new(),
                    ..Default::default()
                });
                let evm_cfg = EVMConfig::new(Fork::Osaka, EVMConfig::canonical_values(Fork::Osaka));
                let mut env =
                    LEVM::setup_tx_env(&tx, caller, &header, evm_cfg, 97, VMType::L1, None)
                        .unwrap();
                env.disable_nonce_check = true;
                let report = LEVM::execute_tx_with_env(
                    &tx,
                    env,
                    &mut db,
                    VMType::L1,
                    &ethrex_crypto::NativeCrypto,
                    None,
                )
                .unwrap();
                assert!(matches!(report.result, TxResult::Success));
                (report.gas_used, report.output)
            }
        };

        let mut valid_word = [0u8; 32];
        valid_word[31] = 1;

        for (router, precompile_gas) in [
            (router_71, pq::MLDSA65_VERIFY_GAS),
            (router_72, pq::SLHDSA_SHA2_128S_VERIFY_GAS),
        ] {
            // 1. Empty account at 0x71 / 0x72: Jenner treats as cold empty EOA (2600 gas, empty output);
            //    Hooke EIP-2929 pre-warms (-2500 cold->warm) + charges fixed precompile gas + 1-word RETURNDATACOPY (+3 gas).
            let (jenner_gas, jenner_out) = run_case(BscHardfork::Jenner, router, None).await;
            let (hooke_gas, hooke_out) = run_case(BscHardfork::Hooke, router, None).await;
            assert!(jenner_out.is_empty());
            assert_eq!(hooke_out.as_ref(), &valid_word);
            assert_eq!(hooke_gas - jenner_gas, precompile_gas - 2_500 + 3);

            // 2. Deployed `PUSH0 PUSH0 RETURN` (`0x5f5ff3`) at 0x71 / 0x72:
            //    Jenner runs account bytecode (empty return); Hooke routes directly to BEP-736 precompile.
            let dummy_code = Some(Bytes::from_static(&[0x5f, 0x5f, 0xf3]));
            let (_, jenner_code_out) =
                run_case(BscHardfork::Jenner, router, dummy_code.clone()).await;
            let (_, hooke_code_out) = run_case(BscHardfork::Hooke, router, dummy_code).await;
            assert!(jenner_code_out.is_empty());
            assert_eq!(hooke_code_out.as_ref(), &valid_word);
        }
    }

    #[test]
    fn test_chapel_gibbs_vs_mainnet_gibbs_nano_moran_precompiles() {
        let chapel = crate::chainspec::bsc_chapel::bsc_testnet();
        let mainnet = crate::chainspec::bsc::bsc_mainnet();

        // Chapel block 23,000,000: post-Gibbs (22.80M), pre-Nano (23.48M), pre-Moran (23.60M).
        let chapel_gibbs = BscCustomPrecompiles::for_block(&chapel, 23_000_000, 1_665_000_000, 0);
        assert_eq!(chapel_gibbs.spec, BscHardfork::Gibbs);
        assert!(!chapel_gibbs.is_nano);
        assert!(!chapel_gibbs.is_moran);
        assert_eq!(
            chapel_gibbs.resolve_revm_fn(ADDR_IAVL_PROOF).unwrap() as usize,
            iavl::IAVL_PROOF_VALIDATION.fun as usize
        );

        // Mainnet block 24,000,000: post-Nano (21.96M), post-Moran (22.10M), post-Gibbs (23.84M).
        let mainnet_gibbs = BscCustomPrecompiles::for_block(&mainnet, 24_000_000, 1_671_000_000, 0);
        assert_eq!(mainnet_gibbs.spec, BscHardfork::Gibbs);
        assert!(mainnet_gibbs.is_nano);
        assert!(mainnet_gibbs.is_moran);
        assert_eq!(
            mainnet_gibbs.resolve_revm_fn(ADDR_IAVL_PROOF).unwrap() as usize,
            iavl::IAVL_PROOF_VALIDATION_MORAN.fun as usize
        );
    }

    #[test]
    fn test_needs_bad_shared_storage_and_two_stage_replay_transfer() {
        assert!(HertzPatchManager::needs_bad_shared_storage(56, 33_851_236));
        assert!(!HertzPatchManager::needs_bad_shared_storage(56, 33_851_237));
        assert!(HertzPatchManager::needs_bad_shared_storage(97, 35_547_779));
        assert!(HertzPatchManager::needs_bad_shared_storage(97, 35_548_081));
        assert!(!HertzPatchManager::needs_bad_shared_storage(97, 35_548_082));
    }

    #[tokio::test]
    async fn on_before_replay_tx_uses_two_stage_system_address_transfer() {
        let store = ethrex_storage::Store::new("", ethrex_storage::EngineType::InMemory).unwrap();
        let coinbase = Address::from_low_u64_be(0xbbbb);
        let mut alloc = BTreeMap::new();
        alloc.insert(
            SYSTEM_ADDRESS,
            GenesisAccount {
                code: Default::default(),
                storage: Default::default(),
                balance: U256::from(1_600u64),
                nonce: 0,
            },
        );
        let genesis = Genesis {
            alloc,
            timestamp: 1_700_000_000,
            gas_limit: 30_000_000,
            base_fee_per_gas: Some(0),
            ..Default::default()
        };
        let mut store = store;
        store.add_initial_state(genesis).await.unwrap();
        let mut header = store.get_block_header(0).unwrap().unwrap();
        header.coinbase = coinbase;
        let vm_db: ethrex_vm::DynVmDatabase =
            Box::new(StoreVmDatabase::new(store, header.clone()).unwrap());
        let mut db = GeneralizedDatabase::new(Arc::new(vm_db));
        let precompiles = BscCustomPrecompiles::new(BscHardfork::Hertz, 1_700_000_003, 0);

        let mk_sys_tx = |to: Address, value: U256| {
            Transaction::LegacyTransaction(LegacyTransaction {
                gas_price: U256::zero(),
                gas: u64::MAX / 2,
                to: TxKind::Call(to),
                value,
                ..Default::default()
            })
        };

        // 1. Slash (0x1001) must NOT drain SYSTEM_ADDRESS.
        let slash_tx = mk_sys_tx(crate::system_contracts::SLASH_CONTRACT, U256::zero());
        precompiles
            .on_before_replay_tx(&mut db, &header, &slash_tx, coinbase)
            .unwrap();
        assert_eq!(db.get_account(SYSTEM_ADDRESS).unwrap().info.balance, U256::from(1_600u64));
        assert_eq!(db.get_account(coinbase).unwrap().info.balance, U256::zero());

        // 2. distributeToSystem (0x1002) moves only tx.value() (100).
        let sys_reward_tx = mk_sys_tx(SYSTEM_REWARD_CONTRACT, U256::from(100u64));
        precompiles
            .on_before_replay_tx(&mut db, &header, &sys_reward_tx, coinbase)
            .unwrap();
        assert_eq!(db.get_account(SYSTEM_ADDRESS).unwrap().info.balance, U256::from(1_500u64));
        assert_eq!(db.get_account(coinbase).unwrap().info.balance, U256::from(100u64));

        // 3. distributeToValidator (0x1000, value > 0) sweeps remaining 1,500.
        let val_reward_tx = mk_sys_tx(crate::system_contracts::VALIDATOR_CONTRACT, U256::from(1_500u64));
        precompiles
            .on_before_replay_tx(&mut db, &header, &val_reward_tx, coinbase)
            .unwrap();
        assert_eq!(db.get_account(SYSTEM_ADDRESS).unwrap().info.balance, U256::zero());
        assert_eq!(db.get_account(coinbase).unwrap().info.balance, U256::from(1_600u64));
    }
}
