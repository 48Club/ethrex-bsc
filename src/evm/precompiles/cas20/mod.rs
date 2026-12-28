//! CAS20 stateful precompiles (BEP-702), enabled at Jenner.
//! Routes the factory, registries and `0xCA52…` token addresses by prefix.
//! Ported from go-bsc's core/vm/cas20*.go and bnb-chain/reth-bsc; `sigs` and the fixture pin
//! selectors and storage layout.

mod abi;
mod activation;
mod admin;
mod asset;
pub(crate) mod ctx;
mod errors;
mod factory;
pub mod info;
mod memo;
mod metadata;
mod observer;
mod permit;
mod policy;
mod sigs;
mod stablecoin;
mod storage;
mod token;

#[cfg(test)]
mod test_host;
#[cfg(test)]
mod tests;

use std::time::Instant;

use alloy_primitives::{address, Address, Bytes, B256, U256};
use ethrex_vm::{StatefulPrecompileHost, StatefulPrecompileInput, StatefulPrecompileOutcome};

use crate::hardforks::BscHardfork;

use self::{
    ctx::{had_no_code, Ctx, Frame, LevmHostAdapter},
    errors::{complete, rev, Cas20Err, Outcome, R},
    observer::{CallRecord, Cas20Observer, NodeObserver},
    sigs::{ERR_NON_PAYABLE, FEATURE_ASSET, FEATURE_STABLECOIN, MARKER_CODE_HASH},
    token::Token,
};

#[cfg(test)]
use self::observer::CallStats;

/// Opens every CAS20 token address.
pub(crate) const MARKER_PREFIX: [u8; 2] = [0xca, 0x52];

pub(crate) const VARIANT_ASSET: u8 = 0x00;
pub(crate) const VARIANT_STABLECOIN: u8 = 0x01;
pub(crate) const VARIANT_MAX: u8 = VARIANT_STABLECOIN;

pub const FACTORY_ADDRESS: Address = address!("CA5F000000000000000000000000000000000000");
pub const ACTIVATION_REGISTRY_ADDRESS: Address =
    address!("7020000000000000000000000000000000000001");
pub const POLICY_REGISTRY_ADDRESS: Address = address!("7020000000000000000000000000000000000002");

/// Undeployable under EIP-3541; nonempty code prevents EIP-161 account clearing.
pub const MARKER_CODE: [u8; 1] = [0xEF];

/// type(uint128).max: the supply cap a token is created with.
pub(crate) const NO_SUPPLY_CAP: U256 = U256::from_limbs([u64::MAX, u64::MAX, 0, 0]);

pub fn marker_bytecode() -> Bytes {
    Bytes::from_static(&MARKER_CODE)
}

/// byte[0:2] == 0xCA52 and byte[2:10] all zero.
pub fn is_cas20_address(addr: Address) -> bool {
    addr[0] == MARKER_PREFIX[0]
        && addr[1] == MARKER_PREFIX[1]
        && addr[2..10].iter().all(|&b| b == 0)
}

/// One entry per ordinal, so routing and feature gating cannot disagree.
pub(crate) fn variant_feature(variant: u8) -> Option<B256> {
    match variant {
        VARIANT_ASSET => Some(FEATURE_ASSET),
        VARIANT_STABLECOIN => Some(FEATURE_STABLECOIN),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Factory,
    Policy,
    Activation,
    Asset,
    Stablecoin,
}

impl Kind {
    /// The name go-bsc reports for the precompile.
    pub const fn name(self) -> &'static str {
        match self {
            Kind::Factory => "CAS20Factory",
            Kind::Policy => "CAS20PolicyRegistry",
            Kind::Activation => "CAS20ActivationRegistry",
            Kind::Asset => "CAS20Asset",
            Kind::Stablecoin => "CAS20Stablecoin",
        }
    }
}

/// Leaves fork gating to the caller.
fn resolve(addr: Address) -> Option<Kind> {
    match [addr[0], addr[1]] {
        [0xca, 0x52] if is_cas20_address(addr) => match addr[10] {
            VARIANT_ASSET => Some(Kind::Asset),
            VARIANT_STABLECOIN => Some(Kind::Stablecoin),
            _ => None,
        },
        [0xca, 0x5f] if addr == FACTORY_ADDRESS => Some(Kind::Factory),
        [0x70, 0x20] => match addr {
            POLICY_REGISTRY_ADDRESS => Some(Kind::Policy),
            ACTIVATION_REGISTRY_ADDRESS => Some(Kind::Activation),
            _ => None,
        },
        _ => None,
    }
}

#[inline]
pub fn is_cas20_precompile(address: Address) -> bool {
    resolve(address).is_some()
}

#[inline]
pub fn is_cas20_precompile_h160(address: &ethereum_types::Address) -> bool {
    resolve(Address::from_slice(address.as_bytes())).is_some()
}

/// Lightweight prefix lookup helper used by fork routing checks.
#[derive(Clone, Copy, Debug)]
pub struct Cas20Lookup {
    active: bool,
}

impl Cas20Lookup {
    pub const fn new(spec: BscHardfork) -> Self {
        Self {
            active: (spec as u8) >= (BscHardfork::Jenner as u8),
        }
    }

    pub fn lookup(&self, address: &Address) -> Option<Kind> {
        if !self.active {
            return None;
        }
        resolve(*address)
    }
}

/// Executes a BEP-702 CAS20 precompile call against [`StatefulPrecompileHost`].
pub fn execute_cas20_stateful(
    input: StatefulPrecompileInput<'_>,
    host: &mut dyn StatefulPrecompileHost,
) -> Option<StatefulPrecompileOutcome> {
    execute_cas20_stateful_with_observer(&NodeObserver, input, host)
}

pub(crate) fn execute_cas20_stateful_with_observer<O: Cas20Observer>(
    observer: &O,
    input: StatefulPrecompileInput<'_>,
    host: &mut dyn StatefulPrecompileHost,
) -> Option<StatefulPrecompileOutcome> {
    let self_addr = Address::from_slice(input.bytecode_address.as_bytes());
    let kind = resolve(self_addr)?;
    let started = observer.enabled().then(Instant::now);
    let caller = Address::from_slice(input.caller.as_bytes());
    let value = U256::from_be_bytes(input.value.to_big_endian());

    let mut adapter = LevmHostAdapter(host);
    let mut frame = Frame::new(&mut adapter, input.gas_limit);
    let ctx = Ctx {
        frame: &mut frame,
        self_addr,
        caller,
        read_only: input.is_static,
        direct_call: input.is_direct_call,
        value,
        admin_renounced: false,
    };
    let result = execute(kind, ctx, input.data);
    let (outcome, used, refund) = complete(&mut frame, result);
    if let Some(started) = started {
        observer.record_call(&CallRecord {
            kind,
            selector: sigs::selector_index(input.data),
            status: outcome.status(),
            gas_used: used,
            elapsed: started.elapsed(),
            stats: frame.stats,
        });
    }
    Some(match outcome {
        Outcome::Return(bytes) => StatefulPrecompileOutcome::Return {
            output: bytes::Bytes::from(bytes),
            gas_used: used,
            gas_refund: refund,
        },
        Outcome::Revert(bytes) => StatefulPrecompileOutcome::Revert {
            output: bytes::Bytes::from(bytes),
            gas_used: used,
        },
        Outcome::OutOfGas => StatefulPrecompileOutcome::OutOfGas,
        Outcome::Fatal(msg) => StatefulPrecompileOutcome::Fatal(msg),
    })
}

/// One CAS20 call, from the entry prologue to the exit shape, over any host state.
fn execute(kind: Kind, mut ctx: Ctx<'_, '_>, data: &[u8]) -> R<Vec<u8>> {
    if !ctx.direct_call {
        return Err(Cas20Err::DelegateCall);
    }
    if !ctx.value.is_zero() {
        return Err(rev(ERR_NON_PAYABLE, &[]));
    }
    if !ctx.charge_calldata(data) {
        return Err(Cas20Err::OutOfGas);
    }
    match kind {
        Kind::Factory => factory::run_factory(&mut ctx, data),
        Kind::Policy => policy::run_policy(&mut ctx, data),
        Kind::Activation => activation::run_activation(&mut ctx, data),
        Kind::Asset | Kind::Stablecoin => {
            let address = ctx.self_addr;
            if !initialized_metered(&mut ctx, address) {
                return Err(errors::revert());
            }
            let decimals = if kind == Kind::Stablecoin { 6 } else { 0 };
            let mut token = Token::new(ctx, decimals);
            if kind == Kind::Asset {
                asset::asset_dispatch(&mut token, data)
            } else {
                stablecoin::stablecoin_dispatch(&mut token, data)
            }
        }
    }
}

/// Exact-hash, not non-empty: foreign code is not a token.
pub(crate) fn initialized_metered(ctx: &mut Ctx<'_, '_>, addr: Address) -> bool {
    match ctx.charge_account_access(addr) {
        Some(hash) => hash == MARKER_CODE_HASH,
        None => false,
    }
}

/// Any code counts, not just the sentinel: overwriting foreign code would destroy it.
pub(crate) fn address_occupied(ctx: &mut Ctx<'_, '_>, addr: Address) -> bool {
    match ctx.charge_account_access(addr) {
        // True is the safe answer when the frame can no longer pay to find out.
        None => true,
        Some(hash) => !had_no_code(hash),
    }
}
