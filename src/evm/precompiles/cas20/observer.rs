//! Completed-call observer hook for BEP-702 CAS20 precompile calls, including simulations
//! and calls later reverted by an outer frame.

use std::time::Duration;

use super::Kind;

/// How a call ended, as the EVM sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallStatus {
    Return,
    Revert,
    OutOfGas,
    Fatal,
}

#[allow(dead_code)]
impl CallStatus {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Return => "return",
            Self::Revert => "revert",
            Self::OutOfGas => "out_of_gas",
            Self::Fatal => "fatal",
        }
    }
}

/// What one call did. Counted during execution, reported once at the end.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CallStats {
    pub sloads: u32,
    pub sstores: u32,
    /// Hashes paid for, not computed: a permit prepays several before hashing.
    pub keccaks: u32,
    /// Entries of announce bundles and initCalls arrays dispatched.
    pub internal_calls: u32,
    pub internal_call_bytes: u64,
    /// The variant of a token this call created, if it created one.
    pub created: Option<u8>,
}

/// One finished call.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug)]
pub struct CallRecord {
    pub kind: Kind,
    /// Fixed index into `sigs::SELECTOR_NAMES`, including unknown and short calldata.
    pub selector: usize,
    pub status: CallStatus,
    pub gas_used: u64,
    pub elapsed: Duration,
    pub stats: CallStats,
}

/// Receives finished CAS20 calls. Implementations must be cheap and must not
/// panic: they run inside block execution.
pub trait Cas20Observer: Clone + Send + Sync + 'static {
    fn enabled(&self) -> bool {
        true
    }
    fn record_call(&self, call: &CallRecord);
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct NodeObserver;

impl Cas20Observer for NodeObserver {
    fn enabled(&self) -> bool {
        false
    }
    fn record_call(&self, _call: &CallRecord) {}
}
