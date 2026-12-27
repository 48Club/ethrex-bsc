//! Parlia Proof-of-Staked-Authority (PoSA) & Plato BLS Fast Finality consensus engine.

pub mod bls_signer;
pub mod consensus;
pub mod constants;
pub mod error;
pub mod forkchoice_rule;
pub mod go_rng;
pub mod provider;
pub mod snapshot;
pub mod util;
pub mod validation;
pub mod vote;
pub mod vote_pool;

pub use bls_signer::BlsSigner;
pub use consensus::Parlia;
pub use constants::*;
pub use error::ParliaConsensusError;
pub use forkchoice_rule::{BscForkChoiceRule, HeaderForForkchoice};
pub use provider::{DbSnapshotProvider, SnapshotProvider};
pub use snapshot::{CHECKPOINT_INTERVAL, EpochTransitionData, Snapshot, ValidatorInfo};
pub use validation::HeaderVerifier;
pub use vote::{VoteAddress, VoteAttestation, VoteData, VoteEnvelope, VoteSignature};
pub use vote_pool::{VoteInsertOutcome, VotePool};
