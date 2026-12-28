//! BSC Chapel Testnet (chainId 97) chain specification.

use std::str::FromStr;

use ethereum_types::H256;

use crate::{
    chainspec::{BscChainSpec, ParliaParams},
    hardforks::BscHardfork,
};

pub const BSC_CHAPEL_CHAIN_ID: u64 = 97;
pub const BSC_CHAPEL_GENESIS_HASH: &str =
    "0x6d3c66c5357ec91d5c43af47e234a939b22557cbb552dc45bebbceeed90fbe34";

pub fn bsc_testnet() -> BscChainSpec {
    let spec = BscChainSpec::from_raw_genesis_and_hardforks(
        include_str!("genesis_chapel.json"),
        BscHardfork::bsc_testnet(),
        ParliaParams { period: 3, epoch: 200 },
    )
    .expect("valid BSC Chapel genesis_chapel.json");

    debug_assert_eq!(
        spec.genesis_hash(),
        H256::from_str(BSC_CHAPEL_GENESIS_HASH).unwrap(),
        "BSC Chapel genesis hash mismatch"
    );
    spec
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethrex_common::H32;

    #[test]
    fn chapel_genesis_hash_and_final_fork_id_match_reth_bsc() {
        let spec = bsc_testnet();
        assert_eq!(
            spec.genesis_hash(),
            H256::from_str(BSC_CHAPEL_GENESIS_HASH).unwrap()
        );

        let jenner_fid = spec.fork_id_at(90_000_000, 1_793_241_000);
        assert_eq!(jenner_fid.fork_hash, H32::from_slice(&hex::decode("283fedb7").unwrap()));
        assert_eq!(jenner_fid.fork_next, 1_797_834_600);

        let hooke_fid = spec.fork_id_at(90_000_000, 1_797_834_600);
        assert_eq!(hooke_fid.fork_hash, H32::from_slice(&hex::decode("c250d904").unwrap()));
        assert_eq!(hooke_fid.fork_next, 0);
    }
}
