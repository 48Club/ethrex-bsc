//! BSC Rialto Qanet (chainId 714) chain specification.

use std::str::FromStr;

use ethereum_types::H256;

use crate::{
    chainspec::{BscChainSpec, ParliaParams},
    hardforks::BscHardfork,
};

pub const RIALTO_CHAIN_ID: u64 = 714;
pub const BSC_RIALTO_GENESIS_HASH: &str =
    "0x5b8930564626c76d8f30d4ec583166291a3d876122b48c84de3d33729ccb43ff";

pub fn bsc_qanet() -> BscChainSpec {
    let spec = BscChainSpec::from_raw_genesis_and_hardforks(
        include_str!("genesis_rialto.json"),
        BscHardfork::bsc_qanet(),
        ParliaParams { period: 3, epoch: 200 },
    )
    .expect("valid BSC Rialto genesis_rialto.json");

    debug_assert_eq!(
        spec.genesis_hash(),
        H256::from_str(BSC_RIALTO_GENESIS_HASH).unwrap(),
        "BSC Rialto genesis hash mismatch"
    );
    spec
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rialto_genesis_hash_matches_reth_bsc() {
        let spec = bsc_qanet();
        assert_eq!(
            spec.genesis_hash(),
            H256::from_str(BSC_RIALTO_GENESIS_HASH).unwrap()
        );
    }
}
