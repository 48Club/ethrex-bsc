//! BSC Mainnet (chainId 56) chain specification.

use std::str::FromStr;

use ethereum_types::H256;

use crate::{
    chainspec::{BscChainSpec, ParliaParams},
    hardforks::BscHardfork,
};

pub const BSC_MAINNET_CHAIN_ID: u64 = 56;
pub const BSC_MAINNET_GENESIS_HASH: &str =
    "0x0d21840abff46b96c84b2ac9e10e4f5cdaeb5693cb665db62a2f3b02d2d57b5b";

pub fn bsc_mainnet() -> BscChainSpec {
    let spec = BscChainSpec::from_raw_genesis_and_hardforks(
        include_str!("genesis.json"),
        BscHardfork::bsc_mainnet(),
        ParliaParams { period: 3, epoch: 200 },
    )
    .expect("valid BSC Mainnet genesis.json");

    debug_assert_eq!(
        spec.genesis_hash(),
        H256::from_str(BSC_MAINNET_GENESIS_HASH).unwrap(),
        "BSC Mainnet genesis hash mismatch"
    );
    spec
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethrex_common::H32;

    #[test]
    fn mainnet_genesis_hash_and_fork_ids_match_reth_bsc() {
        let spec = bsc_mainnet();
        assert_eq!(
            spec.genesis_hash(),
            H256::from_str(BSC_MAINNET_GENESIS_HASH).unwrap()
        );

        // Maxwell fork head (block 40_000_000, ts 1751250600) -> 0x098d24ac, next Fermi 1768357800
        let maxwell_fid = spec.fork_id_at(40_000_000, 1_751_250_600);
        assert_eq!(maxwell_fid.fork_hash, H32::from_slice(&hex::decode("098d24ac").unwrap()));
        assert_eq!(maxwell_fid.fork_next, 1_768_357_800);

        // Fermi -> 0x4d518ce1, next Osaka/Mendel 1777343400
        let fermi_fid = spec.fork_id_at(50_000_000, 1_768_357_800);
        assert_eq!(fermi_fid.fork_hash, H32::from_slice(&hex::decode("4d518ce1").unwrap()));
        assert_eq!(fermi_fid.fork_next, 1_777_343_400);

        // Osaka/Mendel -> 0x808e16a3, next Pasteur 1787625000
        let mendel_fid = spec.fork_id_at(60_000_000, 1_777_343_400);
        assert_eq!(mendel_fid.fork_hash, H32::from_slice(&hex::decode("808e16a3").unwrap()));
        assert_eq!(mendel_fid.fork_next, 1_787_625_000);

        // Pasteur -> 0xd38cc282, next Jenner 1796697000
        let pasteur_fid = spec.fork_id_at(70_000_000, 1_787_625_000);
        assert_eq!(pasteur_fid.fork_hash, H32::from_slice(&hex::decode("d38cc282").unwrap()));
        assert_eq!(pasteur_fid.fork_next, 1_796_697_000);

        // Jenner -> 0x23d35e07, next 0
        let jenner_fid = spec.fork_id_at(80_000_000, 1_796_697_000);
        assert_eq!(jenner_fid.fork_hash, H32::from_slice(&hex::decode("23d35e07").unwrap()));
        assert_eq!(jenner_fid.fork_next, 0);
    }
}
