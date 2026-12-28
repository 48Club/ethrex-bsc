//! Chain specification parser supporting named BSC chains (`bsc`, `bsc-testnet`, `bsc-qanet`,
//! `local`, `dev`) and custom `genesis.json` files or inline JSON strings.

use std::{path::Path, sync::Arc};

use serde_json::Value;

use crate::{
    chainspec::{
        BscChainSpec, ParliaParams, bsc::bsc_mainnet, bsc_chapel::bsc_testnet,
        bsc_rialto::bsc_qanet, bsc_local,
    },
    hardforks::{BscHardfork, ChainHardforks, EthereumHardfork, ForkCondition},
};

pub const SUPPORTED_CHAINS: &[&str] = &[
    "bsc",
    "mainnet",
    "bsc-testnet",
    "chapel",
    "testnet",
    "bsc-qanet",
    "rialto",
    "qanet",
    "local",
    "dev",
];

/// Parses a `--chain` CLI value into an [`Arc<BscChainSpec>`].
pub fn chain_value_parser(s: &str) -> eyre::Result<Arc<BscChainSpec>> {
    match s {
        "bsc" | "mainnet" => Ok(Arc::new(bsc_mainnet())),
        "bsc-testnet" | "chapel" | "testnet" => Ok(Arc::new(bsc_testnet())),
        "bsc-qanet" | "rialto" | "qanet" => Ok(Arc::new(bsc_qanet())),
        "local" => Ok(Arc::new(bsc_local())),
        "dev" => Ok(Arc::new(BscChainSpec::devnet_default())),
        _ => {
            if Path::new(s).exists() {
                parse_genesis_file(s)
            } else if s.trim_start().starts_with('{') {
                parse_genesis_json(s)
            } else {
                Err(eyre::eyre!("Unsupported chain or invalid genesis file: {s}"))
            }
        }
    }
}

pub fn parse_genesis_file(path: &str) -> eyre::Result<Arc<BscChainSpec>> {
    let content = std::fs::read_to_string(path)
        .map_err(|e| eyre::eyre!("Failed to read genesis file {path}: {e}"))?;
    parse_genesis_json(&content)
}

pub fn parse_genesis_json(json_str: &str) -> eyre::Result<Arc<BscChainSpec>> {
    let value: Value = serde_json::from_str(json_str)
        .map_err(|e| eyre::eyre!("Failed to parse genesis JSON: {e}"))?;

    let mut hardforks = ChainHardforks::new(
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
        ],
        vec![],
    );

    let mut parlia = ParliaParams::default();

    if let Some(config) = value.get("config").and_then(|v| v.as_object()) {
        if let Some(parlia_cfg) = config.get("parlia").and_then(|v| v.as_object()) {
            if let Some(p) = parlia_cfg.get("period").and_then(|v| v.as_u64()) {
                parlia.period = p;
            }
            if let Some(e) = parlia_cfg.get("epoch").and_then(|v| v.as_u64()) {
                parlia.epoch = e;
            }
        }

        let eth_block_keys = [
            ("homesteadBlock", EthereumHardfork::Homestead),
            ("eip150Block", EthereumHardfork::Tangerine),
            ("eip158Block", EthereumHardfork::SpuriousDragon),
            ("byzantiumBlock", EthereumHardfork::Byzantium),
            ("constantinopleBlock", EthereumHardfork::Constantinople),
            ("petersburgBlock", EthereumHardfork::Petersburg),
            ("istanbulBlock", EthereumHardfork::Istanbul),
            ("muirGlacierBlock", EthereumHardfork::MuirGlacier),
            ("berlinBlock", EthereumHardfork::Berlin),
            ("londonBlock", EthereumHardfork::London),
        ];
        for (key, fork) in eth_block_keys {
            if let Some(block) = config.get(key).and_then(|v| v.as_u64()) {
                hardforks.insert_eth(fork, ForkCondition::Block(block));
            }
        }

        let bsc_block_keys = [
            ("ramanujanBlock", BscHardfork::Ramanujan),
            ("nielsBlock", BscHardfork::Niels),
            ("mirrorSyncBlock", BscHardfork::MirrorSync),
            ("brunoBlock", BscHardfork::Bruno),
            ("eulerBlock", BscHardfork::Euler),
            ("nanoBlock", BscHardfork::Nano),
            ("moranBlock", BscHardfork::Moran),
            ("gibbsBlock", BscHardfork::Gibbs),
            ("planckBlock", BscHardfork::Planck),
            ("lubanBlock", BscHardfork::Luban),
            ("platoBlock", BscHardfork::Plato),
            ("hertzBlock", BscHardfork::Hertz),
            ("hertzfixBlock", BscHardfork::HertzFix),
        ];
        for (key, fork) in bsc_block_keys {
            if let Some(block) = config.get(key).and_then(|v| v.as_u64()) {
                hardforks.insert(fork, ForkCondition::Block(block));
            }
        }

        if let Some(ts) = config.get("shanghaiTime").and_then(|v| v.as_u64()) {
            hardforks.insert_eth(EthereumHardfork::Shanghai, ForkCondition::Timestamp(ts));
        }
        if let Some(ts) = config.get("cancunTime").and_then(|v| v.as_u64()) {
            hardforks.insert_eth(EthereumHardfork::Cancun, ForkCondition::Timestamp(ts));
            hardforks.insert(BscHardfork::Cancun, ForkCondition::Timestamp(ts));
        }
        if let Some(ts) = config.get("pragueTime").and_then(|v| v.as_u64()) {
            hardforks.insert_eth(EthereumHardfork::Prague, ForkCondition::Timestamp(ts));
        }

        let bsc_time_keys = [
            ("keplerTime", BscHardfork::Kepler),
            ("feynmanTime", BscHardfork::Feynman),
            ("feynmanFixTime", BscHardfork::FeynmanFix),
            ("haberTime", BscHardfork::Haber),
            ("haberFixTime", BscHardfork::HaberFix),
            ("bohrTime", BscHardfork::Bohr),
            ("tychoTime", BscHardfork::Tycho),
            ("pascalTime", BscHardfork::Pascal),
            ("lorentzTime", BscHardfork::Lorentz),
            ("maxwellTime", BscHardfork::Maxwell),
            ("fermiTime", BscHardfork::Fermi),
            ("osakaTime", BscHardfork::Osaka),
            ("mendelTime", BscHardfork::Mendel),
            ("pasteurTime", BscHardfork::Pasteur),
            ("jennerTime", BscHardfork::Jenner),
        ];
        for (key, fork) in bsc_time_keys {
            if let Some(ts) = config.get(key).and_then(|v| v.as_u64()) {
                hardforks.insert(fork, ForkCondition::Timestamp(ts));
            }
        }

        if let Some(hooke_value) = config.get("hookeTime").filter(|v| !v.is_null()) {
            let hooke_time = hooke_value
                .as_u64()
                .ok_or_else(|| eyre::eyre!("hookeTime must be a u64 timestamp"))?;
            if !config.get("parlia").is_some_and(Value::is_object) {
                return Err(eyre::eyre!("hookeTime is only supported on BSC chains"));
            }
            let jenner_time = hardforks.fork(BscHardfork::Jenner).as_timestamp();
            if !jenner_time.is_some_and(|jenner| jenner < hooke_time) {
                return Err(eyre::eyre!("hookeTime must be after jennerTime"));
            }
            hardforks.insert(BscHardfork::Hooke, ForkCondition::Timestamp(hooke_time));
        }
    }

    let spec = BscChainSpec::from_raw_genesis_and_hardforks(json_str, hardforks, parlia)?;
    Ok(Arc::new(spec))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hardforks::BscHardforks;

    fn sample_genesis(extra: &str) -> String {
        format!(
            r#"{{
                "config": {{
                    "chainId": 714,
                    "ramanujanBlock": 0,
                    "nielsBlock": 0,
                    "berlinBlock": 0,
                    "londonBlock": 0,
                    "shanghaiTime": 0,
                    "keplerTime": 0,
                    "cancunTime": 0,
                    "pasteurTime": 1785920400{extra}
                }},
                "difficulty": "0x1",
                "gasLimit": "0x2625a00",
                "alloc": {{}}
            }}"#
        )
    }

    #[test]
    fn test_parse_jenner_time_from_genesis() {
        let jenner_time = 1_790_000_000u64;
        let spec = parse_genesis_json(&sample_genesis(&format!(r#", "jennerTime": {jenner_time}"#)))
            .expect("genesis with jennerTime should parse");

        assert_eq!(
            spec.hardforks.fork(BscHardfork::Jenner),
            ForkCondition::Timestamp(jenner_time)
        );
        assert!(!spec.is_jenner_active_at_timestamp(1, jenner_time - 1));
        assert!(spec.is_jenner_active_at_timestamp(1, jenner_time));
        assert_eq!(
            spec.hardforks.fork(BscHardfork::Pasteur),
            ForkCondition::Timestamp(1_785_920_400)
        );
    }

    #[test]
    fn test_jenner_absent_from_genesis_stays_unscheduled() {
        let spec = parse_genesis_json(&sample_genesis("")).expect("genesis should parse");
        assert_eq!(spec.hardforks.fork(BscHardfork::Jenner), ForkCondition::Never);
        assert!(!spec.is_jenner_active_at_timestamp(1, u64::MAX));
    }

    #[test]
    fn hooke_config_and_activation() {
        let jenner_time = 1_790_000_000u64;
        let hooke_time = jenner_time + 60;

        // Valid BSC parlia genesis with hookeTime > jennerTime
        let valid = parse_genesis_json(&sample_genesis(&format!(
            r#", "parlia": {{"period": 3, "epoch": 200}}, "jennerTime": {jenner_time}, "hookeTime": {hooke_time}"#
        )))
        .expect("valid hookeTime genesis should parse");
        assert_eq!(
            valid.hardforks.fork(BscHardfork::Hooke),
            ForkCondition::Timestamp(hooke_time)
        );
        assert!(!valid.is_hooke_active_at_timestamp(1, hooke_time - 1));
        assert!(valid.is_hooke_active_at_timestamp(1, hooke_time));

        // Explicit null hookeTime is ignored
        let with_null = parse_genesis_json(&sample_genesis(&format!(
            r#", "parlia": {{"period": 3, "epoch": 200}}, "jennerTime": {jenner_time}, "hookeTime": null"#
        )))
        .expect("null hookeTime should parse");
        assert_eq!(
            with_null.hardforks.fork(BscHardfork::Hooke),
            ForkCondition::Never
        );

        // Non-u64 hookeTime is rejected
        let bad_type = parse_genesis_json(&sample_genesis(&format!(
            r#", "parlia": {{"period": 3, "epoch": 200}}, "jennerTime": {jenner_time}, "hookeTime": "soon""#
        )))
        .unwrap_err();
        assert!(bad_type.to_string().contains("hookeTime must be a u64 timestamp"));

        // Non-BSC (no parlia config) is rejected
        let non_bsc = parse_genesis_json(&sample_genesis(&format!(
            r#", "jennerTime": {jenner_time}, "hookeTime": {hooke_time}"#
        )))
        .unwrap_err();
        assert!(
            non_bsc
                .to_string()
                .contains("hookeTime is only supported on BSC chains")
        );

        // Missing or >= hookeTime jennerTime is rejected
        for extra in [
            format!(r#", "parlia": {{"period": 3, "epoch": 200}}, "hookeTime": {hooke_time}"#),
            format!(
                r#", "parlia": {{"period": 3, "epoch": 200}}, "jennerTime": {hooke_time}, "hookeTime": {hooke_time}"#
            ),
            format!(
                r#", "parlia": {{"period": 3, "epoch": 200}}, "jennerTime": {hooke_time}, "hookeTime": {jenner_time}"#
            ),
        ] {
            let err = parse_genesis_json(&sample_genesis(&extra)).unwrap_err();
            assert!(err.to_string().contains("hookeTime must be after jennerTime"));
        }

        // Built-in named chains match bnb-chain/bsc v1.8.3 & reth-bsc v1.0.1
        for &(name, expected) in &[
            ("bsc", ForkCondition::Never),
            ("bsc-testnet", ForkCondition::Timestamp(1_797_834_600)),
            ("chapel", ForkCondition::Timestamp(1_797_834_600)),
            ("rialto", ForkCondition::Never),
            ("local", ForkCondition::Never),
            ("dev", ForkCondition::Timestamp(1)),
        ] {
            let spec = chain_value_parser(name).unwrap();
            assert_eq!(spec.hardforks.fork(BscHardfork::Hooke), expected, "chain {name}");
        }
    }
}
