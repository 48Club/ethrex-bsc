//! BSC hardfork definitions and schedules (Mainnet, Chapel Testnet, Rialto Qanet, Local).

use ethrex_common::types::Fork;
use serde::{Deserialize, Serialize};

/// Activation condition for a hardfork.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ForkCondition {
    /// Activated at or after a specific block number.
    Block(u64),
    /// Activated at or after a specific Unix timestamp (in seconds).
    Timestamp(u64),
    /// Never activated.
    Never,
}

impl ForkCondition {
    /// Returns `true` if the condition is `Block(n)` and `block_number >= n`.
    #[inline]
    pub const fn active_at_block(self, block_number: u64) -> bool {
        matches!(self, Self::Block(n) if block_number >= n)
    }

    /// Returns `true` if the condition is `Block(n)` and `block_number == n`.
    #[inline]
    pub const fn transitions_at_block(self, block_number: u64) -> bool {
        matches!(self, Self::Block(n) if block_number == n)
    }

    /// Returns `true` if the condition is `Timestamp(ts)` and `timestamp >= ts`,
    /// or if the condition is `Block(0)`.
    #[inline]
    pub const fn active_at_timestamp(self, timestamp: u64) -> bool {
        match self {
            Self::Timestamp(ts) => timestamp >= ts,
            Self::Block(0) => true,
            _ => false,
        }
    }

    /// Returns the scheduled block number if `Self::Block`.
    #[inline]
    pub const fn as_block(self) -> Option<u64> {
        match self {
            Self::Block(n) => Some(n),
            _ => None,
        }
    }

    /// Returns the scheduled timestamp if `Self::Timestamp`.
    #[inline]
    pub const fn as_timestamp(self) -> Option<u64> {
        match self {
            Self::Timestamp(ts) => Some(ts),
            _ => None,
        }
    }
}

/// Upstream Ethereum hardforks referenced in BSC fork schedules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum EthereumHardfork {
    Frontier,
    Homestead,
    Tangerine,
    SpuriousDragon,
    Byzantium,
    Constantinople,
    Petersburg,
    Istanbul,
    MuirGlacier,
    Berlin,
    London,
    Shanghai,
    Cancun,
    Prague,
    /// Note: BSC schedules `BscHardfork::Osaka` for Osaka EVM opcodes without EIP-7594 PeerDAS;
    /// `EthereumHardfork::Osaka` remains unscheduled (`ForkCondition::Never`).
    Osaka,
}

/// BNB Smart Chain protocol hardforks, ordered chronologically.
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum BscHardfork {
    /// Initial hardfork of BSC.
    Frontier,
    /// BSC `Ramanujan` hardfork.
    Ramanujan,
    /// BSC `Niels` hardfork.
    Niels,
    /// BSC `MirrorSync` hardfork.
    MirrorSync,
    /// BSC `Bruno` hardfork (BEP-95 fee burn).
    Bruno,
    /// BSC `Euler` hardfork (BEP-131 candidate validators).
    Euler,
    /// BSC `Nano` hardfork (emergency blacklist + cross-chain suspend).
    Nano,
    /// BSC `Moran` hardfork (cross-chain IAVL proof fix).
    Moran,
    /// BSC `Gibbs` hardfork (staking & cross-chain upgrade).
    Gibbs,
    /// BSC `Planck` hardfork (Parlia backoff & cross-chain precompiles).
    Planck,
    /// BSC `Luban` hardfork (BEP-126 Fast Finality BLS votes).
    Luban,
    /// BSC `Plato` hardfork (Fast Finality vote enforcement & reward distribution).
    Plato,
    /// BSC `Hertz` hardfork (Berlin + London EVM parity with zero base fee).
    Hertz,
    /// BSC `HertzFix` hardfork.
    HertzFix,
    /// BSC `Kepler` hardfork (Shanghai EVM + incentive upgrade).
    Kepler,
    /// BSC `Feynman` hardfork (native staking on BSC via StakeHub, BC fusion).
    Feynman,
    /// BSC `FeynmanFix` hardfork.
    FeynmanFix,
    /// BSC `Cancun` hardfork.
    Cancun,
    /// BSC `Tycho` hardfork (BEP-336 EIP-4844 blob transactions).
    Tycho,
    /// BSC `Haber` hardfork (BEP-381 `secp256r1` precompile).
    Haber,
    /// BSC `HaberFix` hardfork.
    HaberFix,
    /// BSC `Bohr` hardfork (BEP-341 dynamic turnLength, BEP-402 parentBeaconBlockRoot, BEP-404).
    Bohr,
    /// BSC `Pascal` hardfork (Prague EVM, EIP-7702, EIP-2537 BLS12-381, EIP-2935).
    Pascal,
    /// BSC `Lorentz` hardfork (1.5s sub-second millisecond blocks, turnLength = 4).
    Lorentz,
    /// BSC `Maxwell` hardfork (0.75s blocks, turnLength = 8, EVN NodeIDs).
    Maxwell,
    /// BSC `Fermi` hardfork (0.45s blocks, BEP-590 extended voting rules).
    #[default]
    Fermi,
    /// BSC `Osaka` hardfork (Osaka EVM rules: CLZ, MODEXP cap, 8 MiB block RLP cap, EIP-7825).
    Osaka,
    /// BSC `Mendel` hardfork (BEP-657 `% 5` blob-eligible blocks).
    Mendel,
    /// BSC `Pasteur` hardfork (coinbase direct execution prohibition, StakeHub/Governor v1.2.6).
    Pasteur,
    /// BSC `Jenner` hardfork (BEP-702 CAS20, BEP-703 Payment Lane, BEP-706 millisecond timestamp).
    Jenner,
    /// BSC `Hooke` hardfork (BEP-736 post-quantum ML-DSA-65 `0x71` & SLH-DSA-SHA2-128s `0x72` precompiles).
    Hooke,
}

impl BscHardfork {
    /// Canonical fork name matching `reth-bsc` / `go-bsc`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Frontier => "Frontier",
            Self::Ramanujan => "Ramanujan",
            Self::Niels => "Niels",
            Self::MirrorSync => "MirrorSync",
            Self::Bruno => "Bruno",
            Self::Euler => "Euler",
            Self::Nano => "Nano",
            Self::Moran => "Moran",
            Self::Gibbs => "Gibbs",
            Self::Planck => "Planck",
            Self::Luban => "Luban",
            Self::Plato => "Plato",
            Self::Hertz => "Hertz",
            Self::HertzFix => "HertzFix",
            Self::Kepler => "Kepler",
            Self::Feynman => "Feynman",
            Self::FeynmanFix => "FeynmanFix",
            Self::Cancun => "Cancun",
            Self::Haber => "Haber",
            Self::HaberFix => "HaberFix",
            Self::Bohr => "Bohr",
            Self::Tycho => "Tycho",
            Self::Pascal => "Pascal",
            Self::Lorentz => "Lorentz",
            Self::Maxwell => "Maxwell",
            Self::Fermi => "Fermi",
            Self::Osaka => "Osaka",
            Self::Mendel => "Mendel",
            Self::Pasteur => "Pasteur",
            Self::Jenner => "Jenner",
            Self::Hooke => "Hooke",
        }
    }

    /// Maps a [`BscHardfork`] to the corresponding `ethrex` EVM [`Fork`] rule set.
    pub const fn to_ethrex_fork(self) -> Fork {
        match self {
            Self::Frontier
            | Self::Ramanujan
            | Self::Niels
            | Self::MirrorSync
            | Self::Bruno
            | Self::Euler
            | Self::Gibbs
            | Self::Nano
            | Self::Moran
            | Self::Planck
            | Self::Luban
            | Self::Plato => Fork::Istanbul,
            Self::Hertz | Self::HertzFix => Fork::London,
            Self::Kepler | Self::Feynman | Self::FeynmanFix => Fork::Shanghai,
            Self::Cancun | Self::Haber | Self::HaberFix | Self::Bohr | Self::Tycho => Fork::Cancun,
            Self::Pascal | Self::Lorentz | Self::Maxwell | Self::Fermi => Fork::Prague,
            Self::Osaka | Self::Mendel | Self::Pasteur | Self::Jenner | Self::Hooke => Fork::Osaka,
        }
    }

    /// BSC Mainnet (chainId 56) hardfork schedule.
    pub fn bsc_mainnet() -> ChainHardforks {
        ChainHardforks::new(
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
                (EthereumHardfork::Berlin, ForkCondition::Block(31_302_048)),
                (EthereumHardfork::London, ForkCondition::Block(31_302_048)),
                (EthereumHardfork::Shanghai, ForkCondition::Timestamp(1_705_996_800)),
                (EthereumHardfork::Cancun, ForkCondition::Timestamp(1_718_863_500)),
                (EthereumHardfork::Prague, ForkCondition::Timestamp(1_742_436_600)),
            ],
            vec![
                (Self::Ramanujan, ForkCondition::Block(0)),
                (Self::Niels, ForkCondition::Block(0)),
                (Self::MirrorSync, ForkCondition::Block(5_184_000)),
                (Self::Bruno, ForkCondition::Block(13_082_000)),
                (Self::Euler, ForkCondition::Block(18_907_621)),
                (Self::Nano, ForkCondition::Block(21_962_149)),
                (Self::Moran, ForkCondition::Block(22_107_423)),
                (Self::Gibbs, ForkCondition::Block(23_846_001)),
                (Self::Planck, ForkCondition::Block(27_281_024)),
                (Self::Luban, ForkCondition::Block(29_020_050)),
                (Self::Plato, ForkCondition::Block(30_720_096)),
                (Self::Hertz, ForkCondition::Block(31_302_048)),
                (Self::HertzFix, ForkCondition::Block(34_140_700)),
                (Self::Kepler, ForkCondition::Timestamp(1_705_996_800)),
                (Self::Feynman, ForkCondition::Timestamp(1_713_419_340)),
                (Self::FeynmanFix, ForkCondition::Timestamp(1_713_419_340)),
                (Self::Cancun, ForkCondition::Timestamp(1_718_863_500)),
                (Self::Haber, ForkCondition::Timestamp(1_718_863_500)),
                (Self::Tycho, ForkCondition::Timestamp(1_718_863_500)),
                (Self::HaberFix, ForkCondition::Timestamp(1_727_316_120)),
                (Self::Bohr, ForkCondition::Timestamp(1_727_317_200)),
                (Self::Pascal, ForkCondition::Timestamp(1_742_436_600)),
                (Self::Lorentz, ForkCondition::Timestamp(1_745_903_100)),
                (Self::Maxwell, ForkCondition::Timestamp(1_751_250_600)),
                (Self::Fermi, ForkCondition::Timestamp(1_768_357_800)),
                (Self::Osaka, ForkCondition::Timestamp(1_777_343_400)),
                (Self::Mendel, ForkCondition::Timestamp(1_777_343_400)),
                (Self::Pasteur, ForkCondition::Timestamp(1_787_625_000)),
                (Self::Jenner, ForkCondition::Timestamp(1_796_697_000)),
            ],
        )
    }

    /// BSC Chapel Testnet (chainId 97) hardfork schedule.
    pub fn bsc_testnet() -> ChainHardforks {
        ChainHardforks::new(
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
                (EthereumHardfork::Berlin, ForkCondition::Block(31_103_030)),
                (EthereumHardfork::London, ForkCondition::Block(31_103_030)),
                (EthereumHardfork::Shanghai, ForkCondition::Timestamp(1_702_972_800)),
                (EthereumHardfork::Cancun, ForkCondition::Timestamp(1_713_330_442)),
                (EthereumHardfork::Prague, ForkCondition::Timestamp(1_740_452_880)),
            ],
            vec![
                (Self::Ramanujan, ForkCondition::Block(1_010_000)),
                (Self::Niels, ForkCondition::Block(1_014_369)),
                (Self::MirrorSync, ForkCondition::Block(5_582_500)),
                (Self::Bruno, ForkCondition::Block(13_837_000)),
                (Self::Euler, ForkCondition::Block(19_203_503)),
                (Self::Gibbs, ForkCondition::Block(22_800_220)),
                (Self::Nano, ForkCondition::Block(23_482_428)),
                (Self::Moran, ForkCondition::Block(23_603_940)),
                (Self::Planck, ForkCondition::Block(28_196_022)),
                (Self::Luban, ForkCondition::Block(29_295_050)),
                (Self::Plato, ForkCondition::Block(29_861_024)),
                (Self::Hertz, ForkCondition::Block(31_103_030)),
                (Self::HertzFix, ForkCondition::Block(35_682_300)),
                (Self::Kepler, ForkCondition::Timestamp(1_702_972_800)),
                (Self::Feynman, ForkCondition::Timestamp(1_710_136_800)),
                (Self::FeynmanFix, ForkCondition::Timestamp(1_711_342_800)),
                (Self::Cancun, ForkCondition::Timestamp(1_713_330_442)),
                (Self::Tycho, ForkCondition::Timestamp(1_713_330_442)),
                (Self::Haber, ForkCondition::Timestamp(1_716_962_820)),
                (Self::HaberFix, ForkCondition::Timestamp(1_719_986_788)),
                (Self::Bohr, ForkCondition::Timestamp(1_724_116_996)),
                (Self::Pascal, ForkCondition::Timestamp(1_740_452_880)),
                (Self::Lorentz, ForkCondition::Timestamp(1_744_097_580)),
                (Self::Maxwell, ForkCondition::Timestamp(1_748_243_100)),
                (Self::Fermi, ForkCondition::Timestamp(1_762_741_500)),
                (Self::Osaka, ForkCondition::Timestamp(1_774_319_400)),
                (Self::Mendel, ForkCondition::Timestamp(1_774_319_400)),
                (Self::Pasteur, ForkCondition::Timestamp(1_784_601_000)),
                (Self::Jenner, ForkCondition::Timestamp(1_793_241_000)),
                (Self::Hooke, ForkCondition::Timestamp(1_797_834_600)),
            ],
        )
    }

    /// BSC Rialto Qanet (chainId 714) hardfork schedule.
    pub fn bsc_qanet() -> ChainHardforks {
        ChainHardforks::new(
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
                (EthereumHardfork::Berlin, ForkCondition::Block(8)),
                (EthereumHardfork::London, ForkCondition::Block(8)),
                (EthereumHardfork::Shanghai, ForkCondition::Timestamp(1_754_967_081)),
                (EthereumHardfork::Cancun, ForkCondition::Timestamp(1_754_967_081)),
                (EthereumHardfork::Prague, ForkCondition::Timestamp(1_754_967_081)),
            ],
            vec![
                (Self::Ramanujan, ForkCondition::Block(0)),
                (Self::Niels, ForkCondition::Block(0)),
                (Self::MirrorSync, ForkCondition::Block(1)),
                (Self::Bruno, ForkCondition::Block(1)),
                (Self::Euler, ForkCondition::Block(2)),
                (Self::Nano, ForkCondition::Block(3)),
                (Self::Moran, ForkCondition::Block(3)),
                (Self::Gibbs, ForkCondition::Block(4)),
                (Self::Planck, ForkCondition::Block(5)),
                (Self::Luban, ForkCondition::Block(6)),
                (Self::Plato, ForkCondition::Block(7)),
                (Self::Hertz, ForkCondition::Block(8)),
                (Self::HertzFix, ForkCondition::Block(8)),
                (Self::Kepler, ForkCondition::Timestamp(1_754_967_081)),
                (Self::Feynman, ForkCondition::Timestamp(1_754_967_081)),
                (Self::FeynmanFix, ForkCondition::Timestamp(1_754_967_081)),
                (Self::Cancun, ForkCondition::Timestamp(1_754_967_081)),
                (Self::Haber, ForkCondition::Timestamp(1_754_967_081)),
                (Self::HaberFix, ForkCondition::Timestamp(1_754_967_081)),
                (Self::Bohr, ForkCondition::Timestamp(1_754_967_081)),
                (Self::Pascal, ForkCondition::Timestamp(1_754_967_081)),
                (Self::Lorentz, ForkCondition::Timestamp(1_754_967_081)),
                (Self::Maxwell, ForkCondition::Timestamp(1_754_967_101)),
                (Self::Fermi, ForkCondition::Timestamp(1_761_030_900)),
                (Self::Osaka, ForkCondition::Timestamp(1_785_897_000)),
                (Self::Mendel, ForkCondition::Timestamp(1_785_897_000)),
                (Self::Pasteur, ForkCondition::Timestamp(1_785_920_400)),
                (Self::Jenner, ForkCondition::Timestamp(1_791_176_400)),
            ],
        )
    }

    /// Minimal local schedule matching `reth-bsc`'s `bsc_local()`.
    pub fn bsc_local() -> ChainHardforks {
        ChainHardforks::new(
            vec![(EthereumHardfork::Frontier, ForkCondition::Block(0))],
            vec![(Self::Bohr, ForkCondition::Block(0))],
        )
    }
}

/// Combined Ethereum + BSC hardfork schedule for a chain.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ChainHardforks {
    eth_forks: Vec<(EthereumHardfork, ForkCondition)>,
    bsc_forks: Vec<(BscHardfork, ForkCondition)>,
}

impl ChainHardforks {
    pub fn new(
        eth_forks: Vec<(EthereumHardfork, ForkCondition)>,
        bsc_forks: Vec<(BscHardfork, ForkCondition)>,
    ) -> Self {
        Self { eth_forks, bsc_forks }
    }

    /// Queries an [`EthereumHardfork`] activation condition.
    pub fn eth_fork(&self, fork: EthereumHardfork) -> ForkCondition {
        if matches!(fork, EthereumHardfork::Osaka) {
            return ForkCondition::Never;
        }
        self.eth_forks
            .iter()
            .rev()
            .find_map(|&(f, cond)| (f == fork).then_some(cond))
            .unwrap_or(ForkCondition::Never)
    }

    /// Queries a [`BscHardfork`] activation condition.
    pub fn fork(&self, fork: BscHardfork) -> ForkCondition {
        self.bsc_forks
            .iter()
            .rev()
            .find_map(|&(f, cond)| (f == fork).then_some(cond))
            .unwrap_or(ForkCondition::Never)
    }

    /// Inserts or updates an [`EthereumHardfork`] condition.
    pub fn insert_eth(&mut self, fork: EthereumHardfork, cond: ForkCondition) {
        if let Some(entry) = self.eth_forks.iter_mut().find(|(f, _)| *f == fork) {
            entry.1 = cond;
        } else {
            self.eth_forks.push((fork, cond));
        }
    }

    /// Inserts or updates a [`BscHardfork`] condition.
    pub fn insert(&mut self, fork: BscHardfork, cond: ForkCondition) {
        if let Some(entry) = self.bsc_forks.iter_mut().find(|(f, _)| *f == fork) {
            entry.1 = cond;
        } else {
            self.bsc_forks.push((fork, cond));
        }
    }

    /// Gathers deduplicated `(block_number_forks, timestamp_forks)` for EIP-2124 `ForkId`
    /// calculation, filtering out genesis-activated forks (`block == 0` or `ts <= genesis_time`).
    pub fn fork_schedules(&self, genesis_timestamp: u64) -> (Vec<u64>, Vec<u64>) {
        let mut block_forks = Vec::new();
        let mut timestamp_forks = Vec::new();

        for &(_, cond) in &self.eth_forks {
            match cond {
                ForkCondition::Block(n) if n > 0 => block_forks.push(n),
                ForkCondition::Timestamp(ts) if ts > genesis_timestamp => timestamp_forks.push(ts),
                _ => {}
            }
        }
        for &(_, cond) in &self.bsc_forks {
            match cond {
                ForkCondition::Block(n) if n > 0 => block_forks.push(n),
                ForkCondition::Timestamp(ts) if ts > genesis_timestamp => timestamp_forks.push(ts),
                _ => {}
            }
        }

        block_forks.sort_unstable();
        block_forks.dedup();
        timestamp_forks.sort_unstable();
        timestamp_forks.dedup();

        (block_forks, timestamp_forks)
    }
}

/// Resolves the highest active [`BscHardfork`] at `(timestamp, block_number)`, mirroring
/// `reth-bsc`'s `revm_spec_by_timestamp_and_block_number` (including Mainnet vs Chapel
/// block-fork ordering differences such as `Gibbs` vs `Nano`/`Moran`).
pub fn active_bsc_hardfork_at<S: super::BscHardforks>(
    spec: &S,
    timestamp: u64,
    block_number: u64,
) -> BscHardfork {
    if spec.is_hooke_active_at_timestamp(block_number, timestamp) {
        return BscHardfork::Hooke;
    }
    if spec.is_jenner_active_at_timestamp(block_number, timestamp) {
        return BscHardfork::Jenner;
    }
    if spec.is_pasteur_active_at_timestamp(block_number, timestamp) {
        return BscHardfork::Pasteur;
    }
    if spec.is_mendel_active_at_timestamp(block_number, timestamp) {
        return BscHardfork::Mendel;
    }
    if spec.is_osaka_active_at_timestamp(block_number, timestamp) {
        return BscHardfork::Osaka;
    }
    if spec.is_fermi_active_at_timestamp(block_number, timestamp) {
        return BscHardfork::Fermi;
    }
    if spec.is_maxwell_active_at_timestamp(block_number, timestamp) {
        return BscHardfork::Maxwell;
    }
    if spec.is_lorentz_active_at_timestamp(block_number, timestamp) {
        return BscHardfork::Lorentz;
    }
    if spec.is_pascal_active_at_timestamp(block_number, timestamp) {
        return BscHardfork::Pascal;
    }
    if spec.is_bohr_active_at_timestamp(block_number, timestamp) {
        return BscHardfork::Bohr;
    }
    if spec.is_haber_fix_active_at_timestamp(block_number, timestamp) {
        return BscHardfork::HaberFix;
    }
    if spec.is_haber_active_at_timestamp(block_number, timestamp) {
        return BscHardfork::Haber;
    }
    if spec.is_tycho_active_at_timestamp(block_number, timestamp) {
        return BscHardfork::Tycho;
    }
    if spec.is_cancun_active_at_timestamp(block_number, timestamp) {
        return BscHardfork::Cancun;
    }
    if spec.is_feynman_fix_active_at_timestamp(block_number, timestamp) {
        return BscHardfork::FeynmanFix;
    }
    if spec.is_feynman_active_at_timestamp(block_number, timestamp) {
        return BscHardfork::Feynman;
    }
    if spec.is_kepler_active_at_timestamp(block_number, timestamp) {
        return BscHardfork::Kepler;
    }

    // Block-based forks: sort active candidates by `(activation_block, fork)` descending so
    // Mainnet (Nano -> Moran -> Gibbs) and Chapel (Gibbs -> Nano -> Moran) both resolve to
    // the fork that actually activated most recently.
    let block_candidates = [
        BscHardfork::HertzFix,
        BscHardfork::Hertz,
        BscHardfork::Plato,
        BscHardfork::Luban,
        BscHardfork::Planck,
        BscHardfork::Gibbs,
        BscHardfork::Moran,
        BscHardfork::Nano,
        BscHardfork::Euler,
        BscHardfork::Bruno,
        BscHardfork::MirrorSync,
        BscHardfork::Niels,
        BscHardfork::Ramanujan,
    ];

    block_candidates
        .into_iter()
        .filter_map(|fork| match spec.bsc_fork_activation(fork) {
            ForkCondition::Block(act) if block_number >= act => Some((act, fork)),
            _ => None,
        })
        .max_by_key(|&(act, fork)| (act, fork))
        .map(|(_, fork)| fork)
        .unwrap_or(BscHardfork::Frontier)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        chainspec::{bsc::bsc_mainnet, bsc_chapel::bsc_testnet},
        hardforks::BscHardforks,
    };

    #[test]
    fn test_pasteur_jenner_and_hooke_ordering() {
        assert!(BscHardfork::Tycho > BscHardfork::Cancun);
        assert!(BscHardfork::Haber > BscHardfork::Tycho);
        assert!(BscHardfork::Pasteur > BscHardfork::Mendel);
        assert!(BscHardfork::Pasteur > BscHardfork::Osaka);
        assert!(BscHardfork::Jenner > BscHardfork::Pasteur);
        assert!(BscHardfork::Hooke > BscHardfork::Jenner);
        assert_eq!(BscHardfork::Hooke.name(), "Hooke");
        assert_eq!(BscHardfork::Pasteur.to_ethrex_fork(), Fork::Osaka);
        assert_eq!(BscHardfork::Jenner.to_ethrex_fork(), Fork::Osaka);
        assert_eq!(BscHardfork::Hooke.to_ethrex_fork(), Fork::Osaka);
    }

    #[test]
    fn test_pasteur_jenner_and_hooke_schedules() {
        assert_eq!(
            BscHardfork::bsc_testnet().fork(BscHardfork::Pasteur),
            ForkCondition::Timestamp(1_784_601_000)
        );
        assert_eq!(
            BscHardfork::bsc_mainnet().fork(BscHardfork::Pasteur),
            ForkCondition::Timestamp(1_787_625_000)
        );
        assert_eq!(
            BscHardfork::bsc_testnet().fork(BscHardfork::Jenner),
            ForkCondition::Timestamp(1_793_241_000)
        );
        assert_eq!(
            BscHardfork::bsc_mainnet().fork(BscHardfork::Jenner),
            ForkCondition::Timestamp(1_796_697_000)
        );
        assert_eq!(
            BscHardfork::bsc_local().fork(BscHardfork::Jenner),
            ForkCondition::Never
        );
        assert_eq!(
            BscHardfork::bsc_testnet().fork(BscHardfork::Hooke),
            ForkCondition::Timestamp(1_797_834_600)
        );
        assert_eq!(
            BscHardfork::bsc_mainnet().fork(BscHardfork::Hooke),
            ForkCondition::Never
        );
        assert_eq!(
            BscHardfork::bsc_qanet().fork(BscHardfork::Hooke),
            ForkCondition::Never
        );
        assert_eq!(
            BscHardfork::bsc_local().fork(BscHardfork::Hooke),
            ForkCondition::Never
        );
    }

    #[test]
    fn test_qanet_fork_schedule_is_ordered() {
        let qanet = BscHardfork::bsc_qanet();
        const OSAKA_MENDEL: u64 = 1_785_897_000;
        const PASTEUR: u64 = 1_785_920_400;
        const JENNER: u64 = 1_791_176_400;

        for fork in [BscHardfork::Osaka, BscHardfork::Mendel] {
            assert_eq!(qanet.fork(fork), ForkCondition::Timestamp(OSAKA_MENDEL));
        }
        assert_eq!(qanet.fork(BscHardfork::Pasteur), ForkCondition::Timestamp(PASTEUR));
        assert_eq!(qanet.fork(BscHardfork::Jenner), ForkCondition::Timestamp(JENNER));
        assert!(qanet.fork(BscHardfork::Fermi).active_at_timestamp(OSAKA_MENDEL));
    }

    #[test]
    fn test_is_jenner_activation_boundary() {
        let jenner_time = 1_790_000_000u64;
        let mut spec = bsc_mainnet();
        spec.hardforks
            .insert(BscHardfork::Jenner, ForkCondition::Timestamp(jenner_time));

        let block = 50_000_000;
        assert!(!spec.is_jenner_active_at_timestamp(block, jenner_time - 1));
        assert!(spec.is_jenner_active_at_timestamp(block, jenner_time));
        assert!(spec.is_jenner_active_at_timestamp(block, jenner_time + 1));

        // Inert before London
        assert!(!spec.is_jenner_active_at_timestamp(1_000, jenner_time));

        assert!(spec.is_jenner_transition_at_timestamp(block, jenner_time, jenner_time - 1));
        assert!(!spec.is_jenner_transition_at_timestamp(block, jenner_time + 1, jenner_time));

        let hooke_time = jenner_time + 10;
        spec.hardforks
            .insert(BscHardfork::Hooke, ForkCondition::Timestamp(hooke_time));
        assert!(!spec.is_hooke_active_at_timestamp(block, hooke_time - 1));
        assert!(spec.is_hooke_active_at_timestamp(block, hooke_time));
        assert_eq!(
            active_bsc_hardfork_at(&spec, hooke_time - 1, block),
            BscHardfork::Jenner
        );
        assert_eq!(
            active_bsc_hardfork_at(&spec, hooke_time, block),
            BscHardfork::Hooke
        );
        assert!(spec.is_hooke_transition_at_timestamp(block, hooke_time, hooke_time - 1));
        assert!(!spec.is_hooke_transition_at_timestamp(block, hooke_time + 1, hooke_time));

        // Hooke requires jenner < hooke
        spec.hardforks
            .insert(BscHardfork::Hooke, ForkCondition::Timestamp(jenner_time));
        assert!(!spec.is_hooke_active_at_timestamp(block, jenner_time + 100));
    }

    #[test]
    fn test_hardfork_activation_order_differences() {
        let mainnet_spec = bsc_mainnet();
        assert_eq!(
            active_bsc_hardfork_at(&mainnet_spec, 1_700_000_000, 23_846_000),
            BscHardfork::Moran
        );
        assert_eq!(
            active_bsc_hardfork_at(&mainnet_spec, 1_700_000_000, 23_846_001),
            BscHardfork::Gibbs
        );
        assert_eq!(
            active_bsc_hardfork_at(&mainnet_spec, 1_700_000_000, 22_107_422),
            BscHardfork::Nano
        );
        assert_eq!(
            active_bsc_hardfork_at(&mainnet_spec, 1_700_000_000, 22_107_423),
            BscHardfork::Moran
        );

        let testnet_spec = bsc_testnet();
        assert_eq!(
            active_bsc_hardfork_at(&testnet_spec, 1_700_000_000, 23_603_939),
            BscHardfork::Nano
        );
        assert_eq!(
            active_bsc_hardfork_at(&testnet_spec, 1_700_000_000, 23_603_940),
            BscHardfork::Moran
        );
        assert_eq!(
            active_bsc_hardfork_at(&testnet_spec, 1_700_000_000, 23_482_427),
            BscHardfork::Gibbs
        );
        assert_eq!(
            active_bsc_hardfork_at(&testnet_spec, 1_700_000_000, 23_482_428),
            BscHardfork::Nano
        );
    }
}
