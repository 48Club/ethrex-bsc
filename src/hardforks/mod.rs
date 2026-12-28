//! Hardfork query trait for BNB Smart Chain.

pub mod bsc;

pub use bsc::{
    BscHardfork, ChainHardforks, EthereumHardfork, ForkCondition, active_bsc_hardfork_at,
};

/// Trait providing Ethereum + BSC hardfork activation & transition predicates.
///
/// Mirrors `reth_bsc::hardforks::BscHardforks` 1:1, including the BSC invariant that every
/// timestamp-based fork is gated on `is_london_active_at_block(block_number)`.
pub trait BscHardforks {
    /// Retrieves [`ForkCondition`] for an [`EthereumHardfork`].
    fn ethereum_fork_activation(&self, fork: EthereumHardfork) -> ForkCondition;

    /// Retrieves [`ForkCondition`] for a [`BscHardfork`].
    fn bsc_fork_activation(&self, fork: BscHardfork) -> ForkCondition;

    fn is_homestead_active_at_block(&self, block_number: u64) -> bool {
        self.ethereum_fork_activation(EthereumHardfork::Homestead)
            .active_at_block(block_number)
    }

    fn is_berlin_active_at_block(&self, block_number: u64) -> bool {
        self.ethereum_fork_activation(EthereumHardfork::Berlin)
            .active_at_block(block_number)
    }

    fn is_london_active_at_block(&self, block_number: u64) -> bool {
        self.ethereum_fork_activation(EthereumHardfork::London)
            .active_at_block(block_number)
    }

    fn is_shanghai_active_at_block_and_timestamp(&self, block_number: u64, timestamp: u64) -> bool {
        self.is_london_active_at_block(block_number)
            && self
                .ethereum_fork_activation(EthereumHardfork::Shanghai)
                .active_at_timestamp(timestamp)
    }

    fn is_ramanujan_transition_at_block(&self, block_number: u64) -> bool {
        self.bsc_fork_activation(BscHardfork::Ramanujan)
            .transitions_at_block(block_number)
    }

    fn is_ramanujan_active_at_block(&self, block_number: u64) -> bool {
        self.bsc_fork_activation(BscHardfork::Ramanujan)
            .active_at_block(block_number)
    }

    fn is_niels_transition_at_block(&self, block_number: u64) -> bool {
        self.bsc_fork_activation(BscHardfork::Niels)
            .transitions_at_block(block_number)
    }

    fn is_niels_active_at_block(&self, block_number: u64) -> bool {
        self.bsc_fork_activation(BscHardfork::Niels)
            .active_at_block(block_number)
    }

    fn is_mirror_sync_transition_at_block(&self, block_number: u64) -> bool {
        self.bsc_fork_activation(BscHardfork::MirrorSync)
            .transitions_at_block(block_number)
    }

    fn is_mirror_sync_active_at_block(&self, block_number: u64) -> bool {
        self.bsc_fork_activation(BscHardfork::MirrorSync)
            .active_at_block(block_number)
    }

    fn is_bruno_transition_at_block(&self, block_number: u64) -> bool {
        self.bsc_fork_activation(BscHardfork::Bruno)
            .transitions_at_block(block_number)
    }

    fn is_bruno_active_at_block(&self, block_number: u64) -> bool {
        self.bsc_fork_activation(BscHardfork::Bruno)
            .active_at_block(block_number)
    }

    fn is_euler_transition_at_block(&self, block_number: u64) -> bool {
        self.bsc_fork_activation(BscHardfork::Euler)
            .transitions_at_block(block_number)
    }

    fn is_euler_active_at_block(&self, block_number: u64) -> bool {
        self.bsc_fork_activation(BscHardfork::Euler)
            .active_at_block(block_number)
    }

    fn is_nano_transition_at_block(&self, block_number: u64) -> bool {
        self.bsc_fork_activation(BscHardfork::Nano)
            .transitions_at_block(block_number)
    }

    fn is_nano_active_at_block(&self, block_number: u64) -> bool {
        self.bsc_fork_activation(BscHardfork::Nano)
            .active_at_block(block_number)
    }

    fn is_moran_transition_at_block(&self, block_number: u64) -> bool {
        self.bsc_fork_activation(BscHardfork::Moran)
            .transitions_at_block(block_number)
    }

    fn is_moran_active_at_block(&self, block_number: u64) -> bool {
        self.bsc_fork_activation(BscHardfork::Moran)
            .active_at_block(block_number)
    }

    fn is_gibbs_transition_at_block(&self, block_number: u64) -> bool {
        self.bsc_fork_activation(BscHardfork::Gibbs)
            .transitions_at_block(block_number)
    }

    fn is_gibbs_active_at_block(&self, block_number: u64) -> bool {
        self.bsc_fork_activation(BscHardfork::Gibbs)
            .active_at_block(block_number)
    }

    fn is_planck_transition_at_block(&self, block_number: u64) -> bool {
        self.bsc_fork_activation(BscHardfork::Planck)
            .transitions_at_block(block_number)
    }

    fn is_planck_active_at_block(&self, block_number: u64) -> bool {
        self.bsc_fork_activation(BscHardfork::Planck)
            .active_at_block(block_number)
    }

    fn is_luban_transition_at_block(&self, block_number: u64) -> bool {
        self.bsc_fork_activation(BscHardfork::Luban)
            .transitions_at_block(block_number)
    }

    fn is_luban_active_at_block(&self, block_number: u64) -> bool {
        self.bsc_fork_activation(BscHardfork::Luban)
            .active_at_block(block_number)
    }

    fn is_plato_transition_at_block(&self, block_number: u64) -> bool {
        self.bsc_fork_activation(BscHardfork::Plato)
            .transitions_at_block(block_number)
    }

    fn is_plato_active_at_block(&self, block_number: u64) -> bool {
        self.bsc_fork_activation(BscHardfork::Plato)
            .active_at_block(block_number)
    }

    fn is_hertz_active_at_block(&self, block_number: u64) -> bool {
        self.bsc_fork_activation(BscHardfork::Hertz)
            .active_at_block(block_number)
    }

    fn is_hertz_fix_active_at_block(&self, block_number: u64) -> bool {
        self.bsc_fork_activation(BscHardfork::HertzFix)
            .active_at_block(block_number)
    }

    fn is_kepler_transition_at_timestamp(
        &self,
        block_number: u64,
        timestamp: u64,
        parent_timestamp: u64,
    ) -> bool {
        let parent_number = block_number.saturating_sub(1);
        !self.is_kepler_active_at_timestamp(parent_number, parent_timestamp)
            && self.is_kepler_active_at_timestamp(block_number, timestamp)
    }

    fn is_kepler_active_at_timestamp(&self, block_number: u64, timestamp: u64) -> bool {
        self.is_london_active_at_block(block_number)
            && self
                .bsc_fork_activation(BscHardfork::Kepler)
                .active_at_timestamp(timestamp)
    }

    fn is_feynman_transition_at_timestamp(
        &self,
        block_number: u64,
        timestamp: u64,
        parent_timestamp: u64,
    ) -> bool {
        let parent_number = block_number.saturating_sub(1);
        !self.is_feynman_active_at_timestamp(parent_number, parent_timestamp)
            && self.is_feynman_active_at_timestamp(block_number, timestamp)
    }

    fn is_feynman_active_at_timestamp(&self, block_number: u64, timestamp: u64) -> bool {
        self.is_london_active_at_block(block_number)
            && self
                .bsc_fork_activation(BscHardfork::Feynman)
                .active_at_timestamp(timestamp)
    }

    fn is_feynman_fix_transition_at_timestamp(
        &self,
        block_number: u64,
        timestamp: u64,
        parent_timestamp: u64,
    ) -> bool {
        let parent_number = block_number.saturating_sub(1);
        !self.is_feynman_fix_active_at_timestamp(parent_number, parent_timestamp)
            && self.is_feynman_fix_active_at_timestamp(block_number, timestamp)
    }

    fn is_feynman_fix_active_at_timestamp(&self, block_number: u64, timestamp: u64) -> bool {
        self.is_london_active_at_block(block_number)
            && self
                .bsc_fork_activation(BscHardfork::FeynmanFix)
                .active_at_timestamp(timestamp)
    }

    fn is_haber_transition_at_timestamp(
        &self,
        block_number: u64,
        timestamp: u64,
        parent_timestamp: u64,
    ) -> bool {
        let parent_number = block_number.saturating_sub(1);
        !self.is_haber_active_at_timestamp(parent_number, parent_timestamp)
            && self.is_haber_active_at_timestamp(block_number, timestamp)
    }

    fn is_haber_active_at_timestamp(&self, block_number: u64, timestamp: u64) -> bool {
        self.is_london_active_at_block(block_number)
            && self
                .bsc_fork_activation(BscHardfork::Haber)
                .active_at_timestamp(timestamp)
    }

    fn is_tycho_transition_at_timestamp(
        &self,
        block_number: u64,
        timestamp: u64,
        parent_timestamp: u64,
    ) -> bool {
        let parent_number = block_number.saturating_sub(1);
        !self.is_tycho_active_at_timestamp(parent_number, parent_timestamp)
            && self.is_tycho_active_at_timestamp(block_number, timestamp)
    }

    fn is_tycho_active_at_timestamp(&self, block_number: u64, timestamp: u64) -> bool {
        self.is_london_active_at_block(block_number)
            && self
                .bsc_fork_activation(BscHardfork::Tycho)
                .active_at_timestamp(timestamp)
    }

    fn is_haber_fix_transition_at_timestamp(
        &self,
        block_number: u64,
        timestamp: u64,
        parent_timestamp: u64,
    ) -> bool {
        let parent_number = block_number.saturating_sub(1);
        !self.is_haber_fix_active_at_timestamp(parent_number, parent_timestamp)
            && self.is_haber_fix_active_at_timestamp(block_number, timestamp)
    }

    fn is_haber_fix_active_at_timestamp(&self, block_number: u64, timestamp: u64) -> bool {
        self.is_london_active_at_block(block_number)
            && self
                .bsc_fork_activation(BscHardfork::HaberFix)
                .active_at_timestamp(timestamp)
    }

    fn is_cancun_transition_at_timestamp(
        &self,
        block_number: u64,
        timestamp: u64,
        parent_timestamp: u64,
    ) -> bool {
        let parent_number = block_number.saturating_sub(1);
        !self.is_cancun_active_at_timestamp(parent_number, parent_timestamp)
            && self.is_cancun_active_at_timestamp(block_number, timestamp)
    }

    fn is_cancun_active_at_timestamp(&self, block_number: u64, timestamp: u64) -> bool {
        self.is_london_active_at_block(block_number)
            && (self
                .bsc_fork_activation(BscHardfork::Cancun)
                .active_at_timestamp(timestamp)
                || self
                    .ethereum_fork_activation(EthereumHardfork::Cancun)
                    .active_at_timestamp(timestamp))
    }

    fn is_bohr_transition_at_timestamp(
        &self,
        block_number: u64,
        timestamp: u64,
        parent_timestamp: u64,
    ) -> bool {
        let parent_number = block_number.saturating_sub(1);
        !self.is_bohr_active_at_timestamp(parent_number, parent_timestamp)
            && self.is_bohr_active_at_timestamp(block_number, timestamp)
    }

    fn is_bohr_active_at_timestamp(&self, block_number: u64, timestamp: u64) -> bool {
        self.is_london_active_at_block(block_number)
            && self
                .bsc_fork_activation(BscHardfork::Bohr)
                .active_at_timestamp(timestamp)
    }

    fn is_prague_active_at_block_and_timestamp(&self, block_number: u64, timestamp: u64) -> bool {
        self.is_london_active_at_block(block_number)
            && (self
                .ethereum_fork_activation(EthereumHardfork::Prague)
                .active_at_timestamp(timestamp)
                || self
                    .bsc_fork_activation(BscHardfork::Pascal)
                    .active_at_timestamp(timestamp))
    }

    fn is_prague_transition_at_block_and_timestamp(
        &self,
        block_number: u64,
        timestamp: u64,
        parent_timestamp: u64,
    ) -> bool {
        let parent_number = block_number.saturating_sub(1);
        self.is_prague_active_at_block_and_timestamp(block_number, timestamp)
            && !self.is_prague_active_at_block_and_timestamp(parent_number, parent_timestamp)
    }

    fn is_pascal_transition_at_timestamp(
        &self,
        block_number: u64,
        timestamp: u64,
        parent_timestamp: u64,
    ) -> bool {
        let parent_number = block_number.saturating_sub(1);
        !self.is_pascal_active_at_timestamp(parent_number, parent_timestamp)
            && self.is_pascal_active_at_timestamp(block_number, timestamp)
    }

    fn is_pascal_active_at_timestamp(&self, block_number: u64, timestamp: u64) -> bool {
        self.is_london_active_at_block(block_number)
            && self
                .bsc_fork_activation(BscHardfork::Pascal)
                .active_at_timestamp(timestamp)
    }

    fn is_lorentz_transition_at_timestamp(
        &self,
        block_number: u64,
        timestamp: u64,
        parent_timestamp: u64,
    ) -> bool {
        let parent_number = block_number.saturating_sub(1);
        !self.is_lorentz_active_at_timestamp(parent_number, parent_timestamp)
            && self.is_lorentz_active_at_timestamp(block_number, timestamp)
    }

    fn is_lorentz_active_at_timestamp(&self, block_number: u64, timestamp: u64) -> bool {
        self.is_london_active_at_block(block_number)
            && self
                .bsc_fork_activation(BscHardfork::Lorentz)
                .active_at_timestamp(timestamp)
    }

    fn is_maxwell_transition_at_timestamp(
        &self,
        block_number: u64,
        timestamp: u64,
        parent_timestamp: u64,
    ) -> bool {
        let parent_number = block_number.saturating_sub(1);
        !self.is_maxwell_active_at_timestamp(parent_number, parent_timestamp)
            && self.is_maxwell_active_at_timestamp(block_number, timestamp)
    }

    fn is_maxwell_active_at_timestamp(&self, block_number: u64, timestamp: u64) -> bool {
        self.is_london_active_at_block(block_number)
            && self
                .bsc_fork_activation(BscHardfork::Maxwell)
                .active_at_timestamp(timestamp)
    }

    fn is_fermi_transition_at_timestamp(
        &self,
        block_number: u64,
        timestamp: u64,
        parent_timestamp: u64,
    ) -> bool {
        let parent_number = block_number.saturating_sub(1);
        !self.is_fermi_active_at_timestamp(parent_number, parent_timestamp)
            && self.is_fermi_active_at_timestamp(block_number, timestamp)
    }

    fn is_fermi_active_at_timestamp(&self, block_number: u64, timestamp: u64) -> bool {
        self.is_london_active_at_block(block_number)
            && self
                .bsc_fork_activation(BscHardfork::Fermi)
                .active_at_timestamp(timestamp)
    }

    fn is_osaka_transition_at_timestamp(
        &self,
        block_number: u64,
        timestamp: u64,
        parent_timestamp: u64,
    ) -> bool {
        let parent_number = block_number.saturating_sub(1);
        !self.is_osaka_active_at_timestamp(parent_number, parent_timestamp)
            && self.is_osaka_active_at_timestamp(block_number, timestamp)
    }

    fn is_osaka_active_at_timestamp(&self, block_number: u64, timestamp: u64) -> bool {
        self.is_london_active_at_block(block_number)
            && self
                .bsc_fork_activation(BscHardfork::Osaka)
                .active_at_timestamp(timestamp)
    }

    fn is_mendel_transition_at_timestamp(
        &self,
        block_number: u64,
        timestamp: u64,
        parent_timestamp: u64,
    ) -> bool {
        let parent_number = block_number.saturating_sub(1);
        !self.is_mendel_active_at_timestamp(parent_number, parent_timestamp)
            && self.is_mendel_active_at_timestamp(block_number, timestamp)
    }

    fn is_mendel_active_at_timestamp(&self, block_number: u64, timestamp: u64) -> bool {
        self.is_london_active_at_block(block_number)
            && self
                .bsc_fork_activation(BscHardfork::Mendel)
                .active_at_timestamp(timestamp)
    }

    fn is_pasteur_transition_at_timestamp(
        &self,
        block_number: u64,
        timestamp: u64,
        parent_timestamp: u64,
    ) -> bool {
        let parent_number = block_number.saturating_sub(1);
        !self.is_pasteur_active_at_timestamp(parent_number, parent_timestamp)
            && self.is_pasteur_active_at_timestamp(block_number, timestamp)
    }

    fn is_pasteur_active_at_timestamp(&self, block_number: u64, timestamp: u64) -> bool {
        self.is_london_active_at_block(block_number)
            && self
                .bsc_fork_activation(BscHardfork::Pasteur)
                .active_at_timestamp(timestamp)
    }

    fn is_jenner_transition_at_timestamp(
        &self,
        block_number: u64,
        timestamp: u64,
        parent_timestamp: u64,
    ) -> bool {
        let parent_number = block_number.saturating_sub(1);
        !self.is_jenner_active_at_timestamp(parent_number, parent_timestamp)
            && self.is_jenner_active_at_timestamp(block_number, timestamp)
    }

    fn is_jenner_active_at_timestamp(&self, block_number: u64, timestamp: u64) -> bool {
        self.is_london_active_at_block(block_number)
            && self
                .bsc_fork_activation(BscHardfork::Jenner)
                .active_at_timestamp(timestamp)
    }

    fn is_hooke_transition_at_timestamp(
        &self,
        block_number: u64,
        timestamp: u64,
        parent_timestamp: u64,
    ) -> bool {
        let parent_number = block_number.saturating_sub(1);
        !self.is_hooke_active_at_timestamp(parent_number, parent_timestamp)
            && self.is_hooke_active_at_timestamp(block_number, timestamp)
    }

    fn is_hooke_active_at_timestamp(&self, block_number: u64, timestamp: u64) -> bool {
        let Some(activation) = self.bsc_fork_activation(BscHardfork::Hooke).as_timestamp() else {
            return false;
        };
        activation <= timestamp
            && self.is_jenner_active_at_timestamp(block_number, timestamp)
            && self
                .bsc_fork_activation(BscHardfork::Jenner)
                .as_timestamp()
                .is_some_and(|jenner| jenner < activation)
    }
}

impl<T: BscHardforks + ?Sized> BscHardforks for std::sync::Arc<T> {
    fn ethereum_fork_activation(&self, fork: EthereumHardfork) -> ForkCondition {
        (**self).ethereum_fork_activation(fork)
    }

    fn bsc_fork_activation(&self, fork: BscHardfork) -> ForkCondition {
        (**self).bsc_fork_activation(fork)
    }
}
