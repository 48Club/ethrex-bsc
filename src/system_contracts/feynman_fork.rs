//! Feynman breathe-block validator election sorting (`StakeHub` -> `ValidatorSet.updateValidatorSetV2`).

use std::{cmp::Ordering, collections::BinaryHeap};

use ethereum_types::{Address, U256};

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ValidatorElectionInfo {
    pub address: Address,
    pub voting_power: U256,
    pub vote_address: Vec<u8>,
}

/// Output of [`get_top_validators_by_voting_power`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ElectedValidators {
    pub validators: Vec<Address>,
    pub voting_powers: Vec<u64>,
    pub vote_addrs: Vec<Vec<u8>>,
}

/// Formats an [`Address`] identically to `alloy_primitives::Address::to_string()` / `go-bsc`
/// `common.Address.Hex()` (42-char EIP-55 checksummed string), which BSC uses for tie-breaking
/// equal voting powers in `get_top_validators_by_voting_power`.
#[inline]
fn eip55_address_string(addr: &Address) -> String {
    alloy_primitives::Address::from_slice(addr.as_bytes()).to_string()
}

impl Ord for ValidatorElectionInfo {
    fn cmp(&self, other: &Self) -> Ordering {
        match self.voting_power.cmp(&other.voting_power) {
            Ordering::Equal => eip55_address_string(&other.address)
                .cmp(&eip55_address_string(&self.address)),
            other => other,
        }
    }
}

impl PartialOrd for ValidatorElectionInfo {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

pub fn get_top_validators_by_voting_power(
    validators: Vec<ValidatorElectionInfo>,
    max_elected_validators: U256,
) -> ElectedValidators {
    let mut validator_heap: BinaryHeap<ValidatorElectionInfo> = BinaryHeap::new();
    for info in validators {
        if !info.voting_power.is_zero() {
            validator_heap.push(info);
        }
    }

    let top_n = (max_elected_validators.low_u64() as usize).min(validator_heap.len());

    let mut e_validators = Vec::with_capacity(top_n);
    let mut e_voting_powers = Vec::with_capacity(top_n);
    let mut e_vote_addrs = Vec::with_capacity(top_n);

    let scale = U256::from(10_000_000_000u64); // 1e10 (1e18 -> 1e8)
    for _ in 0..top_n {
        if let Some(item) = validator_heap.pop() {
            e_validators.push(item.address);
            e_voting_powers.push((item.voting_power / scale).low_u64());
            e_vote_addrs.push(item.vote_address);
        }
    }

    ElectedValidators {
        validators: e_validators,
        voting_powers: e_voting_powers,
        vote_addrs: e_vote_addrs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr_last(b: u8) -> Address {
        let mut out = [0u8; 20];
        out[19] = b;
        Address::from(out)
    }

    #[test]
    fn validator_heap() {
        let scale = U256::from(10_000_000_000u64);
        let test_cases = vec![
            (
                "normal case",
                2u64,
                vec![
                    ValidatorElectionInfo {
                        address: addr_last(1),
                        voting_power: U256::from(300) * scale,
                        vote_address: vec![1],
                    },
                    ValidatorElectionInfo {
                        address: addr_last(2),
                        voting_power: U256::from(200) * scale,
                        vote_address: vec![2],
                    },
                    ValidatorElectionInfo {
                        address: addr_last(3),
                        voting_power: U256::from(100) * scale,
                        vote_address: vec![3],
                    },
                ],
                vec![addr_last(1), addr_last(2)],
            ),
            (
                "same voting power",
                2u64,
                vec![
                    ValidatorElectionInfo {
                        address: addr_last(1),
                        voting_power: U256::from(300) * scale,
                        vote_address: vec![1],
                    },
                    ValidatorElectionInfo {
                        address: addr_last(2),
                        voting_power: U256::from(100) * scale,
                        vote_address: vec![2],
                    },
                    ValidatorElectionInfo {
                        address: addr_last(3),
                        voting_power: U256::from(100) * scale,
                        vote_address: vec![3],
                    },
                ],
                vec![addr_last(1), addr_last(2)],
            ),
            (
                "zero voting power and k > len(validators)",
                5u64,
                vec![
                    ValidatorElectionInfo {
                        address: addr_last(1),
                        voting_power: U256::from(300) * scale,
                        vote_address: vec![1],
                    },
                    ValidatorElectionInfo {
                        address: addr_last(2),
                        voting_power: U256::zero(),
                        vote_address: vec![2],
                    },
                ],
                vec![addr_last(1)],
            ),
            (
                "all zero voting power",
                2u64,
                vec![
                    ValidatorElectionInfo {
                        address: addr_last(1),
                        voting_power: U256::zero(),
                        vote_address: vec![1],
                    },
                    ValidatorElectionInfo {
                        address: addr_last(2),
                        voting_power: U256::zero(),
                        vote_address: vec![2],
                    },
                ],
                vec![],
            ),
        ];

        for (desc, k, validators, expected) in test_cases {
            let elected = get_top_validators_by_voting_power(validators, U256::from(k));
            assert_eq!(elected.validators, expected, "case: {desc}");
        }
    }
}
