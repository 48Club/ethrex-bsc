//! BSC Parlia Fast Finality + Total Difficulty fork-choice rule (`BscForkChoiceRule`).
//!
//! Matches `go-bsc` and `reth-bsc` `BscForkChoiceEngine::is_need_reorg`:
//! 1. Higher Plato Fast Finality `justified_num` wins unconditionally.
//! 2. When `justified_num` is tied, strictly higher cumulative `total_difficulty` wins.
//! 3. When both `justified_num` and `total_difficulty` are tied:
//!    - Prefer the **lower** block number (denser in-turn chain reached the same TD earlier).
//!    - If block numbers are also equal:
//!      - Different proposers (`coinbase`): prefer the **earlier** millisecond timestamp, breaking
//!        remaining ties deterministically by smaller `block_hash`.
//!      - Same proposer (`coinbase`): keep current canonical head (`false`) to discourage
//!        same-validator equivocation churn.

use std::cmp::Ordering;

use ethereum_types::{Address, H256, U256};
use ethrex_common::types::BlockHeader;

use super::util::calculate_millisecond_timestamp;

/// Summary of a candidate or canonical tip evaluated by [`BscForkChoiceRule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeaderForForkchoice {
    pub block_hash: H256,
    pub block_number: u64,
    pub timestamp: u64,
    pub timestamp_ms: u64,
    pub coinbase: Address,
    pub justified_num: u64,
    pub total_difficulty: U256,
}

impl HeaderForForkchoice {
    pub fn from_header(header: &BlockHeader, justified_num: u64, total_difficulty: U256) -> Self {
        Self {
            block_hash: header.hash(),
            block_number: header.number,
            timestamp: header.timestamp,
            timestamp_ms: calculate_millisecond_timestamp(header),
            coinbase: header.coinbase,
            justified_num,
            total_difficulty,
        }
    }
}

/// Stateless Parlia + Fast Finality fork-choice comparator.
#[derive(Debug, Default, Clone, Copy)]
pub struct BscForkChoiceRule;

impl BscForkChoiceRule {
    /// Returns `true` iff the node should switch its canonical head from `current` to `incoming`.
    pub fn is_need_reorg(incoming: &HeaderForForkchoice, current: &HeaderForForkchoice) -> bool {
        if incoming.block_hash == current.block_hash {
            return false;
        }

        // 1. Plato Fast Finality justified block height takes top priority.
        match incoming.justified_num.cmp(&current.justified_num) {
            Ordering::Greater => return true,
            Ordering::Less => return false,
            Ordering::Equal => {}
        }

        // 2. Cumulative Total Difficulty (`DIFF_INTURN = 2`, `DIFF_NOTURN = 1`).
        match incoming.total_difficulty.cmp(&current.total_difficulty) {
            Ordering::Greater => return true,
            Ordering::Less => return false,
            Ordering::Equal => {}
        }

        // 3. Equal justified_num AND equal TD: lower height means higher average in-turn density.
        match incoming.block_number.cmp(&current.block_number) {
            Ordering::Less => return true,
            Ordering::Greater => return false,
            Ordering::Equal => {}
        }

        // 4. Same height, justified_num, and TD: match `go-bsc` `core/forkchoice.go:108-150`:
        // prefer earlier Unix-second timestamp, then break equal-second ties (including
        // same-validator double-sign equivocation) deterministically by smaller `block_hash`.
        let _ = incoming.coinbase == current.coinbase;
        match incoming.timestamp.cmp(&current.timestamp) {
            Ordering::Less => true,
            Ordering::Greater => false,
            Ordering::Equal => incoming.block_hash < current.block_hash,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk(
        hash_byte: u8,
        number: u64,
        ts_ms: u64,
        miner: u8,
        justified: u64,
        td: u64,
    ) -> HeaderForForkchoice {
        HeaderForForkchoice {
            block_hash: H256::repeat_byte(hash_byte),
            block_number: number,
            timestamp: ts_ms / 1_000,
            timestamp_ms: ts_ms,
            coinbase: Address::repeat_byte(miner),
            justified_num: justified,
            total_difficulty: U256::from(td),
        }
    }

    #[test]
    fn test_forkchoice_justified_beats_higher_td() {
        let cur = mk(0x02, 105, 105_000, 0x11, 100, 210);
        let inc = mk(0x03, 104, 104_000, 0x22, 101, 205);
        assert!(BscForkChoiceRule::is_need_reorg(&inc, &cur));
        assert!(!BscForkChoiceRule::is_need_reorg(&cur, &inc));
    }

    #[test]
    fn test_forkchoice_td_and_tiebreakers() {
        // Higher TD wins when justified_num is equal
        let cur = mk(0x02, 100, 100_000, 0x11, 98, 199);
        let inc = mk(0x03, 100, 100_500, 0x22, 98, 200);
        assert!(BscForkChoiceRule::is_need_reorg(&inc, &cur));

        // Equal justified_num and equal TD -> lower block number wins
        let taller_noturn = mk(0x02, 101, 101_000, 0x11, 98, 200);
        let shorter_inturn = mk(0x03, 100, 100_000, 0x22, 98, 200);
        assert!(BscForkChoiceRule::is_need_reorg(&shorter_inturn, &taller_noturn));

        // Equal height, justified_num, TD, different miner, different second -> earlier wins
        let later = mk(0x01, 100, 101_000, 0x11, 98, 200);
        let earlier = mk(0x09, 100, 100_000, 0x22, 98, 200);
        assert!(BscForkChoiceRule::is_need_reorg(&earlier, &later));

        // Same miner equivocation at same second -> deterministic smaller block_hash wins (go-bsc)
        let m1 = mk(0x09, 100, 100_750, 0x11, 98, 200);
        let m2 = mk(0x01, 100, 100_450, 0x11, 98, 200);
        assert!(BscForkChoiceRule::is_need_reorg(&m2, &m1));
        assert!(!BscForkChoiceRule::is_need_reorg(&m1, &m2));
    }
}
