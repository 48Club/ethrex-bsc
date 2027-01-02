//! Pre-HertzFix historical storage patches for BSC Mainnet (`56`) and Chapel Testnet (`97`).
//!
//! Reproduces the exact `go-bsc` storage state around blocks 33,851,236 / 34,078,390 (Mainnet)
//! and 35,541,040 / 35,610,733 (Chapel), see <https://forum.bnbchain.org/t/about-the-hertzfix/2400>.

use std::{collections::HashMap, str::FromStr, sync::LazyLock};

use ethereum_types::{Address, H256, U256};
use ethrex_vm::GeneralizedDatabase;

struct StoragePatch {
    address: Address,
    slots: Vec<(H256, U256)>,
}

fn parse_patch(addr_hex: &str, entries: &[(&str, &str)]) -> StoragePatch {
    let address = Address::from_str(addr_hex).expect("valid patch address");
    let slots = entries
        .iter()
        .map(|(k, v)| {
            let key = H256::from_str(k).expect("valid 32-byte slot key");
            let val_bytes = H256::from_str(v).expect("valid 32-byte slot value");
            (key, U256::from_big_endian(val_bytes.as_bytes()))
        })
        .collect();
    StoragePatch { address, slots }
}

static MAINNET_BEFORE: LazyLock<HashMap<H256, StoragePatch>> = LazyLock::new(|| {
    HashMap::from([
        // Mainnet block 33,851,236, txIndex 89
        (
            H256::from_str("0x7eba4edc7c1806d6ee1691d43513838931de5c94f9da56ec865721b402f775b0")
                .unwrap(),
            parse_patch(
                "0x00000000001f8b68515EfB546542397d3293CCfd",
                &[
                    (
                        "0x0000000000000000000000000000000000000000000000000000000000000001",
                        "0x00000000000000000000000052db206170b430da8223651d28830e56ba3cdc04",
                    ),
                    (
                        "0x0000000000000000000000000000000000000000000000000000000000000002",
                        "0x000000000000000000000000bb45f138499734bf5c0948d490c65903676ea1de",
                    ),
                    (
                        "0x65c95177950b486c2071bf2304da1427b9136564150fb97266ffb318b03a71cc",
                        "0x0000000000000000000000000000000000000000000000000000000000000001",
                    ),
                    (
                        "0x245e58a02bec784ccbdb9e022a84af83227a4125a22a5e68fcc596c7e436434e",
                        "0x0000000000000000000000000000000000000000000000000000000000000001",
                    ),
                    (
                        "0x1c4534c86090a60a9120f34c7b15254913c00bda3d4b276d6edb65c9f48a913f",
                        "0x0000000000000000000000000000000000000000000000000000000000000001",
                    ),
                    (
                        "0x0000000000000000000000000000000000000000000000000000000000000004",
                        "0x0000000000000000000000000000000000000000000000000000000000000019",
                    ),
                    (
                        "0x8a35acfbc15ff81a39ae7d344fd709f28e8600b4aa8c65c6b64bfe7fe36bd1b4",
                        "0x0000000000000000000000000000000000000000000000000000000000000000",
                    ),
                    (
                        "0x8a35acfbc15ff81a39ae7d344fd709f28e8600b4aa8c65c6b64bfe7fe36bd1b5",
                        "0x0000000000000000000000000000000000000000000000000000000000000000",
                    ),
                    (
                        "0x8a35acfbc15ff81a39ae7d344fd709f28e8600b4aa8c65c6b64bfe7fe36bd1b6",
                        "0x0000000000000000000000000000000000000000000000000000000000000000",
                    ),
                ],
            ),
        ),
    ])
});

/// Lightweight HertzFix patch dispatcher (no-op for blocks outside the pre-HertzFix window).
#[derive(Debug, Clone, Copy)]
pub struct HertzPatchManager {
    chain_id: u64,
    active: bool,
}

impl HertzPatchManager {
    pub fn new(chain_id: u64, is_hertz_fix_active: bool) -> Self {
        Self {
            chain_id,
            active: !is_hertz_fix_active && (chain_id == 56 || chain_id == 97),
        }
    }

    /// Returns `true` on pre-HertzFix blocks affected by `go-bsc`'s `NeedBadSharedStorage`
    /// (`params/config.go:1156`): Mainnet `33,851,236`; Chapel `35,547,779` & `35,548,081`.
    #[inline]
    pub fn needs_bad_shared_storage(chain_id: u64, block_number: u64) -> bool {
        matches!(
            (chain_id, block_number),
            (56, 33_851_236) | (97, 35_547_779 | 35_548_081)
        )
    }

    #[inline]
    pub fn patch_before_tx(&self, tx_hash: H256, db: &mut GeneralizedDatabase) {
        if !self.active {
            return;
        }
        if self.chain_id == 56
            && let Some(patch) = MAINNET_BEFORE.get(&tx_hash)
        {
            Self::apply_patch(patch, db);
        }
    }

    fn apply_patch(patch: &StoragePatch, db: &mut GeneralizedDatabase) {
        let cache = std::sync::Arc::make_mut(
            db.bad_shared_storage_cache
                .get_or_insert_with(|| std::sync::Arc::new(rustc_hash::FxHashMap::default())),
        );
        for &(slot, val) in &patch.slots {
            cache.insert((patch.address, slot), val);
        }
    }
}
