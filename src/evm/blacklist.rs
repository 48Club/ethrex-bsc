//! Nano hardfork security blacklist (`NANO_BLACKLIST`).
//!
//! Blocks transactions sent from or directly targeting any of the three BSC bridge incident
//! addresses once Nano is active, and skips blacklisted EIP-7702 delegation authorities via
//! `Environment.eip7702_skip_authority`.

use ethereum_types::{Address, H160};
use ethrex_common::types::TxKind;

/// Three addresses permanently frozen from Nano onward on BSC Mainnet (`chain_id == 56`).
pub const NANO_BLACKLIST: [Address; 3] = [
    // 0x489A8756C18C0b8B24EC2a2b9FF3D4d447F79BEc
    H160([
        0x48, 0x9a, 0x87, 0x56, 0xc1, 0x8c, 0x0b, 0x8b, 0x24, 0xec, 0x2a, 0x2b, 0x9f, 0xf3, 0xd4,
        0xd4, 0x47, 0xf7, 0x9b, 0xec,
    ]),
    // 0xFd6042Df3D74ce9959922FeC559d7995F3933c55
    H160([
        0xfd, 0x60, 0x42, 0xdf, 0x3d, 0x74, 0xce, 0x99, 0x59, 0x92, 0x2f, 0xec, 0x55, 0x9d, 0x79,
        0x95, 0xf3, 0x93, 0x3c, 0x55,
    ]),
    // 0xdb789Eb5BDb4E559beD199B8b82dED94e1d056C9
    H160([
        0xdb, 0x78, 0x9e, 0xb5, 0xbd, 0xb4, 0xe5, 0x59, 0xbe, 0xd1, 0x99, 0xb8, 0xb8, 0x2d, 0xed,
        0x94, 0xe1, 0xd0, 0x56, 0xc9,
    ]),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("blacklisted Nano address {0:?}")]
pub struct BlacklistedAddressError(pub Address);

/// Returns `true` if `addr` is in [`NANO_BLACKLIST`].
#[inline]
pub fn is_blacklisted(addr: &Address) -> bool {
    NANO_BLACKLIST.contains(addr)
}

/// Rejects transactions where `sender` or `to` is in [`NANO_BLACKLIST`].
#[inline]
pub fn check_tx_basic_blacklist(
    sender: Address,
    to: TxKind,
) -> Result<(), BlacklistedAddressError> {
    if is_blacklisted(&sender) {
        return Err(BlacklistedAddressError(sender));
    }
    if let TxKind::Call(target) = to
        && is_blacklisted(&target)
    {
        return Err(BlacklistedAddressError(target));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn test_nano_blacklist_addresses_and_check() {
        let b0 = Address::from_str("0x489A8756C18C0b8B24EC2a2b9FF3D4d447F79BEc").unwrap();
        let b1 = Address::from_str("0xFd6042Df3D74ce9959922FeC559d7995F3933c55").unwrap();
        let b2 = Address::from_str("0xdb789Eb5BDb4E559beD199B8b82dED94e1d056C9").unwrap();
        assert_eq!(NANO_BLACKLIST, [b0, b1, b2]);
        assert!(is_blacklisted(&b0));
        assert!(check_tx_basic_blacklist(b0, TxKind::Create).is_err());
        assert!(check_tx_basic_blacklist(Address::zero(), TxKind::Call(b2)).is_err());
        assert!(check_tx_basic_blacklist(Address::zero(), TxKind::Create).is_ok());
    }
}
