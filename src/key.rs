//! Elliptic-curve public key data type (`Key`) and validation error (`InvalidKey`).

use crate::crypto::curve::{Curve, SECP192R1, SECP224K1};
use crate::crypto::uint::U256;
use crate::recover::{self, RecoverError};
use alloc::string::String;
use core::fmt;

/// Official `RipleyTom/rpcn` `secp224k1` public key (`ticket_public.pem`).
const OFFICIAL_RPCN_X: [u8; 28] = [
    0xb0, 0x7b, 0xc0, 0xf0, 0xad, 0xdb, 0x97, 0x65, 0x7e, 0x9f, 0x38, 0x90, 0x39, 0xe8, 0xd2, 0xb9,
    0xc9, 0x7d, 0xc2, 0xa3, 0x1d, 0x30, 0x42, 0xe7, 0xd0, 0x47, 0x9b, 0x93,
];

const OFFICIAL_RPCN_Y: [u8; 28] = [
    0xd8, 0x1c, 0x42, 0xb0, 0xab, 0xdf, 0x6c, 0x42, 0x19, 0x1a, 0x31, 0xe3, 0x1f, 0x93, 0x34, 0x2f,
    0x8f, 0x03, 0x3b, 0xd5, 0x29, 0xc2, 0xc5, 0x7f, 0xdb, 0x5a, 0x0a, 0x7d,
];

/// Returned when public-key `(x, y)` coordinates are empty, malformed, out of bounds,
/// or do not lie on a supported ticket curve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidKey;

impl fmt::Display for InvalidKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid elliptic-curve public key coordinates")
    }
}

impl core::error::Error for InvalidKey {}

/// Elliptic-curve public key point `(x, y)`.
///
/// Construct the built-in official RPCN key with [`Key::rpcn`], a PSN title key
/// from 48-character hex coordinates with [`Key::psn`], or a custom key (such as a
/// self-hosted RPCN key) with [`Key::new`]. During initial server setup, recover a
/// title's PSN coordinate strings from two genuine captured PSN tickets with
/// [`Key::recover_psn`].
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Key {
    pub(crate) x: U256,
    pub(crate) y: U256,
}

impl Key {
    /// Construct a custom public key from non-empty big-endian `(x, y)` coordinate slices (`1..=32` bytes).
    pub const fn new(x: &[u8], y: &[u8]) -> Result<Self, InvalidKey> {
        if x.is_empty() || y.is_empty() {
            return Err(InvalidKey);
        }
        let Some(ux) = U256::from_be_slice(x) else {
            return Err(InvalidKey);
        };
        let Some(uy) = U256::from_be_slice(y) else {
            return Err(InvalidKey);
        };
        Ok(Self { x: ux, y: uy })
    }

    /// Official public key distributed by `RipleyTom/rpcn` (`ticket_public.pem`).
    pub const fn rpcn() -> Self {
        let key = match Self::new(&OFFICIAL_RPCN_X, &OFFICIAL_RPCN_Y) {
            Ok(this) => this.validate_point(&SECP224K1),
            Err(err) => Err(err),
        };
        match key {
            Ok(key) => key,
            Err(_) => panic!("Official RPCN Key MUST be generated correctly"),
        }
    }

    /// Construct a custom RPCN public key from 56-character big-endian hex `(x, y)`
    /// coordinate strings (`28` bytes each) on `secp224k1`.
    pub const fn rpcn_hex(x: &str, y: &str) -> Result<Self, InvalidKey> {
        let Some(xb) = decode_hex_28(x) else {
            return Err(InvalidKey);
        };
        let Some(yb) = decode_hex_28(y) else {
            return Err(InvalidKey);
        };
        match Self::new(&xb, &yb) {
            Ok(this) => this.validate_point(&SECP224K1),
            Err(err) => Err(err),
        }
    }

    /// Construct a PSN title public key from 48-character big-endian hex `(x, y)`
    /// coordinate strings (`24` bytes each) on `secp192r1` (`NIST P-192`).
    pub const fn psn(x: &str, y: &str) -> Result<Self, InvalidKey> {
        let Some(xb) = decode_hex_24(x) else {
            return Err(InvalidKey);
        };
        let Some(yb) = decode_hex_24(y) else {
            return Err(InvalidKey);
        };
        match Self::new(&xb, &yb) {
            Ok(this) => this.validate_point(&SECP192R1),
            Err(err) => Err(err),
        }
    }

    /// One-time development helper that recovers a title's `secp192r1` PSN public key
    /// as `(x_hex, y_hex)` strings from two distinct, trusted PSN tickets.
    ///
    /// Store the returned 48-character hex strings in configuration or `const` source
    /// and pass them to [`Key::psn`] in production; never auto-recover keys from
    /// untrusted client traffic at runtime.
    pub fn recover_psn(ticket_a: &[u8], ticket_b: &[u8]) -> Result<(String, String), RecoverError> {
        recover::recover_psn(ticket_a, ticket_b)
    }

    const fn validate_point(self, curve: &Curve) -> Result<Self, InvalidKey> {
        match curve.validate_point(self.x, self.y) {
            Some(_) => Ok(self),
            None => Err(InvalidKey),
        }
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Key").finish_non_exhaustive()
    }
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

const fn decode_hex_24(s: &str) -> Option<[u8; 24]> {
    let bytes = s.as_bytes();
    if bytes.len() != 48 {
        return None;
    }
    let mut out = [0u8; 24];
    let mut i = 0;
    while i < 24 {
        let Some(hi) = hex_nibble(bytes[2 * i]) else {
            return None;
        };
        let Some(lo) = hex_nibble(bytes[2 * i + 1]) else {
            return None;
        };
        out[i] = (hi << 4) | lo;
        i += 1;
    }
    Some(out)
}

const fn decode_hex_28(s: &str) -> Option<[u8; 28]> {
    let bytes = s.as_bytes();
    if bytes.len() != 56 {
        return None;
    }
    let mut out = [0u8; 28];
    let mut i = 0;
    while i < 28 {
        let Some(hi) = hex_nibble(bytes[2 * i]) else {
            return None;
        };
        let Some(lo) = hex_nibble(bytes[2 * i + 1]) else {
            return None;
        };
        out[i] = (hi << 4) | lo;
        i += 1;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpcn_hex_validates_curve_and_length() {
        let x = "b07bc0f0addb97657e9f389039e8d2b9c97dc2a31d3042e7d0479b93";
        let y = "d81c42b0abdf6c42191a31e31f93342f8f033bd529c2c57fdb5a0a7d";
        assert_eq!(Key::rpcn_hex(x, y), Ok(Key::rpcn()));

        let off_curve_y = "d81c42b0abdf6c42191a31e31f93342f8f033bd529c2c57fdb5a0a7e";
        assert_eq!(Key::rpcn_hex(x, off_curve_y), Err(InvalidKey));
        assert_eq!(Key::rpcn_hex("deadbeef", y), Err(InvalidKey));
        assert_eq!(
            Key::rpcn_hex(
                "z07bc0f0addb97657e9f389039e8d2b9c97dc2a31d3042e7d0479b93",
                y
            ),
            Err(InvalidKey)
        );
    }
}
