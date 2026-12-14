//! One-time PSN (`secp192r1` + `SHA-1`) public-key recovery from two captured tickets.

use crate::crypto::curve::SECP192R1;
use crate::crypto::der::parse_der_ecdsa;
use crate::crypto::hash::sha1;
use crate::crypto::uint::U256;
use crate::ticket;
use crate::user::Realm;
use alloc::string::String;
use core::fmt;

/// Error returned by [`Key::recover_psn`](crate::Key::recover_psn).
///
/// Contains structural and mathematical failure categories only; ticket bytes and
/// user claims are never included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecoverError {
    /// Either ticket failed strict binary wire-format validation.
    MalformedTicket,
    /// Either ticket belongs to `Realm::Rpcn` rather than official PSN (`Realm::Psn`).
    NotPsnTicket,
    /// Either ticket carries a malformed or out-of-range ASN.1 DER ECDSA signature.
    InvalidSignature,
    /// Both tickets share multiple candidate keys (for example, the same cached PSN ticket was passed twice).
    Ambiguous,
    /// No single `secp192r1` public key satisfies both PSN tickets.
    NoMatchingKey,
}

impl fmt::Display for RecoverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::MalformedTicket => f.write_str("ticket failed wire-format parsing"),
            Self::NotPsnTicket => f.write_str("public-key recovery requires two PSN tickets"),
            Self::InvalidSignature => f.write_str("ticket has malformed ECDSA DER signature"),
            Self::Ambiguous => f.write_str(
                "tickets yielded multiple common candidate keys; supply two distinct PSN tickets",
            ),
            Self::NoMatchingKey => {
                f.write_str("tickets do not share a common secp192r1 public key")
            }
        }
    }
}

impl core::error::Error for RecoverError {}

pub(crate) fn recover_psn(
    ticket_a: &[u8],
    ticket_b: &[u8],
) -> Result<(String, String), RecoverError> {
    let candidates_a = ticket_candidates(ticket_a)?;
    let candidates_b = ticket_candidates(ticket_b)?;

    let mut matched: Option<(U256, U256)> = None;
    let mut match_count = 0usize;

    for &pt_a in &candidates_a.0[..candidates_a.1] {
        if candidates_b.0[..candidates_b.1].contains(&pt_a) {
            matched = Some(pt_a);
            match_count += 1;
        }
    }

    match (match_count, matched) {
        (0, _) => Err(RecoverError::NoMatchingKey),
        (1, Some((x, y))) => Ok((encode_hex_24(x), encode_hex_24(y))),
        _ => Err(RecoverError::Ambiguous),
    }
}

fn ticket_candidates(raw: &[u8]) -> Result<([(U256, U256); 4], usize), RecoverError> {
    let parsed = ticket::parse(raw).map_err(|_| RecoverError::MalformedTicket)?;
    if parsed.realm != Realm::Psn {
        return Err(RecoverError::NotPsnTicket);
    }
    let Some((r, s)) = parse_der_ecdsa(parsed.signature, 2) else {
        return Err(RecoverError::InvalidSignature);
    };
    let digest = sha1(parsed.signed_bytes);
    SECP192R1
        .recover_candidates(&digest, r, s)
        .ok_or(RecoverError::InvalidSignature)
}

fn encode_hex_24(coord: U256) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let bytes = coord.to_be_32();
    debug_assert!(bytes[..8].iter().all(|&b| b == 0));
    let mut out = String::with_capacity(48);
    for &b in &bytes[8..32] {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}
