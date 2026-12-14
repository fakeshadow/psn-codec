//! Ticket verification error types (`Error`, `FormatError`, `TimeError`).

use crate::user::Realm;
use core::fmt;

/// Wire-format defect reason inside [`Error::MalformedTicket`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FormatError {
    SizeLimitExceeded,
    TruncatedHeader,
    DeclaredLengthMismatch,
    UnsupportedVersion,
    TruncatedField,
    InvalidSectionLayout,
    UnexpectedFieldType,
    InvalidWidth,
    InvalidText,
    InvalidPadding,
    MissingField,
    UnexpectedField,
}

/// Validity-window defect inside [`Error::Time`]. Metadata only, never timestamps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TimeError {
    InvalidRange,
    NotYetValid,
    Expired,
}

impl fmt::Display for TimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl core::error::Error for TimeError {}

/// Redacted, self-contained ticket verification error.
///
/// Claim-level variants (`Time`, `ZeroAccountId`, `IssuerNotAllowed`,
/// `ServiceMismatch`, `OnlineIdPolicy`) are only reachable after cryptographic
/// signature verification succeeds. No variant ever contains user PII or claim text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Input failed wire header, TLV framing, field width, UTF-8, or padding rules.
    MalformedTicket {
        reason: FormatError,
        offset: usize,
        version: Option<u32>,
    },
    /// Valid `Rpcn21` wire layout, but uses the unsigned `[0; 4]` + `[0u8; 56]` fallback.
    UnsignedRpcn,
    /// Ticket belongs to a [`Realm`] with no matching-curve keys supplied to [`Verifier`](crate::Verifier).
    RealmNotAllowed { realm: Realm },
    /// ASN.1 DER signature malformed or ECDSA verification failed across all trusted keys.
    InvalidSignature { realm: Realm, key_marker: [u8; 4] },
    /// Signature verified, but `issued`/`expires` failed against `now` and `clock_skew`.
    Time(TimeError),
    /// Signature verified, but `account_id` is zero while non-zero accounts are required.
    ZeroAccountId,
    /// Signature verified, but `issuer_id` is not in the configured allowed issuer slice.
    IssuerNotAllowed { issuer_id: u32 },
    /// Signature verified, but `service_id` did not match configured service rules.
    ServiceMismatch,
    /// Signature verified, but `online_id` failed `is_legacy_online_id` (`3..=16` ASCII).
    OnlineIdPolicy,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::MalformedTicket {
                reason,
                offset,
                version: Some(version),
            } => write!(
                f,
                "malformed ticket ({reason:?}) at byte {offset} (version {version:#010x})"
            ),
            Self::MalformedTicket {
                reason,
                offset,
                version: None,
            } => write!(f, "malformed ticket ({reason:?}) at byte {offset}"),
            Self::UnsignedRpcn => f.write_str("unsigned RPCN fallback ticket rejected"),
            Self::RealmNotAllowed { realm } => {
                write!(f, "ticket realm {realm:?} is not enabled on verifier")
            }
            Self::InvalidSignature { realm, key_marker } => write!(
                f,
                "invalid {realm:?} ECDSA signature (key marker {:02x}{:02x}{:02x}{:02x})",
                key_marker[0], key_marker[1], key_marker[2], key_marker[3]
            ),
            Self::Time(err) => write!(f, "ticket validity window error: {err:?}"),
            Self::ZeroAccountId => f.write_str("ticket account_id is zero"),
            Self::IssuerNotAllowed { issuer_id } => {
                write!(f, "ticket issuer_id {issuer_id:#x} is not allowed")
            }
            Self::ServiceMismatch => f.write_str("ticket service_id did not match verifier policy"),
            Self::OnlineIdPolicy => f.write_str("ticket online_id failed legacy ASCII policy"),
        }
    }
}

impl core::error::Error for Error {}
