//! Verified ticket output types (`User`, `UserId`, `Realm`, `BirthDate`, version constants).

use crate::identity::{AccountId, OnlineId, ServiceId};
use crate::ticket::ParsedTicket;
use alloc::boxed::Box;
use core::{fmt, str, time::Duration};

/// Version word for PSN 2.0 tickets (`0x2100_0000`).
pub const VERSION_20: u32 = 0x2100_0000;
/// Version word shared by PSN 2.1 and RPCN 2.1 tickets (`0x2101_0000`).
pub const VERSION_21: u32 = 0x2101_0000;
/// Version word for PSN 3.0 tickets (`0x3100_0000`).
pub const VERSION_30: u32 = 0x3100_0000;

/// Authenticated ticket authority realm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Realm {
    /// Official Sony PlayStation Network (`secp192r1` + `SHA-1` over ticket prefix).
    Psn,
    /// RPCS3 RPCN network (`secp224k1` + `SHA-224` over body section).
    Rpcn,
}

/// Collision-safe composite user identifier pairing [`Realm`] and [`AccountId`].
///
/// PSN and RPCN allocate numeric 64-bit account IDs independently; always key
/// persistence and session tables by `UserId` rather than bare [`AccountId`].
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UserId {
    pub realm: Realm,
    pub account_id: AccountId,
}

impl fmt::Debug for UserId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserId")
            .field("realm", &self.realm)
            .field("account_id", &self.account_id)
            .finish()
    }
}

/// Raw birthdate components present in `3.0` (`VERSION_30`) PSN tickets.
/// Calendar validity is not asserted. `Debug` redacts personal values.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BirthDate {
    pub year: u16,
    pub month: u8,
    pub day: u8,
}

impl fmt::Debug for BirthDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BirthDate([redacted])")
    }
}

/// Sealed, owned user identity and ticket attributes emitted only after
/// [`Verifier::verify_at`](crate::Verifier::verify_at) completes signature and
/// policy verification.
///
/// `Debug` output is always redacted.
#[derive(Clone, PartialEq, Eq)]
pub struct User {
    id: UserId,
    online_id: OnlineId,
    service_id: ServiceId,
    version: u32,
    key_marker: [u8; 4],
    serial: [u8; 20],
    issuer_id: u32,
    issued: Duration,
    expires: Duration,
    region: [u8; 4],
    domain: [u8; 4],
    domain_len: u8,
    status: u32,
    date_of_birth: Option<BirthDate>,
    cookie: Option<Box<[u8]>>,
    entitlements: Option<Box<[u8]>>,
}

impl User {
    pub(crate) fn from_verified(
        parsed: ParsedTicket<'_>,
        issued: Duration,
        expires: Duration,
    ) -> Self {
        Self {
            id: UserId {
                realm: parsed.realm,
                account_id: parsed.account_id,
            },
            online_id: parsed.online_id,
            service_id: parsed.service_id,
            version: parsed.version,
            key_marker: parsed.key_marker,
            serial: parsed.serial,
            issuer_id: parsed.issuer_id,
            issued,
            expires,
            region: parsed.region,
            domain: parsed.domain,
            domain_len: parsed.domain_len,
            status: parsed.status,
            date_of_birth: parsed.date_of_birth,
            cookie: parsed.cookie.map(Box::from),
            entitlements: parsed.entitlements.map(Box::from),
        }
    }

    /// Collision-safe composite key `(Realm, AccountId)` for persistence and sessions.
    pub const fn id(&self) -> UserId {
        self.id
    }

    /// Authenticated authority realm (`Realm::Psn` or `Realm::Rpcn`).
    pub const fn realm(&self) -> Realm {
        self.id.realm
    }

    /// Numeric 64-bit account ID within [`Self::realm`].
    pub const fn account_id(&self) -> AccountId {
        self.id.account_id
    }

    /// Validated logical online ID (`<= 16` UTF-8 bytes, no NUL).
    pub const fn online_id(&self) -> &OnlineId {
        &self.online_id
    }

    /// Verified 24-byte service identifier from the ticket body.
    pub const fn service_id(&self) -> &ServiceId {
        &self.service_id
    }

    /// Wire ticket version word (`VERSION_20`, `VERSION_21`, or `VERSION_30`).
    pub const fn version(&self) -> u32 {
        self.version
    }

    /// Four-byte footer key marker present on the verified ticket.
    pub const fn key_marker(&self) -> [u8; 4] {
        self.key_marker
    }

    /// Exact 20-byte ticket serial from body field 0.
    pub const fn serial(&self) -> &[u8; 20] {
        &self.serial
    }

    /// Unsigned 32-bit wire `issuer_id` (e.g. `0x100` on production PSN and RPCN).
    pub const fn issuer_id(&self) -> u32 {
        self.issuer_id
    }

    /// Ticket issue timestamp as duration elapsed since `1970-01-01T00:00:00Z` (`UNIX_EPOCH`).
    pub const fn issued(&self) -> Duration {
        self.issued
    }

    /// Ticket expiration timestamp as duration elapsed since `1970-01-01T00:00:00Z` (`UNIX_EPOCH`).
    pub const fn expires(&self) -> Duration {
        self.expires
    }

    /// Exact four-byte region field from the ticket body.
    pub const fn region(&self) -> [u8; 4] {
        self.region
    }

    /// Validated UTF-8 domain string (up to 4 bytes, NUL padding stripped).
    pub fn domain(&self) -> &str {
        str::from_utf8(&self.domain[..usize::from(self.domain_len)]).expect("validated domain")
    }

    /// Packed 32-bit account/age status flags from the ticket body.
    pub const fn status(&self) -> u32 {
        self.status
    }

    /// Birthdate components when present (`VERSION_30` PSN layout).
    pub const fn date_of_birth(&self) -> Option<BirthDate> {
        self.date_of_birth
    }

    /// Optional request cookie bytes present in 13-field `Rpcn21` tickets.
    pub fn cookie(&self) -> Option<&[u8]> {
        self.cookie.as_deref()
    }

    /// Optional opaque `0x3001` entitlement bytes present in `Psn21` tickets.
    pub fn entitlements(&self) -> Option<&[u8]> {
        self.entitlements.as_deref()
    }
}

impl fmt::Debug for User {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("User([redacted])")
    }
}
