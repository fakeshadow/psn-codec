//! Borrowed-slice, zero-allocation `Verifier` implementation.

use crate::crypto::curve::{SECP192R1, SECP224K1};
use crate::crypto::der::parse_der_ecdsa;
use crate::crypto::hash::{sha1, sha224};
use crate::error::{Error, TimeError};
use crate::identity::{ServiceId, is_legacy_online_id};
use crate::key::Key;
use crate::ticket;
use crate::user::{Realm, User};
use core::{fmt, time::Duration};

/// Immutable, `Copy`, `const`-constructible, thread-safe (`Send + Sync`) NP ticket verifier.
///
/// Borrows caller-supplied key and policy slices so `Verifier` requires no `Vec`
/// or heap allocation.
#[derive(Clone, Copy)]
pub struct Verifier<'a> {
    keys: &'a [Key],
    allowed_services: &'a [ServiceId],
    allowed_service_patterns: &'a [&'a str],
    allowed_issuers: &'a [u32],
    clock_skew: Duration,
    allow_zero_account_id: bool,
    require_legacy_online_id: bool,
}

impl fmt::Debug for Verifier<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verifier")
            .field("key_count", &self.keys.len())
            .field(
                "service_rule_count",
                &(self.allowed_services.len() + self.allowed_service_patterns.len()),
            )
            .field("clock_skew", &self.clock_skew)
            .field("allow_zero_account_id", &self.allow_zero_account_id)
            .field("require_legacy_online_id", &self.require_legacy_online_id)
            .finish_non_exhaustive()
    }
}

impl<'a> Verifier<'a> {
    /// Construct a verifier trusting `keys` with strict post-signature defaults:
    /// - Zero clock skew (`Duration::ZERO`).
    /// - Zero `AccountId` rejected (`!account_id.is_zero()`).
    /// - Legacy `OnlineId` alphabet enforced (`3..=16` ASCII `[A-Za-z0-9_-]`).
    pub const fn new(keys: &'a [Key]) -> Self {
        Self {
            keys,
            allowed_services: &[],
            allowed_service_patterns: &[],
            allowed_issuers: &[],
            clock_skew: Duration::ZERO,
            allow_zero_account_id: false,
            require_legacy_online_id: true,
        }
    }

    /// Restrict accepted tickets to exact 24-byte [`ServiceId`] matches (or any
    /// substring in [`Self::allow_service_patterns`]). Empty slices impose no filter
    /// unless [`Self::allow_service_patterns`] is non-empty.
    pub const fn allow_services(mut self, services: &'a [ServiceId]) -> Self {
        self.allowed_services = services;
        self
    }

    /// Accept tickets whose canonical NUL-padded UTF-8 `ServiceId` contains any
    /// substring in `patterns` (e.g. `&["BLUS30442"]`). Empty strings never match.
    pub const fn allow_service_patterns(mut self, patterns: &'a [&'a str]) -> Self {
        self.allowed_service_patterns = patterns;
        self
    }

    /// Restrict accepted tickets to wire `issuer_id` values in `issuers` (e.g. `&[0x100]`).
    /// When empty, any `issuer_id` on an authentically signed ticket is accepted.
    pub const fn allow_issuers(mut self, issuers: &'a [u32]) -> Self {
        self.allowed_issuers = issuers;
        self
    }

    /// Configure symmetric clock-skew tolerance applied around `issued` and `expires`.
    pub const fn clock_skew(mut self, skew: Duration) -> Self {
        self.clock_skew = skew;
        self
    }

    /// Configure whether `AccountId::from(0)` is permitted (default: `false`).
    pub const fn allow_zero_account_id(mut self, allow: bool) -> Self {
        self.allow_zero_account_id = allow;
        self
    }

    /// Configure whether [`is_legacy_online_id`] (`3..=16` ASCII `[A-Za-z0-9_-]`) is
    /// required after signature verification (default: `true`).
    pub const fn require_legacy_online_id(mut self, require: bool) -> Self {
        self.require_legacy_online_id = require;
        self
    }

    /// Verify a raw binary NP ticket at `now`, returning an owned [`User`] on success.
    ///
    /// # Supplying `now`
    /// `now` must represent wall-clock time elapsed since the Unix epoch
    /// (`1970-01-01T00:00:00Z`), matching the millisecond Unix timestamps carried inside
    /// PSN and RPCN tickets:
    /// - With `std`: `SystemTime::now().duration_since(SystemTime::UNIX_EPOCH)?`
    /// - In `no_std` or tests: `Duration::from_millis(unix_epoch_ms)` or `Duration::from_secs(unix_epoch_secs)`
    pub fn verify_at(&self, raw: &[u8], now: Duration) -> Result<User, Error> {
        let parsed = ticket::parse(raw).map_err(|f| Error::MalformedTicket {
            reason: f.reason,
            offset: f.offset,
            version: f.version,
        })?;

        if parsed.unsigned_rpcn {
            return Err(Error::UnsignedRpcn);
        }

        let (curve, max_pad) = match parsed.realm {
            Realm::Psn => (&SECP192R1, 2),
            Realm::Rpcn => (&SECP224K1, 0),
        };

        let realm_has_keys = self
            .keys
            .iter()
            .any(|k| curve.validate_point(k.x, k.y).is_some());
        if !realm_has_keys {
            return Err(Error::RealmNotAllowed {
                realm: parsed.realm,
            });
        }

        let Some((r, s)) = parse_der_ecdsa(parsed.signature, max_pad) else {
            return Err(Error::InvalidSignature {
                realm: parsed.realm,
                key_marker: parsed.key_marker,
            });
        };

        let verified = match parsed.realm {
            Realm::Psn => {
                let digest = sha1(parsed.signed_bytes);
                self.keys.iter().any(|k| {
                    SECP192R1
                        .validate_point(k.x, k.y)
                        .is_some_and(|pt| SECP192R1.verify_digest(pt, &digest, r, s))
                })
            }
            Realm::Rpcn => {
                let digest = sha224(parsed.signed_bytes);
                self.keys.iter().any(|k| {
                    SECP224K1
                        .validate_point(k.x, k.y)
                        .is_some_and(|pt| SECP224K1.verify_digest(pt, &digest, r, s))
                })
            }
        };
        if !verified {
            return Err(Error::InvalidSignature {
                realm: parsed.realm,
                key_marker: parsed.key_marker,
            });
        }

        let issued = Duration::from_millis(parsed.issued_ms);
        let expires = Duration::from_millis(parsed.expires_ms);
        check_time_window(issued, expires, now, self.clock_skew).map_err(Error::Time)?;

        if !self.allow_zero_account_id && parsed.account_id.is_zero() {
            return Err(Error::ZeroAccountId);
        }

        if self.require_legacy_online_id && !is_legacy_online_id(parsed.online_id.as_str()) {
            return Err(Error::OnlineIdPolicy);
        }

        if !self.allowed_issuers.is_empty() && !self.allowed_issuers.contains(&parsed.issuer_id) {
            return Err(Error::IssuerNotAllowed {
                issuer_id: parsed.issuer_id,
            });
        }

        if !self.allowed_services.is_empty() || !self.allowed_service_patterns.is_empty() {
            let exact = self.allowed_services.contains(&parsed.service_id);
            let pattern = self
                .allowed_service_patterns
                .iter()
                .any(|pat| parsed.service_id.contains(pat));
            if !exact && !pattern {
                return Err(Error::ServiceMismatch);
            }
        }

        Ok(User::from_verified(parsed, issued, expires))
    }
}

fn check_time_window(
    issued: Duration,
    expires: Duration,
    now: Duration,
    skew: Duration,
) -> Result<(), TimeError> {
    if expires <= issued {
        return Err(TimeError::InvalidRange);
    }
    if issued.saturating_sub(skew) > now {
        return Err(TimeError::NotYetValid);
    }
    if now >= expires && now - expires >= skew {
        return Err(TimeError::Expired);
    }
    Ok(())
}
