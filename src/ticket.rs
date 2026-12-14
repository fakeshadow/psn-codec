//! Internal stack-bounded NP ticket wire parser (zero heap allocations).

use crate::error::FormatError;
use crate::identity::{AccountId, OnlineId, ServiceId};
use crate::user::{BirthDate, Realm, VERSION_20, VERSION_21, VERSION_30};

const MAX_TICKET_BYTES: usize = 65_536;
const MAX_FIELDS: usize = 64;

const BODY: u16 = 0x3000;
const ENTITLEMENT: u16 = 0x3001;
const FOOTER: u16 = 0x3002;
const AGE: u16 = 0x3010;
const DATE_OF_BIRTH: u16 = 0x3011;

#[derive(Clone, Copy, Debug)]
pub(crate) struct FormatFailure {
    pub(crate) reason: FormatError,
    pub(crate) offset: usize,
    pub(crate) version: Option<u32>,
}

#[derive(Clone, Copy)]
struct Field<'a> {
    tag: u16,
    start: usize,
    end: usize,
    data: &'a [u8],
}

impl Field<'_> {
    const EMPTY: Self = Self {
        tag: 0,
        start: 0,
        end: 0,
        data: &[],
    };
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Layout {
    Rpcn21 { unsigned: bool },
    Psn20,
    Psn21,
    Psn30,
}

pub(crate) struct ParsedTicket<'a> {
    pub(crate) realm: Realm,
    pub(crate) unsigned_rpcn: bool,
    pub(crate) version: u32,
    pub(crate) key_marker: [u8; 4],
    pub(crate) signature: &'a [u8],
    pub(crate) signed_bytes: &'a [u8],
    pub(crate) serial: [u8; 20],
    pub(crate) issuer_id: u32,
    pub(crate) issued_ms: u64,
    pub(crate) expires_ms: u64,
    pub(crate) account_id: AccountId,
    pub(crate) online_id: OnlineId,
    pub(crate) region: [u8; 4],
    pub(crate) domain: [u8; 4],
    pub(crate) domain_len: u8,
    pub(crate) service_id: ServiceId,
    pub(crate) status: u32,
    pub(crate) date_of_birth: Option<BirthDate>,
    pub(crate) cookie: Option<&'a [u8]>,
    pub(crate) entitlements: Option<&'a [u8]>,
}

const fn fail(reason: FormatError, offset: usize, version: Option<u32>) -> FormatFailure {
    FormatFailure {
        reason,
        offset,
        version,
    }
}

/// Walk TLVs within `start..end` into a fixed stack buffer `[Field; N]`.
/// Extra fields beyond `N` still have their framing verified before reporting `overflow_reason`.
fn walk_fixed<'a, const N: usize>(
    raw: &'a [u8],
    start: usize,
    end: usize,
    count: &mut usize,
    version: u32,
    overflow_reason: FormatError,
) -> Result<([Field<'a>; N], usize), FormatFailure> {
    let mut fields = [Field::EMPTY; N];
    let mut stored = 0usize;
    let mut overflow_at = None;
    let mut pos = start;
    while pos < end {
        if end - pos < 4 {
            return Err(fail(FormatError::TruncatedField, pos, Some(version)));
        }
        if *count >= MAX_FIELDS {
            return Err(fail(FormatError::SizeLimitExceeded, pos, Some(version)));
        }
        *count += 1;
        let tag = u16::from_be_bytes([raw[pos], raw[pos + 1]]);
        let size = usize::from(u16::from_be_bytes([raw[pos + 2], raw[pos + 3]]));
        if size > end - pos - 4 {
            return Err(fail(FormatError::TruncatedField, pos, Some(version)));
        }
        let next = pos + 4 + size;
        if stored < N {
            fields[stored] = Field {
                tag,
                start: pos,
                end: next,
                data: &raw[pos + 4..next],
            };
            stored += 1;
        } else if overflow_at.is_none() {
            overflow_at = Some(pos);
        }
        pos = next;
    }
    if let Some(at) = overflow_at {
        return Err(fail(overflow_reason, at, Some(version)));
    }
    Ok((fields, stored))
}

fn require_field<'a>(
    fields: &[Field<'a>],
    index: usize,
    section_end: usize,
    expected_tag: u16,
    expected_width: Option<usize>,
    version: u32,
) -> Result<Field<'a>, FormatFailure> {
    let Some(&field) = fields.get(index) else {
        return Err(fail(FormatError::MissingField, section_end, Some(version)));
    };
    if field.tag != expected_tag {
        return Err(fail(
            FormatError::UnexpectedFieldType,
            field.start,
            Some(version),
        ));
    }
    if let Some(width) = expected_width
        && field.data.len() != width
    {
        return Err(fail(
            FormatError::InvalidWidth,
            field.start + 2,
            Some(version),
        ));
    }
    Ok(field)
}

fn padded_text(data: &[u8]) -> Result<&str, FormatError> {
    let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
    if data[end..].iter().any(|&b| b != 0) {
        return Err(FormatError::InvalidPadding);
    }
    core::str::from_utf8(&data[..end]).map_err(|_| FormatError::InvalidText)
}

pub(crate) fn parse(raw: &[u8]) -> Result<ParsedTicket<'_>, FormatFailure> {
    let peek_version = raw
        .get(..4)
        .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
    if raw.len() > MAX_TICKET_BYTES {
        return Err(fail(FormatError::SizeLimitExceeded, 0, peek_version));
    }
    let Some(version) = peek_version else {
        return Err(fail(FormatError::TruncatedHeader, 0, None));
    };
    if !matches!(version, VERSION_20 | VERSION_21 | VERSION_30) {
        return Err(fail(FormatError::UnsupportedVersion, 0, Some(version)));
    }
    if raw.len() < 8 {
        return Err(fail(FormatError::TruncatedHeader, 0, Some(version)));
    }
    let declared = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
    if u64::from(declared) != (raw.len() - 8) as u64 {
        return Err(fail(FormatError::DeclaredLengthMismatch, 4, Some(version)));
    }

    let mut count = 0usize;
    let (top_buf, top_len) = walk_fixed::<2>(
        raw,
        8,
        raw.len(),
        &mut count,
        version,
        FormatError::InvalidSectionLayout,
    )?;
    let top = &top_buf[..top_len];
    if top.len() != 2 || top[0].tag != BODY || top[1].tag != FOOTER {
        let offset = top
            .iter()
            .find(|f| f.tag != BODY && f.tag != FOOTER)
            .map_or(8, |f| f.start);
        return Err(fail(
            FormatError::InvalidSectionLayout,
            offset,
            Some(version),
        ));
    }

    let body_section = top[0];
    let footer_section = top[1];
    let (body_buf, body_len) = walk_fixed::<13>(
        raw,
        body_section.start + 4,
        body_section.end,
        &mut count,
        version,
        FormatError::UnexpectedField,
    )?;
    let body_fields = &body_buf[..body_len];

    let (footer_buf, footer_len) = walk_fixed::<2>(
        raw,
        footer_section.start + 4,
        footer_section.end,
        &mut count,
        version,
        FormatError::UnexpectedField,
    )?;
    let footer_fields = &footer_buf[..footer_len];
    if footer_fields.len() < 2 {
        return Err(fail(
            FormatError::MissingField,
            footer_section.start,
            Some(version),
        ));
    }

    let marker_field = require_field(footer_fields, 0, footer_section.end, 8, Some(4), version)?;
    let sig_field = require_field(footer_fields, 1, footer_section.end, 8, None, version)?;
    if sig_field.data.is_empty() {
        return Err(fail(
            FormatError::InvalidWidth,
            sig_field.start,
            Some(version),
        ));
    }

    let key_marker: [u8; 4] = marker_field
        .data
        .try_into()
        .expect("validated 4-byte marker");
    let unsigned_rpcn = key_marker == [0; 4]
        && sig_field.data.len() == 56
        && sig_field.data.iter().all(|&b| b == 0);
    let rpcn_convention = key_marker == *b"RPCN" || unsigned_rpcn;

    let layout = match version {
        VERSION_20 => {
            if rpcn_convention {
                return Err(fail(
                    FormatError::InvalidSectionLayout,
                    marker_field.start + 4,
                    Some(version),
                ));
            }
            Layout::Psn20
        }
        VERSION_21 => {
            if rpcn_convention {
                Layout::Rpcn21 {
                    unsigned: unsigned_rpcn,
                }
            } else {
                Layout::Psn21
            }
        }
        VERSION_30 => {
            if rpcn_convention {
                return Err(fail(
                    FormatError::InvalidSectionLayout,
                    marker_field.start + 4,
                    Some(version),
                ));
            }
            Layout::Psn30
        }
        _ => unreachable!("version checked above"),
    };

    let schema: [(u16, usize); 9] = [
        (8, 20),
        (1, 4),
        (7, 8),
        (7, 8),
        (2, 8),
        (4, 32),
        (8, 4),
        (4, 4),
        (8, 24),
    ];
    for (i, (tag, width)) in schema.into_iter().enumerate() {
        let field = require_field(body_fields, i, body_section.end, tag, Some(width), version)?;
        if matches!(i, 5 | 7 | 8)
            && let Err(reason) = padded_text(field.data)
        {
            return Err(fail(reason, field.start + 4, Some(version)));
        }
    }

    let name_field = body_fields[5];
    let name_str = padded_text(name_field.data).expect("validated UTF-8 name");
    let Ok(online_id) = OnlineId::try_from(name_str) else {
        return Err(fail(
            FormatError::InvalidWidth,
            name_field.start + 4,
            Some(version),
        ));
    };

    let domain_str = padded_text(body_fields[7].data).expect("validated UTF-8 domain");
    let mut domain = [0u8; 4];
    domain[..domain_str.len()].copy_from_slice(domain_str.as_bytes());
    let domain_len = domain_str.len() as u8;

    let mut date_of_birth = None;
    let mut cookie = None;
    let mut entitlements = None;

    let status_index = if layout == Layout::Psn30 { 10 } else { 9 };
    let status_field = require_field(
        body_fields,
        status_index,
        body_section.end,
        1,
        Some(4),
        version,
    )?;

    match layout {
        Layout::Rpcn21 { .. } => {
            if body_fields.len() < 12 {
                return Err(fail(
                    FormatError::MissingField,
                    body_section.end,
                    Some(version),
                ));
            }
            let empty_start = if body_fields.len() == 13 {
                let cookie_field =
                    require_field(body_fields, 10, body_section.end, 8, None, version)?;
                if cookie_field.data.is_empty() {
                    return Err(fail(
                        FormatError::InvalidWidth,
                        cookie_field.start,
                        Some(version),
                    ));
                }
                cookie = Some(cookie_field.data);
                11
            } else {
                10
            };
            for i in empty_start..empty_start + 2 {
                require_field(body_fields, i, body_section.end, 0, Some(0), version)?;
            }
        }
        Layout::Psn20 | Layout::Psn21 => {
            if body_fields.len() < 12 {
                return Err(fail(
                    FormatError::MissingField,
                    body_section.end,
                    Some(version),
                ));
            }
            if body_fields.len() > 12 {
                return Err(fail(
                    FormatError::UnexpectedField,
                    body_fields[12].start,
                    Some(version),
                ));
            }
            if layout == Layout::Psn21 && body_fields[10].tag == ENTITLEMENT {
                let ent_field = require_field(
                    body_fields,
                    10,
                    body_section.end,
                    ENTITLEMENT,
                    None,
                    version,
                )?;
                entitlements = Some(ent_field.data);
            } else {
                require_field(body_fields, 10, body_section.end, 0, Some(0), version)?;
            }
            require_field(body_fields, 11, body_section.end, 0, Some(0), version)?;
        }
        Layout::Psn30 => {
            if body_fields.len() < 13 {
                return Err(fail(
                    FormatError::MissingField,
                    body_section.end,
                    Some(version),
                ));
            }
            let dob_field = require_field(
                body_fields,
                9,
                body_section.end,
                DATE_OF_BIRTH,
                Some(4),
                version,
            )?;
            date_of_birth = Some(BirthDate {
                year: u16::from_be_bytes([dob_field.data[0], dob_field.data[1]]),
                month: dob_field.data[2],
                day: dob_field.data[3],
            });
            require_field(body_fields, 11, body_section.end, AGE, Some(0), version)?;
            require_field(body_fields, 12, body_section.end, 0, Some(0), version)?;
        }
    }

    let (realm, unsigned_flag, signed_bytes) = match layout {
        Layout::Rpcn21 { unsigned } => (
            Realm::Rpcn,
            unsigned,
            &raw[body_section.start..body_section.end],
        ),
        Layout::Psn20 | Layout::Psn21 | Layout::Psn30 => {
            (Realm::Psn, false, &raw[..sig_field.start + 4])
        }
    };

    let serial: [u8; 20] = body_fields[0].data.try_into().expect("validated serial");
    let issuer_id = u32::from_be_bytes(body_fields[1].data.try_into().expect("validated issuer"));
    let issued_ms = u64::from_be_bytes(body_fields[2].data.try_into().expect("validated issued"));
    let expires_ms = u64::from_be_bytes(body_fields[3].data.try_into().expect("validated expires"));
    let account_id = AccountId::from(u64::from_be_bytes(
        body_fields[4].data.try_into().expect("validated account"),
    ));
    let region: [u8; 4] = body_fields[6].data.try_into().expect("validated region");
    let service_id = ServiceId::try_from(body_fields[8].data).expect("validated service width");
    let status = u32::from_be_bytes(status_field.data.try_into().expect("validated status"));

    Ok(ParsedTicket {
        realm,
        unsigned_rpcn: unsigned_flag,
        version,
        key_marker,
        signature: sig_field.data,
        signed_bytes,
        serial,
        issuer_id,
        issued_ms,
        expires_ms,
        account_id,
        online_id,
        region,
        domain,
        domain_len,
        service_id,
        status,
        date_of_birth,
        cookie,
        entitlements,
    })
}
