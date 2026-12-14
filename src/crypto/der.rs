//! Canonical ASN.1 DER ECDSA `(r, s)` signature decoding.

use super::uint::U256;

/// Parse an ASN.1 DER ECDSA signature `SEQUENCE { INTEGER r, INTEGER s }`.
/// PSN signatures may include up to 2 trailing zero pad bytes after the DER sequence;
/// RPCN signatures must match the exact DER sequence length.
pub(crate) fn parse_der_ecdsa(sig: &[u8], max_trailing_zeros: usize) -> Option<(U256, U256)> {
    if sig.len() < 8 || sig[0] != 0x30 {
        return None;
    }
    let seq_len = usize::from(sig[1]);
    if seq_len >= 0x80 || 2 + seq_len > sig.len() {
        return None;
    }
    let trailing = &sig[2 + seq_len..];
    if trailing.len() > max_trailing_zeros || trailing.iter().any(|&b| b != 0) {
        return None;
    }
    let body = &sig[2..2 + seq_len];
    let (r, rest) = parse_der_positive_int(body)?;
    let (s, rest) = parse_der_positive_int(rest)?;
    if !rest.is_empty() {
        return None;
    }
    Some((r, s))
}

fn parse_der_positive_int(input: &[u8]) -> Option<(U256, &[u8])> {
    if input.len() < 2 || input[0] != 0x02 {
        return None;
    }
    let len = usize::from(input[1]);
    if len == 0 || len >= 0x80 || 2 + len > input.len() {
        return None;
    }
    let bytes = &input[2..2 + len];
    if (bytes[0] & 0x80) != 0 {
        return None;
    }
    if bytes.len() > 1 && bytes[0] == 0 && (bytes[1] & 0x80) == 0 {
        return None;
    }
    let magnitude = if bytes[0] == 0 { &bytes[1..] } else { bytes };
    let value = U256::from_be_slice(magnitude)?;
    if value.is_zero() {
        return None;
    }
    Some((value, &input[2 + len..]))
}
