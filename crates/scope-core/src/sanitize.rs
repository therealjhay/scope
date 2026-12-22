//! Shared secret redaction and terminal-injection sanitization (PRD section 9.3).
//!
//! Every untrusted string from scanned files (paths, evidence snippets, manifest values)
//! must pass through these functions before rendering, logging, or serialization.

#![forbid(unsafe_code)]

use std::fmt::Write as _;

use crate::strkey::{ED25519_SECRET_SEED_LEN, is_valid_secret_seed};

/// Redaction placeholder for a checksum-valid Stellar secret seed (PRD section 5.3 & 8.3).
pub const REDACTED_SECRET_SEED: &str = "S (redacted, 56 chars, checksum valid)";

/// Default maximum character length for finding evidence snippets (PRD section 5.3).
pub const MAX_EVIDENCE_CHARS: usize = 200;

/// Returns `true` if `ch` is a Unicode bidirectional control / override / isolate character.
#[inline]
#[must_use]
pub const fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

/// Replaces all checksum-valid Stellar Ed25519 secret seeds (`S...`, 56 Base32 chars)
/// bounded by non-alphanumeric characters with [`REDACTED_SECRET_SEED`].
///
/// The raw secret bytes are never copied into the output.
#[must_use]
pub fn redact_secrets(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;

    while i < len {
        if bytes[i] == b'S' && i + ED25519_SECRET_SEED_LEN <= len {
            let prev_is_alnum = i > 0 && bytes[i - 1].is_ascii_alphanumeric();
            let next_is_alnum = i + ED25519_SECRET_SEED_LEN < len
                && bytes[i + ED25519_SECRET_SEED_LEN].is_ascii_alphanumeric();

            if !prev_is_alnum
                && !next_is_alnum
                && let Some(candidate) = input.get(i..i + ED25519_SECRET_SEED_LEN)
                && is_valid_secret_seed(candidate)
            {
                out.push_str(REDACTED_SECRET_SEED);
                i += ED25519_SECRET_SEED_LEN;
                continue;
            }
        }

        // Advance by one full UTF-8 scalar value.
        if let Some(rest) = input.get(i..)
            && let Some(ch) = rest.chars().next()
        {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    out
}

/// Sanitizes untrusted text for safe terminal and report output.
///
/// - Replaces C0 control characters (`U+0000..=U+001F`, including `0x1B` ESC) and DEL (`0x7F`)
///   with `<0xXX>` (preserving `\n` and `\t` only when `allow_multiline` is `true`).
/// - Replaces C1 control characters (`U+0080..=U+009F`) with `<U+00XX>`.
/// - Replaces Unicode bidirectional override/isolate characters with `<U+XXXX>`.
#[must_use]
pub fn sanitize_terminal_text(input: &str, allow_multiline: bool) -> String {
    let mut out = String::with_capacity(input.len());

    for ch in input.chars() {
        let code = u32::from(ch);
        if allow_multiline && matches!(ch, '\n' | '\t') {
            out.push(ch);
        } else if code <= 0x1F || code == 0x7F {
            let _ = write!(out, "<0x{code:02X}>");
        } else if (0x80..=0x9F).contains(&code) || is_bidi_control(ch) {
            let _ = write!(out, "<U+{code:04X}>");
        } else {
            out.push(ch);
        }
    }

    out
}

/// Sanitizes a file path or single-line identifier (disallowing raw newlines/tabs) and
/// redacts any embedded secret seeds.
#[must_use]
pub fn sanitize_path(path: &str) -> String {
    let redacted = redact_secrets(path);
    sanitize_terminal_text(&redacted, false)
}

/// Redacts secrets, sanitizes terminal/bidi control characters, and truncates to at most
/// `max_chars` Unicode scalar values.
#[must_use]
pub fn sanitize_evidence(raw: &str, max_chars: usize) -> String {
    let redacted = redact_secrets(raw);
    let sanitized = sanitize_terminal_text(&redacted, true);
    if sanitized.chars().count() <= max_chars {
        return sanitized;
    }
    sanitized.chars().take(max_chars).collect()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::strkey::{ED25519_SECRET_SEED_VERSION_BYTE, crc16_xmodem};

    const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    fn synthetic_seed(payload: &[u8; 32]) -> String {
        let mut raw = [0u8; 35];
        raw[0] = ED25519_SECRET_SEED_VERSION_BYTE;
        raw[1..33].copy_from_slice(payload);
        let crc = crc16_xmodem(&raw[..33]).to_le_bytes();
        raw[33] = crc[0];
        raw[34] = crc[1];

        let mut out = String::with_capacity(56);
        for group in 0..7 {
            let b = &raw[group * 5..group * 5 + 5];
            let idx = [
                b[0] >> 3,
                ((b[0] & 0x07) << 2) | (b[1] >> 6),
                (b[1] >> 1) & 0x1f,
                ((b[1] & 0x01) << 4) | (b[2] >> 4),
                ((b[2] & 0x0f) << 1) | (b[3] >> 7),
                (b[3] >> 2) & 0x1f,
                ((b[3] & 0x03) << 3) | (b[4] >> 5),
                b[4] & 0x1f,
            ];
            for v in idx {
                out.push(char::from(BASE32_ALPHABET[usize::from(v)]));
            }
        }
        out
    }

    #[test]
    fn hostile_filename_escapes_ansi_and_bidi() {
        let hostile = "src/\x1b[31mevil\u{202E}txt.rs\n";
        let clean = sanitize_path(hostile);
        assert_eq!(clean, "src/<0x1B>[31mevil<U+202E>txt.rs<0x0A>");
        assert!(!clean.chars().any(|c| c.is_control() || is_bidi_control(c)));
    }

    #[test]
    fn evidence_truncates_safely_to_max_chars() {
        let long = "a".repeat(350);
        let truncated = sanitize_evidence(&long, MAX_EVIDENCE_CHARS);
        assert_eq!(truncated.chars().count(), MAX_EVIDENCE_CHARS);
    }

    proptest! {
        #[test]
        fn redaction_never_leaks_synthetic_secret(
            prefix in "[^A-Za-z0-9]{0,20}",
            suffix in "[^A-Za-z0-9]{0,20}",
            payload in prop::array::uniform32(any::<u8>()),
        ) {
            let seed = synthetic_seed(&payload);
            let input = format!("{prefix}{seed}{suffix}");

            let redacted = redact_secrets(&input);
            prop_assert!(!redacted.contains(&seed));
            prop_assert!(!redacted.contains(&seed[1..]));
            prop_assert!(redacted.contains(REDACTED_SECRET_SEED));

            let evidence = sanitize_evidence(&input, MAX_EVIDENCE_CHARS);
            prop_assert!(!evidence.contains(&seed));
            prop_assert!(!evidence.contains(&seed[1..]));
        }

        #[test]
        fn sanitize_path_never_contains_raw_control_or_bidi(raw in ".*") {
            let clean = sanitize_path(&raw);
            for ch in clean.chars() {
                prop_assert!(!ch.is_control());
                prop_assert!(!is_bidi_control(ch));
            }
        }
    }
}
