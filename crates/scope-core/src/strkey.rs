//! Stellar `StrKey` secret seed validation (SEP-23).
//!
//! Validates Ed25519 secret seeds (`S...`, 56-character RFC 4648 Base32 without padding,
//! version byte `18 << 3 = 0x90`, and little-endian CRC16-XModem checksum over the
//! 33-byte `[version || 32-byte payload]` buffer).

#![forbid(unsafe_code)]

/// SEP-23 version byte for an Ed25519 secret seed (`18 << 3 == 144 == 0x90`).
pub const ED25519_SECRET_SEED_VERSION_BYTE: u8 = 18 << 3;

/// Exact encoded length of a Stellar Ed25519 secret seed in Base32 characters.
pub const ED25519_SECRET_SEED_LEN: usize = 56;

/// Exact decoded byte length: 1 version byte + 32 seed bytes + 2 CRC16 checksum bytes.
const DECODED_LEN: usize = 35;

/// Computes the CRC16-XModem checksum (polynomial `0x1021`, initial value `0x0000`).
#[must_use]
pub fn crc16_xmodem(bytes: &[u8]) -> u16 {
    let mut crc: u16 = 0x0000;
    for &byte in bytes {
        crc ^= u16::from(byte) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// Decodes a single RFC 4648 Base32 uppercase alphabet character (`A-Z`, `2-7`).
#[inline]
const fn decode_base32_char(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'2'..=b'7' => Some(byte - b'2' + 26),
        _ => None,
    }
}

/// Decodes exactly 56 uppercase Base32 characters (7 groups of 8 chars) into 35 bytes.
fn decode_base32_56(input: &[u8]) -> Option<[u8; DECODED_LEN]> {
    if input.len() != ED25519_SECRET_SEED_LEN {
        return None;
    }

    let mut out = [0u8; DECODED_LEN];
    for group in 0..7 {
        let in_offset = group * 8;
        let out_offset = group * 5;

        let mut vals = [0u8; 8];
        for (i, slot) in vals.iter_mut().enumerate() {
            *slot = decode_base32_char(*input.get(in_offset + i)?)?;
        }

        out[out_offset] = (vals[0] << 3) | (vals[1] >> 2);
        out[out_offset + 1] = (vals[1] << 6) | (vals[2] << 1) | (vals[3] >> 4);
        out[out_offset + 2] = (vals[3] << 4) | (vals[4] >> 1);
        out[out_offset + 3] = (vals[4] << 7) | (vals[5] << 2) | (vals[6] >> 3);
        out[out_offset + 4] = (vals[6] << 5) | vals[7];
    }

    Some(out)
}

/// Returns `true` if `candidate` is a syntactically and checksum-valid Stellar Ed25519
/// secret seed (`S...`) according to SEP-23.
///
/// This function does not retain or log the candidate bytes.
#[must_use]
pub fn is_valid_secret_seed(candidate: &str) -> bool {
    let bytes = candidate.as_bytes();
    if bytes.len() != ED25519_SECRET_SEED_LEN || bytes.first() != Some(&b'S') {
        return false;
    }

    let Some(decoded) = decode_base32_56(bytes) else {
        return false;
    };

    if decoded[0] != ED25519_SECRET_SEED_VERSION_BYTE {
        return false;
    }

    let expected_crc = crc16_xmodem(&decoded[..33]);
    let actual_crc = u16::from_le_bytes([decoded[33], decoded[34]]);
    expected_crc == actual_crc
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    /// Deterministically encodes a 32-byte synthetic payload with a given SEP-23 version byte.
    fn encode_synthetic_strkey(version: u8, payload: &[u8; 32]) -> String {
        let mut raw = [0u8; DECODED_LEN];
        raw[0] = version;
        raw[1..33].copy_from_slice(payload);
        let crc = crc16_xmodem(&raw[..33]).to_le_bytes();
        raw[33] = crc[0];
        raw[34] = crc[1];

        let mut out = String::with_capacity(ED25519_SECRET_SEED_LEN);
        for group in 0..7 {
            let b = &raw[group * 5..group * 5 + 5];
            let indices = [
                b[0] >> 3,
                ((b[0] & 0x07) << 2) | (b[1] >> 6),
                (b[1] >> 1) & 0x1f,
                ((b[1] & 0x01) << 4) | (b[2] >> 4),
                ((b[2] & 0x0f) << 1) | (b[3] >> 7),
                (b[3] >> 2) & 0x1f,
                ((b[3] & 0x03) << 3) | (b[4] >> 5),
                b[4] & 0x1f,
            ];
            for idx in indices {
                out.push(char::from(BASE32_ALPHABET[usize::from(idx)]));
            }
        }
        out
    }

    #[test]
    fn crc16_xmodem_matches_standard_check_value() {
        // Standard CRC16-XModem check value for ASCII "123456789" is 0x31C3.
        assert_eq!(crc16_xmodem(b"123456789"), 0x31C3);
    }

    #[test]
    fn validates_synthetic_secret_seeds() {
        let zero_seed = encode_synthetic_strkey(ED25519_SECRET_SEED_VERSION_BYTE, &[0u8; 32]);
        assert!(zero_seed.starts_with('S'));
        assert_eq!(zero_seed.len(), 56);
        assert!(is_valid_secret_seed(&zero_seed));

        let mut seq = [0u8; 32];
        for (i, slot) in seq.iter_mut().enumerate() {
            #[allow(clippy::cast_possible_truncation)]
            {
                *slot = (i as u8).wrapping_mul(7).wrapping_add(3);
            }
        }
        let seq_seed = encode_synthetic_strkey(ED25519_SECRET_SEED_VERSION_BYTE, &seq);
        assert!(is_valid_secret_seed(&seq_seed));
    }

    #[test]
    fn rejects_corrupted_checksum() {
        let mut seed = encode_synthetic_strkey(ED25519_SECRET_SEED_VERSION_BYTE, &[0x42u8; 32]);
        let replacement = if seed.ends_with('A') { 'B' } else { 'A' };
        seed.pop();
        seed.push(replacement);
        assert!(!is_valid_secret_seed(&seed));
    }

    #[test]
    fn rejects_public_key_version_byte() {
        // Ed25519 public key version byte is 6 << 3 == 0x30 ('G...').
        let pubkey = encode_synthetic_strkey(6 << 3, &[0x11u8; 32]);
        assert!(pubkey.starts_with('G'));
        assert!(!is_valid_secret_seed(&pubkey));
    }

    #[test]
    fn rejects_wrong_length_or_case_or_alphabet() {
        let valid = encode_synthetic_strkey(ED25519_SECRET_SEED_VERSION_BYTE, &[0xAAu8; 32]);
        assert!(!is_valid_secret_seed(&valid[..55]));
        assert!(!is_valid_secret_seed(&format!("{valid}A")));
        assert!(!is_valid_secret_seed(&valid.to_ascii_lowercase()));

        let mut invalid_char = valid;
        invalid_char.replace_range(10..11, "8");
        assert!(!is_valid_secret_seed(&invalid_char));
    }
}
