# VERIFY-2: Stellar StrKey Secret Seed Validator (SEP-23)

- **Status:** PASS
- **Date:** 2026-12-22
- **Implementation:** `crates/scope-core/src/strkey.rs`
- **Specification Reference:** Stellar Ecosystem Proposal 23 (SEP-23: Strkeys)

## Verified Constants

| Parameter | Verified Value |
| :--- | :--- |
| Alphabet | RFC 4648 Base32 uppercase (`A-Z`, `2-7`), unpadded |
| Encoded Length | Exactly 56 characters (`7 * 8` chars -> `35` bytes) |
| Prefix | `'S'` (derived from top 5 bits of version byte `18`) |
| Version Byte | `18 << 3 = 144 = 0x90` (Ed25519 secret seed) |
| Payload Layout | `[version: 1 byte][seed: 32 bytes][checksum: 2 bytes]` |
| Checksum Algorithm | CRC16-XModem (poly `0x1021`, init `0x0000`, check value for `"123456789"` = `0x31C3`) |
| Checksum Byte Order | Little-endian over the first 33 bytes (`[version || seed]`) |

## Verification Results

1. **Independent Python cross-check:** Verified decoding of a published Stellar SDK test vector (`decoded_len=35`, `version=0x90`, little-endian CRC16-XModem match `0xb71b`) and all-zero synthetic payload (`len=56`, `prefix=S`, `crc=0x9aca`).
2. **Rust unit tests (`cargo test -p scope-core`):**
   - `crc16_xmodem_matches_standard_check_value` (`0x31C3`): PASS
   - `validates_synthetic_secret_seeds`: PASS
   - `rejects_corrupted_checksum`: PASS
   - `rejects_public_key_version_byte` (`6 << 3 = 0x30`, `G...`): PASS
   - `rejects_wrong_length_or_case_or_alphabet`: PASS
3. **Secret Hygiene:** No raw 56-character `S...` literal is committed in source or test files; all test vectors are synthesized programmatically from deterministic byte arrays. `gitleaks` reports 0 leaks.
