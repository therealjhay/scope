# Contributing & Governance Policy

## Single-Owner Governance Model

**SCOPE** is developed under a strict **single-owner** governance model during this development phase.

- **Sole Authorised Repository Owner:** `therealjhay`
- **Repository:** `https://github.com/therealjhay/scope` (Private during development)
- **License:** Apache License 2.0 ([LICENSE](LICENSE))

### External Contributions

This repository **does not accept external contributors, pull requests, forks as contribution sources, or additional collaborators** during this development phase.

### Non-Negotiable Repository Controls

1. Only `therealjhay` owns and administers this repository.
2. No additional human collaborators or repository administrators.
3. No co-authors and no `Co-authored-by` Git trailers.
4. No external coding agents or third-party apps with repository write permissions.
5. No autonomous pull-request merging, autonomous releases, or automated branch-protection changes.
6. All official commits are authored by the repository owner and subject to owner review.
7. Protected `main` branch with restricted read-only CI workflow permissions.

### Security Testing & Fixture Rules

- Never commit real Stellar secret seeds (`S...`), BIP-39 mnemonics, API keys, or mainnet credentials.
- All security test fixtures must be synthetic, controlled, and non-deployable.
