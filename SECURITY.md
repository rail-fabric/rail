# Security Policy

## Supported versions

| Version | Status |
|---------|--------|
| `0.3.x` | **Supported** — active release line (v0.3.0 on release/v0.3.0, targeting main). |
| `0.2.x` | **Unsupported** — superseded by `0.3.0`; historical receipts remain verifiable under the frozen specs. |
| `0.1.x` | **Unsupported** — upgrade to `0.3.x`; historical receipts remain verifiable under the frozen specs. |

The frozen specifications under `specs/` define the security contracts
(`SPEC-000` invariants I1–I5). Any change to I1–I5 requires an explicit
specification amendment and human approval. Gate and ledger evidence is
hash-chained in `specs/gates/LEDGER.md`.

## Reporting a vulnerability

Use **GitHub private vulnerability reporting** for this repository. Do not
open a public issue, pull request, or discussion containing exploit details,
secrets, tokens, or private keys. If private reporting is unavailable, contact
the maintainers through the repository governance channel before disclosing.

Include:

- affected paths, versions, and specification sections;
- reproduction steps or a minimal proof of concept that contains no real
  credentials;
- impact on invariants I1–I5 and on the cryptographic suite (COSE `-19`
  Ed25519, `-49` ML-DSA-65, hybrid tag `399`, inclusion/consistency receipts,
  trust-bundle rotation/revocation, clearing statements and extensions,
  webhook HMAC/Ed25519 signatures, or the sandbox/custodian boundary);
- whether any real credential, system, or customer data was accessed.

Maintainers will acknowledge receipt and coordinate a fix and disclosure
timeline.

## Cryptographic disclosure expectations

- **No exploit detail before coordinated disclosure.** Do not publish proof
  of concept code, forged receipts, key-recovery material, or bypass details
  until maintainers confirm a fix and disclosure date.
- **Signature and key material are sensitive.** Never include private keys,
  seeds, raw custodian secrets, or valid `Rail-Clearing-Receipt` /
  `Rail-Webhook-Signature` values from production in a report; redact or use
  ephemeral test keys.
- **Hybrid suite downgrade reports are in scope.** Report any path that
  accepts a single-signature receipt when hybrid verification is required,
  accepts a revoked/expired key, or lets a clearing-statement extension alter
  `decision`/`escrow_resolution` without invalidating the signature.
- **Fail-closed expectations.** Missing trust anchors, unknown algorithms,
  malformed CBOR/JSON/TOML, torn or corrupt WAL/state files, and unavailable
  isolation substrates must fail closed (`BLOCKED`/refusal) when required
  (`--require-i1` or legacy `--sandbox`), never claim enforcement or silently
  fall back to a weaker mode.
- **Independent verification.** Fixes should add a negative test that fails
  against the vulnerable variant and passes against the fix, plus shared
  golden vectors where wire formats or signatures are affected.

## Scope

In scope: `core/**`, `cmd/**`, `tools/**`, `packages/**`, `deploy/**`,
`scripts/**`, `.github/workflows/**`, license and contributor enforcement,
and the gate ledger. Out of scope: hardware fault injection, microarchitectural
side channels, compromised GitHub or registry infrastructure, and social
engineering.

## Release integrity

- `main` requires code-owner approval, linear history, a merge queue, and
  passing `rail-gate/authoritative`, `ci-verify`, `ci-benchmark-diff`, and
  `ci-release-dry-run` checks.
- Pull request workflows run with read-only tokens and no secrets. Authoritative
  verification runs from the default branch.
- Releases publish only from tags through the protected `release` environment
  using OIDC trusted publishing and build-provenance attestations. No
  long-lived registry tokens are stored in the repository.
- Report suspected workflow or supply-chain compromise immediately; rotate any
  affected registry or GitHub credentials outside this repository.

## Secrets

Never commit credentials, tokens, private keys, or `.env` files. Tests must
generate ephemeral material. See `specs/SPEC-003.md` for the secret custodian
and egress boundary requirements.
