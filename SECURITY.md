# Security Policy

## Supported versions

The `main` branch is the only supported development line. Frozen specifications
under `specs/` define the security contracts; any change to I1–I5 requires an
explicit specification amendment and human approval.

## Reporting a vulnerability

Use GitHub private vulnerability reporting for this repository. Do not open a
public issue, pull request, or discussion containing exploit details, secrets,
tokens, or private keys. If private reporting is unavailable, contact the
maintainers through the repository governance channel before disclosing.

Include affected paths and specification sections, reproduction steps, impact
on invariants I1–I5, and whether any real credential or system was accessed.
Maintainers will acknowledge receipt and coordinate a fix and disclosure
timeline.

## Scope

In scope: `core/**`, `tools/**`, `packages/**`, `.github/workflows/**`,
license and contributor enforcement, and the gate ledger. Out of scope:
hardware fault injection, microarchitectural side channels, compromised
GitHub or registry infrastructure, and social engineering.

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
