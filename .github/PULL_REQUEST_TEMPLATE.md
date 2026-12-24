## Summary

Describe what changed and which invariant or budget it serves.

## Verification

- [ ] `rail-gate verify-staged` passed and the commit has `Rail-Change` and `Rail-Gate` trailers.
- [ ] Every commit has a DCO `Signed-off-by` matching the author email.
- [ ] Commits touching `core/**` include `Rail-CLA: v1` (accepting `CLA.md`).
- [ ] New or modified source files carry the SPDX header required by `LICENSING.md`.
- [ ] `rail-release-check license`, `workflows`, and `ruleset` pass.
- [ ] `rail-release-check benchdiff` passes with baseline and candidate reports.
- [ ] Package dry-runs pass when manifests or package sources change.
- [ ] No credentials, tokens, private keys, or generated artifacts are included.

## Evidence

Report `PROVEN`, `MEASURED`, `PUBLISHED`, and `UNVERIFIED` claims, commands run,
key numbers, and residual risks. Do not create standalone audit report files.
