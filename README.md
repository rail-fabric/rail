# Rail

Rail is a deterministic execution and cryptographic clearing fabric: an
out-of-band secret custodian, just-in-time egress injector, crash-safe durable
receipt WAL, witness checkpoint coordinator, and offline verification tooling.

## Repository layout

- `core/` — Go 1.26.3 standard-library-only core (AGPL-3.0-only).
- `specs/` — frozen specifications and the hash-chained gate ledger
  (Apache-2.0).
- `tools/rail-gate/` — deterministic offline commit gatekeeper (Apache-2.0).
- `tools/release-check/` — license, workflow, ruleset, DCO/CLA, benchmark-diff,
  and package dry-run verifier (Apache-2.0).
- `packages/rust/rail-wire/` and `packages/npm/rail-wire/` — Apache-2.0
  wire-format codecs for the SPEC-003 WAL frame.

## Local checks

```sh
(cd core && go test ./...)
(cd tools/rail-gate && go test ./...)
(cd tools/release-check && go test ./...)
(cd tools/release-check && go run . license --repo ../..)
(cd tools/release-check && go run . workflows --repo ../..)
(cd tools/release-check && go run . ruleset --repo ../..)
(cd packages/rust/rail-wire && cargo test --locked)
(cd packages/npm/rail-wire && npm test)
```

The repository gatekeeper requires every commit to carry `Rail-Change` and
`Rail-Gate` trailers matching the append-only `specs/gates/LEDGER.md`.

## License

`core/**` is AGPL-3.0-only. Specifications, tools, packages, CI, and
documentation are Apache-2.0. See `LICENSING.md`, `LICENSE`, and
`LICENSE-APACHE-2.0`. Commercial licensing is available separately for the
core under the terms described in `LICENSING.md`.

## Security and contributing

See `SECURITY.md` and `CONTRIBUTING.md`. Do not open public issues for
vulnerabilities or include secrets in any contribution.
