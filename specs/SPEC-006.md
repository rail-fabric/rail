# SPEC-006 — Autonomous Friction Elimination, Cross-OS Matrix & Developer-Experience Moat

- **Spec ID:** SPEC-006
- **Status:** FROZEN
- **Version:** 2.0.1
- **Date:** 2026-12-24
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Implementation dependencies:** `specs/SPEC-001.md` — `sha256:c513e5894a4ea9b573a8630dcf106a9b546cd18b5975b30e38ddd499c1691773`, FROZEN; `specs/SPEC-005.md` — `sha256:30765c9153042dc99d36c77ea5b9ec5e096357110d39620a2f6007f569b3170e`, FROZEN (v2.0.1)
- **Freeze rule:** v1.0.0 frozen on 2026-12-24 in `GATE-0010` (hash `sha256:9c1f058a6e79fc74ca7450f48070b0f07bf68e17ecb2ffa24829160e6a96034b`). Amended and refrozen as v2.0.0 on 2026-12-24 in `GATE-0011`; the frozen content hash is recorded in `RESULT-0011`. Header dependency references were refreshed and refrozen on 2026-12-24 in `GATE-0012`; the frozen content hash is recorded in `RESULT-0012`. Any further change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.
- **Time unit:** one tick is one millisecond on authority, lease, and pipeline paths; network timeouts are Go `time.Duration` values and never feed deterministic decisions.
- **Applies to:** `core/policyfile/**` (AGPL-3.0-only), `core/memlock_darwin.go`,
  `core/hostiso/matrix.go`, `core/custodianipc.go`, `cmd/rail/**` (Apache-2.0
  source, AGPL-3.0-only combined binary), `packages/npm/sdk/**`,
  `packages/rust/rail-sdk/**` (Apache-2.0), `tools/release-check/**`,
  `README.md`, `specs/gates/LEDGER.md`.

## 1. Scope, non-goals, invariants served

This specification removes the remaining adoption friction between `SPEC-005`
and a first successful production use of Rail on Linux, macOS, and Windows:

1. A deterministic, human-readable policy compiler (`rail.toml` / `rail.json`
   → SPEC-002 canonical binary policy arena) with line/column diagnostics and
   an explain surface that reproduces the Decision Kernel exactly.
2. A zero-configuration developer loop: `rail init` → `rail exec` →
   `rail verify --pretty`, including signed launch receipts and an actionable
   escrow approve flow.
3. Terminal output hardened against escape-sequence injection, and denial
   guidance that names the exact reason code, policy rule, identifiers, and
   next command.
4. A six-target cross-OS/cross-architecture matrix (`linux/amd64`,
   `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`,
   `windows/arm64`) with native memory/process hardening on all three
   operating systems and fail-closed `I1` behavior on developer workstations.
5. Zero-dependency ergonomic SDK facades for TypeScript (`@rail-fabric/sdk`)
   and Rust (`rail-sdk`) covering egress framing, custody IPC, tool-call
   envelopes, and automatic receipt verification.

Invariants served: **I1** (secret never enters workload memory, error text, or
terminal output), **I2** (compiler is off-path; the decision kernel and its
zero-allocation budget are unchanged), **I3** (policy defaults fail closed;
escrow requires a signed approval; launch receipts precede the launched
effect), **I4** (launch receipts are signed, offline-verifiable, and printed
with an exact verify command), **I5** (the same core and CLI source build for
six targets; each target declares enforced/inherited/unavailable guarantees).

Non-goals: a Turing-complete policy language (Rego/Cedar evaluators are
explicitly rejected, §Gate 1), remote policy distribution, Windows named-pipe
support in the Rust SDK, hardware attestation of the external isolation flag,
and registry publication (Prime Rule #6).

## 2. Threat model delta

New untrusted inputs and their trust boundaries:

- **Policy source files** (`rail.toml`, `rail.json`) are untrusted data. They
  may be malformed, oversized, deeply nested, contain duplicate keys, integer
  overflow, NUL bytes, invalid UTF-8, ANSI escape sequences in labels, or
  attempt to smuggle a permissive rule through parser differentials.
- **Terminal output** (`--pretty`, denial guidance, diagnostics, `policy
  explain`) is rendered to a human terminal. Any untrusted string that reaches
  it (file paths, policy labels, error details) may carry C0/C1 controls, ESC,
  CSI/OSC sequences, DEL, bidi overrides, or line separators.
- **SDK call arguments and custodian responses** may contain hostile bytes. An
  error, `Debug`/`String`/`inspect` rendering, or thrown object must never
  disclose the lease token, secret bytes, request body, or credential headers.
- **Build/packaging**: platform-specific files must not break any of the six
  targets, and package tarballs must contain only the allowlisted files.

Out of scope: a malicious local user with write access to the workspace
already controls the policy file and the approver key by definition; the
approver key generated by `rail init` is ephemeral development material and is
not a production trust anchor. Real TEE/microVM attestation remains
`UNVERIFIED` as recorded in SPEC-005.

## 3. Contracts

### 3.1 Policy source format and compiler (`core/policyfile`)

Package `rail/core/policyfile` exports:

```go
type Diagnostic struct { Line, Column int; Field, Code, Message string }
type RuleInfo struct { ResourceID uint64; Label string }
type Result struct {
    Policy      []byte          // canonical RAILPOL1 bytes, nil when diagnostics exist
    PolicyHash  [32]byte        // core.PolicyHash(Policy)
    RuleCount   int
    Rules       []RuleInfo      // labels aligned with the sorted compiled rules
    Diagnostics []Diagnostic    // stable order: line, then column, then source order
}
func CompileTOML(src []byte) Result
func CompileJSON(src []byte) Result
func CompileAuto(name string, src []byte) Result // ".json" → JSON, else TOML unless src starts with '{'
```

**Limits (all checked before or during parse, no panics):** source ≤ 65536
bytes (`POLICY_TOO_LARGE`); at most 64 rules (`POLICY_TOO_MANY_RULES`); at
most 4096 lines; line length ≤ 1024 bytes; key length ≤ 64; label length ≤ 128
bytes; nesting depth ≤ 4. Non-UTF-8 bytes are rejected (`POLICY_SYNTAX`).
Parsing never panics, never allocates proportional to untrusted integer values,
and never follows recursion without a depth bound.

**Common schema (TOML keys and JSON member names are identical):**

| Key | Type | Required | Range / default |
|-----|------|----------|-----------------|
| `policy_epoch` | u64 | yes | 1 .. 2^64-1 |
| `authority_epoch` | u64 | yes | 1 .. 2^64-1 |
| `min_policy_epoch` | u64 | no | default `policy_epoch`; 0 .. `policy_epoch` |
| `lease_ttl` | u64 | no | default 5000; 1 .. 60000 |
| `max_escrow_ticks` | u64 | no | default 900000; 1 .. 86400000 |
| `default_allowed_ops` | string array | yes | subset of `read`, `authorize_mutation`, `escrow_release`; may be empty |
| `rules` (`[[rules]]` / JSON array) | array of rule | no | 0 .. 64 entries |

**Rule fields:** `resource_id` (u64, required, 1..2^64-1, unique), `ops`
(string array, required, subset of the three op names, may be empty),
`max_amount_minor` (i64, required, 0..2^63-1), `spend_limit_minor` (i64,
required, 0..2^63-1), `rate_limit` (u64, optional, default 0),
`escrow_threshold_minor` (i64, optional, default 0, must satisfy
`0 <= escrow_threshold_minor <= max_amount_minor`), `require_escrow` (bool,
optional, default false), `label` (string, optional, default "", ≤128 bytes;
display-only, never encoded in binary policy).

Op names map to bits: `read` = 1<<(2-1) = 0x2, `authorize_mutation` =
1<<(1-1) = 0x1, `escrow_release` = 1<<(3-1) = 0x4. No other names accepted.
`default_allowed_ops` is required with no implicit default: an omitted or
unknown key is an error, never a permissive fallback.

**TOML profile (strict subset):** UTF-8, LF or CRLF line endings; blank lines
and `#` comments allowed; top-level `key = value` pairs; `[[rules]]` headers
switch the current rule table; keys before the first `[[rules]]` are
top-level; after a `[[rules]]` header only rule keys are accepted. Values:
decimal integers (`-` allowed only where signed; no `+`, no underscores, no
hex), `true`/`false`, double-quoted strings with escapes `\\ \" \n \r \t` and
`\uXXXX` (BMP non-surrogate only), single-line string arrays with optional
trailing comma. No multi-line strings, inline tables, nested tables, floats,
dates, or dotted keys. Any other construct is `POLICY_SYNTAX` with the exact
1-based line and column of the offending byte.

**JSON profile (strict subset):** single JSON object; members as above;
integers only (no fraction/exponent, no leading zeros, no `-0`); strings use
JSON escapes (`\" \\ \/ \b \f \n \r \t \uXXXX` BMP non-surrogate); no comments,
no trailing commas; duplicate member names at any level are rejected
(`POLICY_DUPLICATE_KEY`); unknown members rejected (`POLICY_UNKNOWN_KEY`).
`rules` is an array of objects with rule members. The parser is a purpose-built
recursive-descent parser (not `encoding/json`) so duplicate-key and
integer-range behavior is explicit and identical across Go, Rust, and Node
consumers of the specification.

**Diagnostics:** `Code` ∈ {`POLICY_TOO_LARGE`, `POLICY_SYNTAX`,
`POLICY_DUPLICATE_KEY`, `POLICY_UNKNOWN_KEY`, `POLICY_FIELD`,
`POLICY_RANGE`, `POLICY_TOO_MANY_RULES`}. `Line`/`Column` are 1-based;
`Column` counts bytes from the start of the line; `0` is used only for
whole-document errors (`POLICY_TOO_LARGE`, `POLICY_TOO_MANY_RULES`).
`Message` is static ASCII and never echoes raw source bytes.

**Compilation rules (deterministic):**
1. Parse and validate every field. On any diagnostic, `Policy` is nil and no
   bytes are produced.
2. Sort rules ascending by `resource_id`; reject duplicate `resource_id`
   (`POLICY_DUPLICATE_KEY`, `Field: "rules[<index>].resource_id"`).
3. Encode with `core.BuildPolicy(policyEpoch, authorityEpoch, minPolicyEpoch,
   leaseTTL, maxEscrowTicks, defaultMask, rules)`; `require_escrow` sets
   `PolicyRuleFlagRequireEscrow`; `label` is not encoded.
4. Re-validate the produced bytes with `core.ParsePolicy`; any failure is
   reported as `POLICY_RANGE` (defense in depth; should be unreachable).
5. `PolicyHash = core.PolicyHash(Policy)`.

Compilation is pure and deterministic: identical input bytes always produce
identical output bytes and hash, independent of map order, locale, or host.

### 3.2 CLI surface (`cmd/rail`)

Exit codes: `0` success; `1` usage/I/O error; `2` verification, policy, or
refusal negative (including denied/escrowed launch and existing-file refusal);
`3` unsupported substrate or refused I1/I4 gate. Existing commands and flags
from SPEC-005 remain valid.

**`rail init [--dir D] [--force] [--json]`** — default `D = "."`. Creates:
- `rail.toml` — commented starter policy: `policy_epoch = 1`,
  `authority_epoch = 1`, `min_policy_epoch = 1`, `lease_ttl = 5000`,
  `max_escrow_ticks = 900000`, `default_allowed_ops = ["read",
  "authorize_mutation", "escrow_release"]`, one rule: `resource_id = 1`,
  `ops = ["read", "authorize_mutation", "escrow_release"]`,
  `max_amount_minor = 1000`, `spend_limit_minor =
  5000`, `rate_limit = 100`, `escrow_threshold_minor = 500`,
  `require_escrow = false`, `label = "starter"`.
- `rail.workspace.json` — version 1 workspace config (below).
- `rail.secret` — 32 random bytes hex-encoded plus newline (ephemeral
  development token, mode 0600, created only if absent).
- `.rail/approver.key` — 32-byte Ed25519 seed hex (0600), `.rail/approver.pub`
  (64 hex), `.rail/.gitignore` containing `*`, `.rail/receipts/` and
  `.rail/pending/` directories.
- If any target file already exists and `--force` is absent, nothing is
  written and the command exits `2` with `FILE_EXISTS`. With `--force`, files
  are overwritten except `rail.secret` and `.rail/approver.key` (existing keys
  are preserved).
- Human output lists created files, the policy hash, and the next commands;
  `--json` emits `{"initialized":true,"dir":...,"files":[...],
  "policy_hash":"...","workload_id":"...","next":[...]}`.

**`rail.workspace.json` schema (version 1):**

```json
{
  "version": 1,
  "workload_id": "<32 hex>",
  "policy": "rail.toml",
  "secret_file": "rail.secret",
  "header_name": "X-API-Key",
  "prefix": "Bearer ",
  "hosts": ["api.example.com"],
  "tls_ca_file": "",
  "socket_path": "",
  "receipts_dir": ".rail/receipts",
  "pending_dir": ".rail/pending",
  "approver_key_file": ".rail/approver.key",
  "approver_pub_file": ".rail/approver.pub",
  "approver_id": "<32 hex>",
  "resource_id": 1,
  "amount_minor": 0
}
```

Relative paths are resolved against the directory containing the config file.
The SPEC-005 exec config (a JSON object with `secret_file`, `header_name`,
`prefix`, `hosts`, `tls_ca_file`, `socket_path`, `verifier_pub_hex`,
`reference_measurement_hex`) remains accepted unchanged; the new fields are
optional and ignored when `policy` is absent. `workload_id` is derived
deterministically by `rail init` as the first 16 bytes of
`SHA-256("RAIL-INIT-WORKLOAD-V1" || approver_pub)` with byte 0 forced nonzero.

**`rail policy compile --file F [--out F] [--json]`** — reads a policy source
(`.toml`, `.json`, or content-detected), compiles it, and writes the canonical
binary policy to `--out` when given (mode 0644; parent directory must exist).
On diagnostics: prints `file:line:col: CODE: message` to stderr (file name
sanitized), exits `2`, writes nothing. On success prints
`compiled rules=<n> hash=<hex>` or JSON
`{"compiled":true,"rule_count":n,"policy_hash":"...","out":"..."}`.
`--out` is only written after a fully successful compile and re-parse.

**`rail policy check --file F [--json]`** — accepts either a binary policy
(magic `RAILPOL1`) or a policy source; for source files it runs the compiler
and reports the first diagnostic as `Error: "CODE: line L col C: message"`.
JSON output keeps the SPEC-005 fields plus `source_kind` (`binary` or
`source`) and `diagnostics` (array, omitted when empty).

**`rail policy explain --file F [--resource ID] [--op read|authorize_mutation|escrow_release] [--amount N] [--json] [--pretty]`**
— compiles source or parses binary policy. Without `--resource`: prints the
policy summary (epochs, defaults, hash, and one line per rule with `label`,
resource id, ops, limits, escrow threshold/flag). With `--resource`: requires
`--op` (default `authorize_mutation`) and `--amount` (default 0; must be ≥ 0
for mutation/escrow-release; rejected for read with `INVALID_ARGUMENT`), builds
a synthetic envelope with `sequence = 1`, zero fencing token (except
escrow_release, which uses `1`), fixed nonzero workload id
`SHA-256("RAIL-EXPLAIN-WORKLOAD-V1")[:16]`, fixed nonzero idempotency key
`SHA-256("RAIL-EXPLAIN-IDEM-V1")[:16]`, payload `"explain"`, and evaluates
`core.Decide` against `core.NewSnapshot(policy, 1000)` (tick 1000, well inside
`lease_ttl`). Output reports `decision` (`ALLOW`/`DENY`/`ESCROW`), `reason`
(name), `reason_code`, `policy_epoch`, `rule` (matched rule or null),
`explanation` (static sentence naming the decisive condition), and the
one-line reproduce command. Exit `0` for ALLOW, `2` for DENY/ESCROW.

**`rail exec` extensions** — `--config` defaults to `rail.workspace.json` in
the current directory when that file exists; otherwise it remains required.
`--workload-id` defaults to the config's `workload_id`. New optional flags:
`--amount N` (overrides `amount_minor`), `--resource N` (overrides
`resource_id`), `--idempotency-key HEX32` (overrides the derived key),
`--policy F` (overrides config `policy`), `--no-policy` (skip launch
authorization and receipt; legacy behavior). When a policy source or compiled
policy is configured (not `--no-policy`):

1. Load and compile the policy (`policyfile.CompileAuto` or `ParsePolicy` for
   binary). Diagnostics exit `2` before any child starts.
2. Build an ephemeral Ed25519 log key (or reuse `.rail/log.key` if present in
   the workspace directory; created with mode 0600 on first use) and a
   `core.ReceiptLog` with a `MemorySink`, log signer, and no witnesses.
3. Build the launch envelope: opcode `authorize_mutation`, flags `0`,
   `policy_epoch = policy.PolicyEpoch`, sequence `1`, `amount_minor = amount`,
   workload id, `resource_id`, idempotency key = `--idempotency-key` or
   `SHA-256("RAIL-EXEC-LAUNCH-V1" || workloadID || resourceID(LE) ||
   amountMinor(LE))[:16]` (byte 0 forced nonzero), payload
   `"rail-exec-launch"`.
4. Create `core.MutationAuthority` with `Approvers = {approver_id:
   approver_pub}` when the workspace has an approver, apply the policy at tick
   `1000`, and `Submit` the envelope.
   - **ALLOW:** build the inclusion receipt from the committed entry, proof,
     and log key; write `entry.bin`, `receipt.bin`, `log.pub` (64 hex +
     newline), and `meta.json` into `receipts_dir` atomically (temp file +
     rename) *before* starting the child. Any write failure aborts launch with
     exit `2`. Print the one-line verify command to stderr (or include
     `receipt_dir`, `receipt_file`, `entry_file`, `pub_hex`, `verify_command`
     in `--json`). Then start the child exactly as in SPEC-005. Child exit
     code is returned.
   - **DENY:** print actionable denial guidance (§3.4) and exit `2`; no child
     is started.
   - **ESCROW:** write the original envelope hex to
     `pending_dir/<escrow_id>.env` (mode 0600, where `escrow_id` is the hex
     idempotency key), write `pending_dir/<escrow_id>.json` with workload id,
     resource id, amount, policy hash, and fencing token, print actionable
     escrow guidance, and exit `2`; no child is started.
5. Custodian denials during child execution invoke the `OnDenial` callback
   (§3.4) on stderr.

**`rail approve --workspace D [--escrow-id HEX32] [--json]`** — default
workspace `.`. Loads `rail.workspace.json`, compiles/parses the policy, reads
the pending envelope (the single `pending_dir/*.env` file when `--escrow-id`
is omitted; more than one is an error), rebuilds the authority with the
workspace approver key, re-submits the original envelope to recreate the
escrow deterministically, builds a `core.Approval` bound to the escrow's
request digest, idempotency key, fencing token, epochs, and expiry
(`expires_tick = 1000 + max_escrow_ticks`), signs it with the approver key,
calls `Approve`, then submits the matching `escrow_release` envelope
(`sequence = 2`, same idempotency key, request digest, resource id, and
amount; payload `"rail-exec-launch"`). On ALLOW it writes the same receipt
artifacts as `rail exec`, removes the pending files, prints the verify
command, and exits `0`. Any mismatch, missing key, expired escrow, or denial
prints the reason code and exits `2` without writing a receipt.

**`rail platforms [--json]`** — prints the six-target matrix from
`core/hostiso.Targets()`: `goos`, `goarch`, `memory_hardening`,
`process_hardening`, `substrates` (name → `available`/`unavailable`),
`i1_default` (`unavailable_without_external_isolation`), `i2_i5`
(`enforced`). Human output is a fixed-width table; JSON is
`{"targets":[...],"count":6}`.

**`rail verify ... --pretty`** — adds `--pretty` to `verify receipt`,
`verify consistency`, `verify checkpoint`, and `verify entry`. `--pretty` and
`--json` are mutually exclusive (exit `1`). Human-readable layout:
`RAIL RECEIPT VERIFIED` header, two-space-indented `key  value` lines in a
fixed order, and for entries the fields `sequence`, `fencing_token`,
`outcome_code`, `outcome` (`COMMITTED` for 0, else numeric), `authority_epoch`,
`prev_entry_hash`, `action_digest`, `decision_digest`, `policy_hash`,
`idempotency_key`, and `source` (sanitized file path). Failures print
`RAIL VERIFY FAILED`, the sanitized `reason` code, the sanitized `detail`,
and the sanitized `source` path. Hex values are lowercased; numbers are
decimal.

### 3.3 Terminal output sanitization

`cmd/rail` exposes `sanitizeTerminal(s string) string` and applies it to
**every** non-numeric, non-hex string printed by `--pretty`, diagnostics,
guidance, and human-readable success lines (file paths, labels, error details,
reason text, environment-derived values). Rules, per Unicode code point:

- `0x20..0x7E` → emitted as-is.
- Everything else → escaped as `\xNN` (≤ U+00FF), `\uNNNN` (≤ U+FFFF), or
  `\UNNNNNNNN` (above), uppercase hex. This includes ESC (`\x1B`), C0/C1
  controls, DEL, newlines, tabs, U+2028/U+2029, bidi controls
  (U+202A–U+202E, U+2066–U+2069, U+200E/U+200F, U+061C), zero-width
  characters, and invalid UTF-8 bytes (each byte escaped individually).
- The output therefore contains only printable ASCII with no control
  characters and is always single-line.
- `encoding/json` output is not terminal-rendered and keeps standard JSON
  escaping; it is not passed through `sanitizeTerminal`.

### 3.4 Actionable denial and escrow guidance

Every refusal prints a block to stderr with stable keys, each value sanitized:

```
rail: action denied            (or: action held in escrow)
  reason_code: <numeric>
  reason: <REASON_NAME>
  resource_id: <id or ->
  policy_rule: <matched rule summary or ->
  request_id: <id or ->
  lease_id: <32 hex or ->     (present when a lease token was supplied)
  next: <one-line command>
```

- For `rail exec` denials the matched rule comes from the compiled policy
  (`resource_id`, ops, limits) and `next` is
  `rail policy explain --file <policy> --resource <id> --op authorize_mutation --amount <n>`.
- For `rail exec` escrow holds: `reason_code: 1`, `reason: ESCROW_REQUIRED`,
  `request_id`/escrow id = idempotency key hex, `next` =
  `rail approve --workspace <dir> --escrow-id <id>`.
- For custodian IPC denials, `CustodianServerConfig.OnDenial` receives
  `DenialEvent{Op, RequestID, WorkloadID, ReasonCode, ReasonName, Detail}` and
  `rail exec` prints `reason_code`, `reason`, `request_id`, `next` from a
  static remediation table: `EGRESS_HOST_DENIED` → check secret host allowlist
  and public DNS resolution; `EGRESS_REDIRECT_BLOCKED` → upstream returned 3xx
  and redirects are never followed; `SECRET_LEASE_REPLAYED` → issue a fresh
  lease per request; `SECRET_LEASE_INVALID`/`SECRET_LEASE_EXPIRED` → reissue
  the lease; `ATTESTATION_INVALID` → check verifier configuration; all others
  → `rail selftest --json`. `Detail` is never printed (it is static today but
  may carry context); only the code name and identifier fields are printed.
  The callback runs after the response frame is encoded, without holding any
  custodian lock, and must not panic (it is invoked through a recover guard).

### 3.5 Cross-OS and multi-architecture matrix

Six supported targets: `linux/amd64`, `linux/arm64`, `darwin/amd64`,
`darwin/arm64`, `windows/amd64`, `windows/arm64`. All modules (`core`,
`cmd/rail`, `tools/release-check`, `tools/rail-gate`) must cross-compile with
`CGO_ENABLED=0` for every target.

Native memory/process hardening by operating system:

| OS | Secret memory | Process hardening | Status |
|----|---------------|-------------------|--------|
| linux | `mmap` anonymous + `mlock` + `MADV_DONTDUMP` | `prctl(PR_SET_DUMPABLE, 0)` | `MEASURED` (existing) |
| darwin | `mmap` anonymous + `mlock` (`memlock_darwin.go`) | `setrlimit(RLIMIT_CORE, {0,0})` | build `PROVEN`; runtime `UNVERIFIED` on this host |
| windows | `VirtualAlloc` + `VirtualLock` (existing) | none in stdlib; substrate policy | `MEASURED` (existing) |

`core/hostiso.Targets()` returns, for each target, the OS hardening
descriptions, the substrate availability map (`unix-socket-custodian` always
available; `virtio-vsock-custodian`, `linux-namespace-workload`,
`linux-ebpf-egress` available only on linux), and the default declaration:
`I2`–`I5` enforced, `I1` unavailable unless the operator declares external
isolation (microVM/TEE). `rail exec` and `rail selftest` work out of the box
on macOS, Windows, and Linux for `I2`–`I5`; `--require-i1` without
`--external-isolation` refuses with exit `3` (`UNSUPPORTED_SUBSTRATE`) on
every target. The Linux eBPF probe invokes the architecture-specific
`__NR_bpf` number explicitly (`321` on linux/amd64, `280` on linux/arm64)
because `syscall.SYS_BPF` is not exported on every Go architecture; other
Linux architectures fail closed as unsupported.

### 3.6 Ergonomic SDK helpers

Wire layouts referenced: `RAILCIP1` frames and `RAILJIT1`/`RAILRSP1` egress
messages (SPEC-003 §3.5–§3.6, implemented in `core/custodianipc.go` and
`core/egress.go`), `RAILACT1` envelopes and receipt entries (SPEC-002,
SPEC-005). All validation limits equal the Go implementation (host ≤253,
path ≤2048, headers ≤64, header name ≤64, header value ≤1024, body ≤65536,
total request/response ≤65536). Both SDKs are zero-dependency (`node:crypto`
/`node:net`; Rust `std` only plus `rail-verify` for receipt types).

**`@rail-fabric/sdk` additions (all exported from `index.js`/`index.d.ts`):**

- `encodeEgressRequest(req)` / `decodeEgressRequest(bytes)` /
  `encodeEgressResponse(resp)` / `decodeEgressResponse(bytes)` — canonical
  codecs with the Go validation rules (lowercase RFC 1123 host, no IP
  literals, no localhost/metadata names, no numeric final label, forbidden
  request/response header sets, duplicate request header rejection, path
  rules, status 100–599 and no 3xx responses). `req.method` accepts
  `'GET'|'POST'|'PUT'|'PATCH'|'DELETE'` or numeric 1–5; `req.port` defaults
  to 443; `req.headers` is an array of `{name, value}` or a plain object.
- `reasonName(code)` and `REASON_NAMES` — complete mapping for reason codes
  0–152 matching `core/reason.go`.
- `RAIL_EXEC_SECRET_ID` — 16-byte constant equal to
  `SHA-256("rail-exec-secret-v1")[:16]` (the secret identifier registered by
  `rail exec`; an identifier, not a secret).
- `canonicalJson(value)` — deterministic JSON: object keys sorted by UTF-16
  code unit order, no whitespace, integers only (safe integers as numbers,
  bigints as numbers when within safe range else error), strings escaped per
  JSON, arrays in order, rejects non-finite numbers, functions, symbols,
  undefined, circular references, and depth > 16.
- `createRail(options)` where `options = {socketPath, workloadId (16 bytes or
  32 hex), timeoutMs?}` returns an object with:
  - `health(requestId?)` → `{version, memoryLocked, secrets, leases}` from
    the 8-byte health payload.
  - `call(op, requestId, payload?)` → decoded response frame on OK; throws
    `SdkError` with `code = reasonName(frame.reason)` and
    `reasonCode = frame.reason` on denial.
  - `fetch(url, init?)` → builds a `RAILJIT1` request from `url` (must be
    `https://`; host/port/path validated; `init.method` default `'GET'`;
    `init.headers`; `init.body`), sends `JIT_CALL` with payload
    `leaseToken (192 bytes) || egressRequest`, decodes the `RAILRSP1`
    response, and returns `{status, headers, body}` (body as `Uint8Array`).
    `init.leaseToken` is required (192 bytes); `init.secretId` defaults to
    `RAIL_EXEC_SECRET_ID`; `init.idempotencyKey` defaults to 16 random bytes;
    `init.requestDigest` defaults to `SHA-256(body)`; `init.requestId`
    defaults to an auto-incrementing counter starting at 1. On denial throws
    `SdkError` with the reason name and `requestId`; never includes the lease
    token, headers, or body in the error.
  - `callTool(name, args, options?)` → builds a deterministic envelope whose
    payload is `{"tool":<name>,"arguments":<canonicalJson(args)>}` using
    `buildEnvelope` with `options` fields (`opcode` default 1, `flags` 0,
    `policyEpoch` default 1, `fencingToken` 0, `sequence` auto-incrementing
    from 1, `amountMinor` default 0, `resourceId` required, `idempotencyKey`
    default first 16 bytes of `actionDigest` with byte 0 forced nonzero). If
    `options.handler` is a function it is invoked with `args` and the result
    resolves to `{result, envelope, actionDigest}`; otherwise resolves to
    `{envelope, actionDigest}`.
  - `close()`.
- `wrapTool(name, handler, options)` — standalone equivalent returning an
  async function `(args) => ({result, envelope, actionDigest})`.
- Error objects (`SdkError`) carry only `code` and static `detail` strings;
  `toJSON()` returns `{code, detail, reasonCode?}`; no request payload,
  headers, or lease token is attached as a property, `cause`, or message.

**`rail-sdk` Rust crate (`packages/rust/rail-sdk`, Apache-2.0, version
0.1.0):**

- Zero external dependencies. The `rail-verify` 0.1.0 modules (`cbor`,
  `ed25519`, `envelope`, `receipt`, `sha256`, `sha512`) are vendored verbatim
  under `src/verify/` (Apache-2.0, same SPDX headers) so the crate remains
  publishable without depending on an unpublished registry entry; `pub mod
  verify` exposes them and the crate root re-exports `SdkError`, `cbor`,
  `ed25519`, `envelope`, `receipt`, `sha256`, and `sha512`.
- Modules: `egress` (RAILJIT1/RAILRSP1 codecs mirroring §3.6 validation),
  `ipc` (`#[cfg(unix)]` RAILCIP1 client over `UnixStream` with the same
  4-byte big-endian length prefix, one request per connection, timeout via
  socket read/write timeouts; `#[cfg(not(unix))]` `connect` returns
  `SDK_UNSUPPORTED`), `json` (canonical JSON encoder with sorted object keys
  and depth bound 16, integers/strings/bools/null/arrays/objects), and `lib`
  (`SdkError{code: &'static str, detail: String}`, `RailClient`, `FetchOptions`,
  `ToolOptions`, `ToolCall`).
- `RailClient::connect(socket_path: &str, workload_id: [u8;16]) -> Result<Self, SdkError>`;
  methods `health(request_id: u64)`, `call(op: u8, request_id: u64,
  payload: &[u8])`, `fetch(url: &str, opts: &FetchOptions) ->
  Result<EgressResponse, SdkError>`, `call_tool(name: &str, args_json: &str,
  opts: &ToolOptions) -> Result<ToolCall, SdkError>`.
  `FetchOptions` defaults mirror the JS defaults (`secret_id =
  RAIL_EXEC_SECRET_ID`, idempotency key derived with `std` only from
  `SystemTime` + process id + an atomic counter with byte 0 forced nonzero,
  documented as non-cryptographic correlation rather than a security token;
  `request_digest = sha256(body)`).
- `SdkError` implements `Debug` and `Display` using only `code` and static
  `detail`; it never stores payloads, headers, or lease tokens.

## 4. State machines

**Init:** `EMPTY → WRITTEN` on success; any existing target without `--force`
→ `REFUSED` with zero writes (checked before the first write). `--force`
preserves existing `rail.secret` and `.rail/approver.key`.

**Exec launch authorization:**
`LOAD_CONFIG → COMPILE_POLICY (fail → exit 2) → SUBMIT → {ALLOW → WRITE_RECEIPT
(fail → exit 2) → RUN_CHILD → exit child code | DENY → GUIDANCE → exit 2 |
ESCROW → WRITE_PENDING → GUIDANCE → exit 2}`. The receipt is committed to the
log and written to disk before the child process starts (I4). No transition
from ESCROW or DENY starts a child.

**Approve:** `LOAD_PENDING → RECREATE_ESCROW → SIGN_APPROVAL → APPROVE →
SUBMIT_RELEASE → {ALLOW → WRITE_RECEIPT → REMOVE_PENDING → exit 0 | DENY/ERR →
exit 2}`. A second `approve` after pending files are removed fails with
`ESCROW_NOT_FOUND` (`FILE_NOT_FOUND` when no pending envelope exists).

**Custodian denial callback:** runs once per denied request after the
response frame is produced; a panic inside it is recovered and suppressed;
it never mutates custodian state.

## 5. Failure semantics

| Condition | Code | Result |
|-----------|------|--------|
| Policy source malformed/unknown/duplicate/out-of-range | `POLICY_SYNTAX` / `POLICY_UNKNOWN_KEY` / `POLICY_DUPLICATE_KEY` / `POLICY_FIELD` / `POLICY_RANGE` | `line:col` diagnostic, no output file, exit 2 |
| Policy source > 65536 bytes / > 64 rules | `POLICY_TOO_LARGE` / `POLICY_TOO_MANY_RULES` | exit 2 |
| `rail init` target exists without `--force` | `FILE_EXISTS` | zero writes, exit 2 |
| Exec policy compile fails | diagnostic | no child, exit 2 |
| Exec launch denied | decision reason (e.g. `RESOURCE_NOT_ALLOWED`, `SPEND_LIMIT_EXCEEDED`) | guidance, no child, exit 2 |
| Exec launch escrow | `ESCROW_REQUIRED` | pending files + guidance, no child, exit 2 |
| Approve with missing/mismatched/expired escrow or bad key | `FILE_NOT_FOUND` / `ESCROW_INVALID` / `ESCROW_EXPIRED` / `APPROVAL_INVALID` | no receipt, exit 2 |
| Receipt artifact write fails | `IO_ERROR` | no child launched, exit 2 |
| Custodian IPC denial | reason name from frame | guidance on stderr; child receives denial frame unchanged |
| `--pretty` with `--json` | `INVALID_ARGUMENT` | exit 1 |
| Unsupported platform for a substrate | `UNSUPPORTED_SUBSTRATE` | exit 3 |

## 6. Concurrency model

- `policyfile.Compile*` is pure, reentrant, and holds no shared mutable state.
- `rail exec` performs authority operations on one goroutine before launching
  the child; the custodian IPC server remains concurrent as in SPEC-005.
  `OnDenial` is invoked synchronously on the handling goroutine after the
  response is encoded, with no custodian lock held; it must be bounded
  (constant-time formatting) and panic-recovered.
- Receipt artifacts are written to a temporary file in the destination
  directory and renamed into place; a partial write is never visible under
  the final name.
- The compiler and formatter have no goroutines and no global maps that are
  mutated after initialization.

## 7. Substrate declarations

`core/hostiso.Targets()` returns the matrix in §3.5. Each target's default
declaration is `hostiso.NewUnixSocketAdapter(false).Declaration()` semantics:
`DeterministicHotPath`, `MonotonicFencing`, `DurableReceiptLog`,
`OfflineVerification` enforced; `I1Isolation`, `WasmPortable`, `NativeJS`,
`NativeRust` unavailable; `ExternalIsolation=false`. Operators may construct
adapters with `externalIsolation=true` only for a separately isolated
custodian trust domain, in which case `I1Isolation` is inherited and the
adapter's startup self-test still refuses on probe or memory-lock failure.

## 8. Budgets and acceptance tests

- **B1 (I2):** `core.Decide` remains 0 allocs/decision and ≥ 2M ops/s tight on
  the reference host (SPEC-000 budgets unchanged). Policy compilation is
  off-path: TOML compile p99 ≤ 1 ms for the starter policy; JSON compile p99
  ≤ 1 ms; measured with `go test -bench`.
- **B2 (I1):** SDK error/`Debug`/`inspect` output contains no lease token or
  secret sentinel; `sanitizeTerminal` output contains only `0x20..0x7E`.
- **B3 (I4):** `rail exec` launch receipt verifies offline via
  `rail verify receipt --pretty` and tampered receipts exit 2.
- **S1:** `rail init` in a temp dir creates the starter workspace; second run
  without `--force` exits 2 with `FILE_EXISTS`; `rail policy compile` +
  `rail policy check` succeed; `rail policy explain --resource 1 --op
  authorize_mutation --amount 600` reports `ESCROW`.
- **S2:** Quickstart end-to-end: `rail init` → `rail exec -- echo hi` writes
  receipt artifacts and prints a verify command → `rail verify receipt ...
  --pretty` exits 0; tampered receipt exits 2.
- **S3:** Escrow flow: `rail exec --amount 600 -- echo nope` exits 2, starts
  no child, writes pending files and prints `rail approve ...`; `rail approve`
  exits 0, writes receipt, removes pending; verify passes.
- **S4:** Compiler adversarial suite + `FuzzCompileTOML`, `FuzzCompileJSON`:
  no panics, all diagnostics in the allowed code set, all successful outputs
  accepted by `core.ParsePolicy`, TOML and JSON equivalent inputs produce
  identical bytes and hash.
- **S5:** Terminal injection suite + `FuzzSanitizeTerminal`: ESC/CSI/OSC/bidi/
  C0/C1 in file names, policy labels, and error details never appear raw in
  `--pretty`, diagnostics, or guidance output.
- **S6:** SDK tests: JS `node --test` and Rust `cargo test --locked` cover
  egress codec vectors (byte-identical to Go), fetch roundtrip over a real
  local custodian server, denial mapping, tool wrapper envelopes, secret
  redaction, and receipt verification; `rail-release-check package` passes
  15/15 checks across `rail-wire`, `rail-verify`, `rail-sdk`,
  `@rail-fabric/rail-wire`, `@rail-fabric/sdk`.
- **S7:** Cross-OS: `GOOS/GOARCH` builds for all six targets succeed for
  `core`, `cmd/rail`, `tools/release-check`, `tools/rail-gate`; matrix test
  asserts all six targets, three OS hardening descriptions, and adapter
  availability.
- **S8:** `rail-release-check license` passes with 9 canonical license files
  (including `packages/rust/rail-sdk/LICENSE`) and all SPDX headers valid.

## 9. Compatibility and migration

- SPEC-005 CLI invocations remain valid; new flags are optional. Legacy exec
  configs without `policy` skip launch authorization (unchanged behavior).
- Policy binary format is unchanged (`RAILPOL1`, SPEC-002 §3.1); the compiler
  only produces bytes that `core.ParsePolicy` accepts.
- `@rail-fabric/sdk` keeps all existing exports and the six-file npm tarball
  allowlist (`index.js`, `index.d.ts`, `LICENSE`, `NOTICE`, `README.md`,
  `package.json`); new helpers live in `index.js`/`index.d.ts`.
- `rail-sdk` is a new crate; `rail-verify` remains unchanged in API.
- Darwin memory locking and core-dump suppression are additive; platforms
  outside the six targets continue to fail closed via `memlock_other.go`.

## 10. Version 2.0.0 amendment (2026-12-24)

Normative deltas; earlier sections govern where not superseded.

1. **Unified tick domain.** `rail exec` and `core/localipc` MUST use
   `core.BootTick` (SPEC-007 §3.1) for `Handle(frame, nowTick)` and MUST
   register the secret with the same `BootTick` value. `time.Now().UnixMilli()`
   is forbidden on the custodian/lease path. The launch authority's logical
   tick `1000` remains a separate synthetic domain for policy explain/escrow
   and is never mixed with custodian ticks.
2. **Default development attestation.** `rail init` generates
   `.rail/attest.key` (32-byte Ed25519 seed hex, mode 0600) and `.rail/attest.pub`
   and writes `verifier_pub_hex` and `reference_measurement_hex` (the SHA-256 of
   the public key) into `rail.workspace.json`. `rail exec` configures the
   verifier from those fields and passes `RAIL_ATTEST_KEY_FILE` (the resolved
   dev key path) to the child. This is development material; production secret
   classes require hardware attestation (SPEC-000 §0A.3).
3. **Locked secret read.** `rail exec` reads the secret file into a locked arena
   (`core.ReadLockedFile`) and zeroizes it after registration; no heap copy of
   the raw secret is retained for the process lifetime.
4. **Hybrid receipt artifacts.** When `.rail/mldsa.key` exists (created by
   `rail init`, 32-byte seed hex), `rail exec` and `rail approve` emit a hybrid
   receipt (`receipt.bin`, tag 399) and `mldsa.pub`; `rail verify receipt` takes
   `--mldsa-pub HEX` and verifies the hybrid pair. Without the key the Ed25519
   `-19` receipt remains valid for development.
5. **Capability pinning.** `rail.workspace.json` MAY include
   `allowed_methods` (array of `GET|POST|PUT|PATCH|DELETE`), `path_prefix`
   (string), and `max_body_bytes` (integer); when present they are passed to
   `RegisterSecretWithCapability` and enforced per lease (SPEC-007 §3.11).
6. **Policy scale.** `core/policyfile` continues to compile `RAILPOL1` for up
   to 64 rules. `RAILPOL2` (SPEC-007 §3.5) is the indexed format for ≥100,000
   rules; until its implementation lands, a source exceeding the `RAILPOL1`
   limit MUST fail closed with `POLICY_TOO_MANY_RULES`.
7. **Merge queue.** `Rail Gate Merge Group` verifies the queued PR head against
   its own parent (`HEAD^2^`) after asserting that parent is an ancestor of the
   merge-group base (`HEAD^1`), so legitimate PRs based on an older `main`
   commit are not rejected as multi-commit.
8. **Reason codes.** `INDETERMINATE_HALT=153`, `ATTESTATION_REQUIRED=154`,
   `CAPABILITY_DENIED=155`, `HYBRID_REQUIRED=156`.
