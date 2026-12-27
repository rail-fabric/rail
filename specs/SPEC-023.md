# SPEC-023 — Turnkey Linux Namespace + Seccomp I1 Sandbox and Streaming RFC 9530 Content-Digest

- **Spec ID:** SPEC-023
- **Status:** FROZEN
- **Version:** 1.0.0
- **Date:** 2026-12-27
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Implementation dependencies:** `specs/SPEC-001.md` — `sha256:c513e5894a4ea9b573a8630dcf106a9b546cd18b5975b30e38ddd499c1691773`, FROZEN (v1.0.1); `specs/SPEC-004.md` — `sha256:770c967d017c5304cd22520bde0afcda6164dcfea8a3585ea1068382682e0e99`, FROZEN (v1.0.1); `specs/SPEC-009.md` — `sha256:d7cf627c2ece808ed86c85047946ebbebcdeab170930a9d2f55bd8d27822459d`, FROZEN (v1.0.0); `specs/SPEC-021.md` — `sha256:56752ca1cb2a4b8ba599dffec93585f73b8ca80b3cf730b3f2cc9cf0a9db8580`, FROZEN (v1.0.0); `specs/SPEC-022.md` — `sha256:150f34ab656935e55ceec99cc85e882ab98a26d7486172a7453d773efc22d990`, FROZEN (v1.0.0)
- **Freeze rule:** Frozen on 2026-12-27 in `GATE-0029`. Any change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.

## 1. Scope and non-goals

**Scope.**

1. `rail exec --sandbox` and workspace config `"sandbox": true`: on Linux,
   create user, mount, PID, and network namespaces
   (`CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET`), pivot to a
   fresh tmpfs root that does not contain the host workspace (`rail.secret`,
   `.rail/` and host `/proc` are hidden), mount a namespace-local `/proc`, and
   install a seccomp BPF filter that blocks `ptrace`,
   `process_vm_readv`/`process_vm_writev`, raw sockets, and non-`AF_UNIX`
   internet sockets. On Linux, a probed sandbox satisfies `--require-i1`; on
   Windows and macOS the command fails closed with `UNSUPPORTED_SUBSTRATE`
   (exit `3`) before writing any launch receipt.
2. A Linux-only black-box probe in `tools/blackbox/gateway_seal.sh` (guarded
   to `uname -s = Linux`) runs a hostile child under
   `rail exec --sandbox --require-i1`, proves it cannot read `rail.secret` or
   `.rail/cli.wal` or host `/proc` environment, confirms seccomp mode 2 is
   active, and exits `0` on valid execution.
3. Streaming `O(1)`-memory RFC 9530 `Content-Digest`: Go transport
   `SendStream` hashes the body with `sha256` while streaming it to the pinned
   upstream and fails with `CONTENT_DIGEST_INVALID` on header/digest mismatch;
   Go clearing middleware streams the request body through SHA-256 into a
   temporary file and replays it to the next handler without retaining the
   body in heap memory; Node clearing middleware spools readable request
   streams to a temporary file while hashing with `crypto.createHash`, and
   exports `streamContentDigest` for bounded-memory hashing.
4. Adversarial tests cover multi-megabyte streaming payloads (5+ MiB), mid-body
   tampering (`403 CONTENT_DIGEST_INVALID`), chunked transfer encoding, and
   digest/byte parity with existing receipts.

**Non-goals.** No wire-format or clearing-statement change; no new receipt
version; no kernel LSM policy; no Windows/macOS sandbox emulation (fail closed
instead); no changes to frozen `SPEC-000`–`SPEC-022`.

## 2. Decisions and alternatives

| Decision | Alternatives considered | Why selected |
|----------|-------------------------|--------------|
| Re-exec self as Linux sandbox init helper with Go `SysProcAttr` clone flags | Shelling out to `unshare`/`bwrap`/`nsjail`; seccomp-only | No external binary dependency, explicit clone flags, pivot_root + seccomp in one audited path; fail closed if setup fails (exit 125 mapped to `UNSUPPORTED_SUBSTRATE`). |
| Seccomp filter allows `AF_UNIX` only and kills unknown ABI | Block only `ptrace`; rely on net namespace only | Custodian IPC needs `AF_UNIX`; internet/raw sockets blocked at syscall layer; arch check prevents 32-bit `socketcall` bypass; unknown arch killed. |
| Pivot to empty tmpfs root with read-only `/usr` and `/etc` | Bind-mount over `rail.secret`/`.rail` in host root | Stronger: workspace and host `/proc` are not reachable at all; child runs in empty `/workspace`. |
| Go middleware spools body to temp file while hashing | Buffer full body in memory; trailer-only digest | True O(1) heap for multi-MiB payloads while preserving existing `r.Body` contract for downstream handlers. |
| Go transport streams body through `io.MultiWriter(tlsConn, sha256)` | Compute digest over buffered `req.Body` | O(1) memory and detects header/body mismatch fail closed; byte parity preserved. |
| Node middleware spools readable streams to temp file + `createHash` | `Buffer.concat` all chunks | Bounded memory for bare `node:http` streams; small `rawBody` paths unchanged. |

## 3. Requirements

### 3.1 Linux sandbox

- `--sandbox` flag and `sandbox` config field MUST select the sandbox.
- Non-Linux targets MUST reject `--sandbox`/`sandbox=true` with
  `UNSUPPORTED_SUBSTRATE` and exit `3` before any launch receipt or child run.
- Linux parent MUST probe `SandboxSupported` (user namespace, unprivileged
  userns enabled, `unshare --user --map-root-user --mount --pid --fork --net`)
  before launch; probe failure exits `3`.
- Sandbox helper MUST: make mounts private; create tmpfs root; bind-mount
  `/usr` and `/etc` read-only; create `/bin`, `/sbin`, `/lib`, `/lib64`
  symlinks; bind `/dev/null`, `/dev/zero`, `/dev/urandom`, `/dev/random`;
  bind-mount only the custodian socket directory at `/run/rail`; mount fresh
  `proc` at `/proc`; mount tmpfs `/tmp` and `/workspace`; `pivot_root` and
  detach old root; chdir `/workspace`; install seccomp filter; exec child.
- Seccomp filter MUST deny `ptrace`, `process_vm_readv`,
  `process_vm_writev`, `socket(AF_INET|AF_INET6|AF_PACKET|SOCK_RAW)` with
  `EPERM`, allow `AF_UNIX`, and kill unknown architectures.
- Escrow pending metadata MUST record `sandbox` and `rail approve` MUST
  re-apply the same sandbox on release.
- JSON startup output MUST include `sandbox` and `sandbox_verified`; `i1_enforced`
  is true only when `--require-i1` and verified isolation (external or sandbox)
  is present.

### 3.2 Streaming Content-Digest

- `core.StreamContentDigest(r, maxBytes)` and `core.ContentDigestWriter` MUST
  hash arbitrary streams in O(1) memory and reject inputs above `maxBytes`
  with `RESOURCE_EXHAUSTED`.
- Go clearing middleware MUST hash request bodies in streaming fashion, replay
  the exact bytes to `next`, and return `403 CONTENT_DIGEST_INVALID` on
  Content-Digest/body mismatch.
- Go transport `SendStream` MUST stream the body while hashing and verify any
  supplied `Content-Digest` header; mismatch or length mismatch fails closed.
- Node `streamContentDigest` MUST stream with `crypto.createHash` and enforce
  `maxBytes`; Node middleware MUST spool readable streams to a temp file
  (bounded memory), verify using the streamed digest/length, and fail with
  `403 CONTENT_DIGEST_INVALID` on mismatch.
- Byte parity: streaming digests MUST equal `sha256` of the same bytes and
  `ContentDigestHeader` output MUST remain `sha-256=:<base64>:`.

## 4. Adversarial analysis

- **A1 — Hostile child reads `rail.secret` or `.rail/` inside sandbox.**
  Stopping property: pivot_root to tmpfs root without workspace; child runs in
  empty `/workspace`; Linux blackbox probe asserts absence of `rail.secret`
  and `.rail` and exits non-zero if readable.
- **A2 — Hostile child reads parent `/proc/<ppid>/environ` or ptraces
  custodian.** Stopping property: new PID namespace + fresh `/proc` hides host
  processes; seccomp denies `ptrace`, `process_vm_readv`/`writev`; probe greps
  all namespace `/proc/*/environ` for a sentinel and checks `Seccomp: 2`.
- **A3 — Raw socket escape from net namespace.** Stopping property: seccomp
  denies `socket` for `AF_INET`, `AF_INET6`, `AF_PACKET`, and `SOCK_RAW`;
  unknown ABI killed to block 32-bit `socketcall`.
- **A4 — Sandbox requested on unsupported OS or disabled userns.** Stopping
  property: non-Linux test asserts exit `3`, `UNSUPPORTED_SUBSTRATE`, no child
  marker; Linux preflight rejects disabled userns/missing `unshare`.
- **A5 — Mid-stream body tampering accepted.** Stopping property: Go
  middleware/transport and Node middleware compare streamed SHA-256 against
  Content-Digest/receipt binding and return `CONTENT_DIGEST_INVALID` (403);
  tests tamper a byte in a 5.6 MiB body and in a 3 MiB transport stream.
- **A6 — Digest header/body length mismatch or short body.** Stopping
  property: transport `SendStream` fails on wrong digest header, short body,
  and oversize body before/without committing success.
- **A7 — Chunked transfer encoding bypasses verification.** Stopping property:
  Go test sends the same 5.6 MiB receipt with `Transfer-Encoding: chunked`
  and asserts identical 204 and full body delivery.
- **C1 — Concurrent middleware requests sharing temp files.** Stopping
  property: each request uses `os.CreateTemp` unique path and per-request
  cleanup; race tests run `go test -race`.
- **C2 — Node stream spool failure/abort/oversize.** Stopping property:
  spool rejects oversize mid-stream with 413, aborts cleanly without calling
  `next`, and removes its temp directory on failure/response finish.

## 5. Acceptance tests

- Go: `go test -race ./...` in `core`, `cmd/rail`, `tools/rail-gate`,
  `tools/release-check`; `TestStreamContentDigestParityAndBound`,
  `TestClearingMiddlewareStreamsLargePayloadAndRejectsTamper`,
  `TestSendStreamMultiMegabyteDigestAndTamper`,
  `TestExecSandboxFailsClosedOnNonLinux`; fuzz targets; benchmarks.
- Rust: `cargo test --locked` in all three crates.
- Node: `npm test` in both packages including `streamContentDigest` multi-MiB
  parity and tamper `403 CONTENT_DIGEST_INVALID`.
- Python: `python -m unittest -v test_rail_agent`.
- Blackbox: `bash tools/blackbox/gateway_seal.sh` (Linux-only sandbox probe
  skipped on non-Linux hosts); `bash -n`.
- Cross-compile: `GOOS=linux GOARCH=amd64` and `linux/arm64` builds of
  `cmd/rail` and `core/hostiso`.
- Governance: `release-check license`, `workflows`, `ruleset`, `dco`;
  `rail-gate verify-staged`, `verify`.

## 6. Residual risks

- **Linux runtime of the sandbox is UNVERIFIED on this Windows host.** The
  implementation cross-compiles for `linux/amd64` and `linux/arm64`, but the
  namespace/pivot_root/seccomp path has not executed on a real Linux kernel
  here; the guarded Linux CI blackbox probe is the unblocking evidence. This
  is reported as `BLOCKED` until observed on Linux.
- The sandbox exposes read-only `/usr` and `/etc` from the host; host files
  under `/etc` remain visible read-only to the workload. The workspace
  (`rail.secret`, `.rail/`), host `/proc`, and host network are hidden.
- Seccomp cannot dereference pointer arguments; `socketcall(2)` on 32-bit ABIs
  is mitigated by killing unknown architectures rather than by filtering
  `socketcall`.
- Go middleware and Node stream middleware spool bodies to temporary files;
  confidentiality of that temp file relies on OS temp permissions (`0600`) and
  cleanup; crash during a request may leave a temp file.
- Streaming digest proves integrity of received bytes, not sender identity;
  receipt signature/checkpoint verification remains required.
- Bounded fuzz/benchmark runs are not universal proofs.
