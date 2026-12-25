# rail-sdk

Apache-2.0 zero-dependency Rust SDK for Rail (SPEC-005, SPEC-006). It vendors
the `rail-verify` 0.1.0 modules verbatim (deterministic ActionEnvelope
construction, canonical receipt-entry CBOR, RFC 9162 Merkle proofs, RFC 9942
COSE receipt and checkpoint verification, SHA-256/SHA-512/Ed25519) and adds
RAILJIT1/RAILRSP1 egress codecs, a RAILCIP1 custodian IPC client, canonical
JSON, and ergonomic `fetch` / `call_tool` helpers.

```rust
use rail_sdk::{FetchOptions, RailClient};

let mut rail = RailClient::connect(&socket_path, workload_id)?;
let mut opts = FetchOptions::new(lease_token);
opts.body = b"{\"ping\":true}".to_vec();
let resp = rail.fetch("https://api.example.com/v1/items", &opts)?;
println!("{}", resp.status);
```

Drop-in tool-call envelope:

```rust
use rail_sdk::{ToolOptions, build_tool_call};

let call = build_tool_call("read_file", r#"{"path":"README.md"}"#, workload_id, &ToolOptions::new(7))?;
let digest = call.action_digest;
```

`RailClient::call_tool(name, args_json, &opts)` builds the same deterministic
envelope with an auto-incrementing sequence and a deterministic idempotency key
derived from the envelope digest. Tool payloads are
`{"tool":<name>,"arguments":<canonicalJson(args)>}`; `args_json` is parsed
strictly and re-encoded canonically.

`RailClient` uses `std::os::unix::net::UnixStream` (one request per connection,
4-byte big-endian length prefix). On non-Unix targets `RailClient::connect`
returns `SDK_UNSUPPORTED`. `SdkError` carries only a stable `code` and static
`detail`; errors never contain payloads, headers, or lease tokens.


## Downstream clearing middleware (SPEC-009)

```rust
use rail_sdk::middleware::{verify_trust_bundle, ClearingVerifier, ClearingVerifierConfig};

let trust = verify_trust_bundle(trust_json_bytes, Some(&pinned_log_pub), None)?;
let verifier = ClearingVerifier::new(ClearingVerifierConfig {
    trust,
    require_hybrid: false,
    allow_classical_downgrade: false,
    require_hardware: false,
    require_escrow: true,
    replay_window_ms: None,
})?;
let verified = verifier.verify_parts(
    method, host, path_and_query,
    &header_pairs, body_bytes, now_ms,
)?;
println!("{}", verified.statement.resource_id);
```

`verify_parts` and `verify_header_map` accept request parts from any Rust
HTTP framework (Tower/Axum/Actix/Hyper) and verify the Rail clearing receipt,
trust bundle, hybrid downgrade policy, attestation level, escrow requirement,
and replay window offline with no additional dependencies.
