# SPDX-FileCopyrightText: 2026 Rail Contributors
# SPDX-License-Identifier: Apache-2.0
"""Zero-dependency Python adapter for Rail (SPEC-007 §3.10).

Two integration paths let an existing Python agent framework (LangChain,
LlamaIndex, CrewAI, OpenAI Agents SDK, or a hand-written tool loop) route
tool calls and HTTP egress through Rail with a few lines of code:

1. ``RailMCPClient`` calls the stateless MCP 2026-07-28 gateway. Each
   ``tools/call`` is mapped by Rail to a capability-pinned, single-use secret
   lease, a durable receipt, and JIT credential injection; the framework never
   sees the upstream credential.
2. ``rail_proxy`` points ``HTTP_PROXY``/``HTTPS_PROXY`` at the Rail forward
   proxy so unmodified HTTP clients using environment proxies are mediated.

This module uses only the Python standard library. Receipt verification is
offline and cross-language; use ``rail verify`` or the TypeScript/Rust/Go
verification libraries.
"""

from __future__ import annotations

import contextlib
import json
import os
import secrets
import urllib.error
import urllib.request
from typing import Any, Dict, Iterator, Mapping, Optional

MCP_PROTOCOL_VERSION = "2026-07-28"


class RailError(RuntimeError):
    """Structured error returned by the Rail MCP gateway."""

    def __init__(self, message: str, code: str = "MCP_ERROR", rpc_code: Optional[int] = None, data: str = "") -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.rpc_code = rpc_code
        self.data = data


class RailMCPClient:
    """Stateless MCP tools/call client for a Rail gateway.

    The gateway keeps no sessions: every call carries the required
    ``Mcp-Method`` and ``Mcp-Name`` headers and the JSON-RPC method/name must
    match them.
    """

    def __init__(
        self,
        endpoint: str,
        *,
        protocol_version: str = MCP_PROTOCOL_VERSION,
        timeout: float = 30.0,
        headers: Optional[Mapping[str, str]] = None,
    ) -> None:
        if not endpoint:
            raise ValueError("endpoint is required")
        self.endpoint = endpoint
        self.protocol_version = protocol_version
        self.timeout = timeout
        self.headers = dict(headers or {})

    def call_tool(
        self,
        name: str,
        arguments: Optional[Mapping[str, Any]] = None,
        *,
        request_id: Optional[Any] = None,
        idempotency_key: Optional[str] = None,
    ) -> Any:
        """Invoke one Rail-bound tool and return the MCP ``result`` object."""
        if not name:
            raise ValueError("tool name is required")
        rid = request_id if request_id is not None else secrets.token_hex(8)
        body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": rid,
                "method": "tools/call",
                "params": {"name": name, "arguments": dict(arguments or {})},
            },
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        hdrs = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Mcp-Method": "tools/call",
            "Mcp-Name": name,
            "MCP-Protocol-Version": self.protocol_version,
        }
        hdrs.update(self.headers)
        if idempotency_key is not None:
            hdrs["Idempotency-Key"] = idempotency_key
        req = urllib.request.Request(self.endpoint, data=body, headers=hdrs, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as exc:  # pragma: no cover - transport level
            raise RailError(f"gateway HTTP {exc.code}", code="HTTP_ERROR", rpc_code=exc.code) from exc
        except urllib.error.URLError as exc:
            raise RailError(f"gateway unreachable: {exc.reason}", code="TRANSPORT_ERROR") from exc
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RailError("gateway returned malformed JSON", code="MALFORMED_RESPONSE") from exc
        if not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0":
            raise RailError("gateway response is not JSON-RPC 2.0", code="MALFORMED_RESPONSE")
        err = payload.get("error")
        if err:
            raise RailError(
                str(err.get("message", "rail denied request")),
                code=str(err.get("data") or "MCP_ERROR"),
                rpc_code=err.get("code"),
                data=str(err.get("data") or ""),
            )
        return payload.get("result")


def proxy_environment(proxy_url: str, base: Optional[Mapping[str, str]] = None) -> Dict[str, str]:
    """Return an environment mapping that routes HTTP(S) through Rail."""
    env = dict(base if base is not None else os.environ)
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        env[key] = proxy_url
    # Keep loopback and the gateway itself direct when NO_PROXY is unset.
    env.setdefault("NO_PROXY", "127.0.0.1,localhost")
    env.setdefault("no_proxy", env["NO_PROXY"])
    return env


@contextlib.contextmanager
def rail_proxy(proxy_url: str) -> Iterator[None]:
    """Context manager that sets Rail proxy environment variables temporarily."""
    keys = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy", "NO_PROXY", "no_proxy")
    saved = {k: os.environ.get(k) for k in keys}
    try:
        env = proxy_environment(proxy_url)
        for k in keys:
            os.environ[k] = env[k]
        yield
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
