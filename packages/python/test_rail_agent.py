# SPDX-FileCopyrightText: 2026 Rail Contributors
# SPDX-License-Identifier: Apache-2.0
import json
import os
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from rail_agent import MCP_PROTOCOL_VERSION, RailError, RailMCPClient, proxy_environment, rail_proxy


class _Handler(BaseHTTPRequestHandler):
    calls = []
    mode = "ok"

    def log_message(self, fmt, *args):  # noqa: A003 - silence test server
        return

    def do_POST(self):  # noqa: N802 - stdlib handler API
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        type(self).calls.append(
            {
                "path": self.path,
                "headers": {k.lower(): v for k, v in self.headers.items()},
                "body": json.loads(body.decode("utf-8")),
            }
        )
        req = json.loads(body.decode("utf-8"))
        if type(self).mode == "deny":
            payload = {
                "jsonrpc": "2.0",
                "id": req["id"],
                "error": {"code": -32000, "message": "rail denied request", "data": "CAPABILITY_DENIED"},
            }
        elif type(self).mode == "badid":
            payload = {
                "jsonrpc": "2.0",
                "id": "someone-else",
                "result": {"content": [{"type": "text", "text": "ok"}], "isError": False},
            }
        else:
            payload = {
                "jsonrpc": "2.0",
                "id": req["id"],
                "result": {"content": [{"type": "text", "text": "ok"}], "isError": False},
            }
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class RailAgentTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        host, port = cls.server.server_address
        cls.endpoint = f"http://{host}:{port}/mcp"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        _Handler.calls = []
        _Handler.mode = "ok"

    def test_call_tool_sends_stateless_mcp_headers(self):
        client = RailMCPClient(self.endpoint)
        result = client.call_tool("search", {"query": "hello"}, request_id="r1", idempotency_key="idem-1")
        self.assertEqual(result["content"][0]["text"], "ok")
        self.assertEqual(len(_Handler.calls), 1)
        call = _Handler.calls[0]
        self.assertEqual(call["path"], "/mcp")
        self.assertEqual(call["headers"]["mcp-method"], "tools/call")
        self.assertEqual(call["headers"]["mcp-name"], "search")
        self.assertEqual(call["headers"]["mcp-protocol-version"], MCP_PROTOCOL_VERSION)
        self.assertEqual(call["headers"]["idempotency-key"], "idem-1")
        self.assertNotIn("mcp-session-id", call["headers"])
        self.assertEqual(call["body"]["method"], "tools/call")
        self.assertEqual(call["body"]["id"], "r1")
        self.assertEqual(call["body"]["params"], {"name": "search", "arguments": {"query": "hello"}})

    def test_error_maps_to_rail_error(self):
        _Handler.mode = "deny"
        client = RailMCPClient(self.endpoint)
        with self.assertRaises(RailError) as ctx:
            client.call_tool("search", {"query": "hello"})
        self.assertEqual(ctx.exception.code, "CAPABILITY_DENIED")
        self.assertEqual(ctx.exception.rpc_code, -32000)

    def test_invalid_arguments(self):
        client = RailMCPClient(self.endpoint)
        with self.assertRaises(ValueError):
            RailMCPClient("")
        with self.assertRaises(ValueError):
            client.call_tool("", {})

    def test_response_id_mismatch_rejected(self):
        _Handler.mode = "badid"
        client = RailMCPClient(self.endpoint)
        with self.assertRaises(RailError) as ctx:
            client.call_tool("search", {"query": "x"}, request_id="r9")
        self.assertEqual(ctx.exception.code, "MALFORMED_RESPONSE")

    def test_transport_validation_and_header_injection(self):
        for bad in ("ftp://127.0.0.1:1/mcp", "not a url", ""):
            with self.assertRaises(ValueError):
                RailMCPClient(bad)
        with self.assertRaises(ValueError):
            RailMCPClient(self.endpoint, headers={"X-Bad": "a\r\nInjected: 1"})
        client = RailMCPClient(self.endpoint)
        with self.assertRaises(ValueError):
            client.call_tool("bad\r\nname", {})
        with self.assertRaises(ValueError):
            client.call_tool("search", {"query": "x"}, idempotency_key="k\r\n")
        with self.assertRaises(ValueError):
            client.call_tool("search", {"n": float("nan")})
        with self.assertRaises(ValueError):
            proxy_environment("not-a-proxy-url")

    def test_proxy_environment_and_context(self):
        env = proxy_environment("http://127.0.0.1:8888", base={})
        self.assertEqual(env["HTTP_PROXY"], "http://127.0.0.1:8888")
        self.assertEqual(env["HTTPS_PROXY"], "http://127.0.0.1:8888")
        self.assertEqual(env["https_proxy"], "http://127.0.0.1:8888")
        self.assertEqual(env["NO_PROXY"], "127.0.0.1,localhost")
        saved = os.environ.get("HTTP_PROXY")
        try:
            with rail_proxy("http://127.0.0.1:9999"):
                self.assertEqual(os.environ["HTTP_PROXY"], "http://127.0.0.1:9999")
                self.assertEqual(os.environ["HTTPS_PROXY"], "http://127.0.0.1:9999")
            self.assertEqual(os.environ.get("HTTP_PROXY"), saved)
        finally:
            if saved is None:
                os.environ.pop("HTTP_PROXY", None)
            else:
                os.environ["HTTP_PROXY"] = saved


if __name__ == "__main__":
    unittest.main()
