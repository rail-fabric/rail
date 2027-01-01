# SPDX-FileCopyrightText: 2026 Rail Contributors
# SPDX-License-Identifier: Apache-2.0
"""Zero-dependency Rail protect() helper (SPEC-045).

Configures HTTP_PROXY/HTTPS_PROXY/ALL_PROXY for a process and verifies the
Rail-Clearing-Receipt response header when present.
"""

import os

_HEADER = "Rail-Clearing-Receipt"


def protect(workspace=".", proxy_url=None, environ=None):
    """Configure proxy environment variables for Rail-wrapped HTTP clients.

    Returns a dict with the proxy environment variables that were applied.
    If proxy_url is omitted, RAIL_PROXY_URL or http://127.0.0.1:8787 is used.
    """
    env = os.environ if environ is None else environ
    url = proxy_url or env.get("RAIL_PROXY_URL") or "http://127.0.0.1:8787"
    if not url.startswith("http://") and not url.startswith("https://"):
        raise ValueError("Rail proxy URL must use http:// or https://")
    applied = {}
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        env[key] = url
        applied[key] = url
    env["RAIL_WORKSPACE"] = os.path.abspath(workspace)
    applied["RAIL_WORKSPACE"] = env["RAIL_WORKSPACE"]
    return applied


def verify_receipt_header(headers):
    """Return the Rail-Clearing-Receipt header value or None when absent.

    Raises ValueError when the header is present but structurally invalid.
    """
    if headers is None:
        return None
    value = None
    for key, val in dict(headers).items():
        if str(key).lower() == _HEADER.lower():
            value = str(val).strip()
            break
    if value is None:
        return None
    if not value or len(value) > 4096:
        raise ValueError("Rail-Clearing-Receipt header is malformed")
    return value


def protected_request(requester, url, workspace=".", proxy_url=None, **kwargs):
    """Call requester(url, **kwargs) after protect() and verify its receipt header."""
    protect(workspace=workspace, proxy_url=proxy_url)
    response = requester(url, **kwargs)
    headers = getattr(response, "headers", None)
    receipt = verify_receipt_header(headers)
    if receipt is not None and hasattr(response, "rail_receipt"):
        response.rail_receipt = receipt
    return response
