// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Zero-dependency Rail protect() helper (SPEC-045).
 * Configures proxy environment variables and verifies Rail-Clearing-Receipt
 * response headers for Node.js and TypeScript clients.
 */
export interface ProtectOptions {
  workspace?: string;
  proxyUrl?: string;
  env?: Record<string, string | undefined>;
}

export function protect(options: ProtectOptions = {}): Record<string, string> {
  const env = options.env ?? process.env;
  const url = options.proxyUrl ?? env.RAIL_PROXY_URL ?? "http://127.0.0.1:8787";
  if (!/^https?:\/\//.test(url)) {
    throw new Error("Rail proxy URL must use http:// or https://");
  }
  const applied: Record<string, string> = {};
  for (const key of ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"]) {
    env[key] = url;
    applied[key] = url;
  }
  const ws = options.workspace ?? ".";
  applied.RAIL_WORKSPACE = ws;
  env.RAIL_WORKSPACE = ws;
  return applied;
}

export function verifyReceiptHeader(headers: Record<string, string | string[] | undefined> | Headers): string | null {
  let value: string | null | undefined;
  if (typeof (headers as Headers).get === "function") {
    value = (headers as Headers).get("Rail-Clearing-Receipt");
  } else {
    for (const [k, v] of Object.entries(headers)) {
      if (k.toLowerCase() === "rail-clearing-receipt") {
        value = Array.isArray(v) ? v[0] : v;
        break;
      }
    }
  }
  if (value == null) return null;
  const trimmed = String(value).trim();
  if (!trimmed || trimmed.length > 4096) {
    throw new Error("Rail-Clearing-Receipt header is malformed");
  }
  return trimmed;
}

export async function protectedFetch(
  input: string | URL,
  init: RequestInit = {},
  options: ProtectOptions = {},
): Promise<{ response: Response; receipt: string | null }> {
  protect(options);
  const response = await fetch(input, init);
  const receipt = verifyReceiptHeader(response.headers);
  return { response, receipt };
}
