// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

export declare const MCP_PROTOCOL_VERSION: string;

export interface RailMCPErrorOptions {
  code?: string;
  rpcCode?: number | null;
  data?: string;
}

export declare class RailMCPError extends Error {
  code: string;
  rpcCode: number | null;
  data: string;
  constructor(message: string, options?: RailMCPErrorOptions);
}

export interface RailMCPClientOptions {
  endpoint: string;
  protocolVersion?: string;
  timeoutMs?: number;
  headers?: Record<string, string>;
  fetchImpl?: typeof fetch;
}

export interface RailMCPCallOptions {
  id?: string | number | null;
  idempotencyKey?: string | null;
}

export interface RailMCPContentItem {
  type: string;
  text?: string;
}

export interface RailMCPToolResult {
  content: RailMCPContentItem[];
  isError: boolean;
}

export declare class RailMCPClient {
  endpoint: string;
  protocolVersion: string;
  timeoutMs: number;
  headers: Record<string, string>;
  constructor(options: RailMCPClientOptions);
  callTool(
    name: string,
    args?: Record<string, unknown>,
    options?: RailMCPCallOptions,
  ): Promise<RailMCPToolResult>;
}

export declare function railProxyEnv(
  proxyUrl: string,
  base?: Record<string, string | undefined>,
): Record<string, string | undefined>;
