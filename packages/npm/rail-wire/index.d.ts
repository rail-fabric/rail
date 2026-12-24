// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

export class WireError extends Error {
  code: string;
  constructor(code: string, detail?: string);
}

export interface DecodedFrame {
  sequence: bigint;
  prevHash: Uint8Array;
  payload: Uint8Array;
  frameHash: Uint8Array;
}

export function encodeWalFrame(
  sequence: number | bigint,
  prevHash: Uint8Array,
  payload: Uint8Array,
): Uint8Array;

export function decodeWalFrame(
  frame: Uint8Array,
  expectedSequence: number | bigint,
  expectedPrev: Uint8Array,
): DecodedFrame;
