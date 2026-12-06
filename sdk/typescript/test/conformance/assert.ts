/**
 * Minimal assertions for the conformance cases. They have no dependency on a test
 * framework or on Node.js, so the same cases run under Vitest and inside a browser.
 */

import { SolQryptError, type SolQryptErrorCode } from '../../src/index.js';

export function check(condition: boolean, message: string): void {
  if (!condition) {
    throw new Error(`assertion failed: ${message}`);
  }
}

export function equalBytes(actual: Uint8Array, expected: Uint8Array, message: string): void {
  const same = actual.length === expected.length && actual.every((byte, i) => byte === expected[i]);
  check(
    same,
    `${message} (byte arrays differ; lengths ${String(actual.length)} and ${String(expected.length)})`,
  );
}

export function differentBytes(actual: Uint8Array, other: Uint8Array, message: string): void {
  const same = actual.length === other.length && actual.every((byte, i) => byte === other[i]);
  check(!same, message);
}

export function allZero(bytes: Uint8Array): boolean {
  return bytes.every((byte) => byte === 0);
}

/** Asserts that `operation` throws a `SolQryptError` with the given code. */
export function throwsWith(
  operation: () => unknown,
  code: SolQryptErrorCode,
  message: string,
): void {
  try {
    operation();
  } catch (error) {
    check(error instanceof SolQryptError, `${message}: expected a SolQryptError`);
    check(
      (error as SolQryptError).code === code,
      `${message}: expected ${code} but got ${(error as SolQryptError).code}`,
    );
    return;
  }
  throw new Error(`assertion failed: ${message}: did not throw`);
}

/** Asserts that the promise rejects with a `SolQryptError` with the given code. */
export async function rejectsWith(
  operation: Promise<unknown>,
  code: SolQryptErrorCode,
  message: string,
): Promise<SolQryptError> {
  try {
    await operation;
  } catch (error) {
    check(error instanceof SolQryptError, `${message}: expected a SolQryptError`);
    check(
      (error as SolQryptError).code === code,
      `${message}: expected ${code} but got ${(error as SolQryptError).code}`,
    );
    return error as SolQryptError;
  }
  throw new Error(`assertion failed: ${message}: did not reject`);
}
