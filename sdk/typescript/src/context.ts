import { SolQryptError } from './errors.js';

/** Maximum signing context length defined by FIPS 204 and FIPS 205. */
export const MAX_CONTEXT_LENGTH = 255;

/** Throws if `context` is longer than {@link MAX_CONTEXT_LENGTH}. */
export function assertContext(context: Uint8Array): void {
  if (context.length > MAX_CONTEXT_LENGTH) {
    throw new SolQryptError(
      'CONTEXT_TOO_LONG',
      `context is ${String(context.length)} bytes; the maximum is ${String(MAX_CONTEXT_LENGTH)}`,
    );
  }
}
