/** Stable, machine-readable error codes. Mirrors `solqrypt_core::Error`. */
export type SolQryptErrorCode =
  | 'UNKNOWN_ALGORITHM'
  | 'INVALID_LENGTH'
  | 'UNSUPPORTED_OBJECT'
  | 'INVALID_ENCODING'
  | 'ALGORITHM_MISMATCH'
  | 'CONTEXT_TOO_LONG'
  | 'VERIFICATION_FAILED'
  | 'RANDOMNESS_UNAVAILABLE'
  | 'BACKEND';

/** Error type of the SDK. Messages must never contain secrets or caller input. */
export class SolQryptError extends Error {
  override readonly name = 'SolQryptError';

  constructor(
    readonly code: SolQryptErrorCode,
    message: string,
  ) {
    super(message);
  }
}
