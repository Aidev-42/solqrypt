/**
 * Stable, machine-readable error codes.
 *
 * The codes up to `BACKEND` mirror `solqrypt_core::Error`; the codes up to
 * `KEY_DERIVATION_FAILED` mirror `solqrypt_runtime::ErrorCode`. `FOREIGN_HANDLE` and
 * `RUNTIME_UNAVAILABLE` exist only in the SDK.
 */
export const SOLQRYPT_ERROR_CODES = [
  'UNKNOWN_ALGORITHM',
  'INVALID_LENGTH',
  'UNSUPPORTED_OBJECT',
  'INVALID_ENCODING',
  'ALGORITHM_MISMATCH',
  'CONTEXT_TOO_LONG',
  'VERIFICATION_FAILED',
  'RANDOMNESS_UNAVAILABLE',
  'BACKEND',
  'HANDLE_DESTROYED',
  'ALGORITHM_NOT_IMPLEMENTED',
  'KEYSTORE_INVALID_FORMAT',
  'KEYSTORE_UNSUPPORTED_VERSION',
  'KEYSTORE_UNSUPPORTED_ALGORITHM',
  'KEYSTORE_AUTHENTICATION_FAILED',
  'INVALID_PASSWORD',
  'KEYSTORE_INVALID_PRIVATE_KEY',
  'KEY_DERIVATION_FAILED',
  'FOREIGN_HANDLE',
  'RUNTIME_UNAVAILABLE',
] as const;

export type SolQryptErrorCode = (typeof SOLQRYPT_ERROR_CODES)[number];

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
