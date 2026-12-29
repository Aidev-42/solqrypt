/**
 * Structured errors of the registry client and the mapping of on-chain error codes.
 *
 * A `RegistryError` never carries secrets: it holds a stable code, a fixed message written by
 * this package, optional numeric details and redacted external text (`detail`, `logs`). It has
 * no `cause` chain, so printing or serializing it cannot reveal objects passed to the client.
 *
 * @packageDocumentation
 */

import type { Signature } from '@solana/kit';

import { describeExternalError, redactLogs } from './redact.js';

export const REGISTRY_ERROR_CODES = [
  // On-chain registry errors 0x60..0x6e.
  'INVALID_IDENTITY',
  'INVALID_KEY_ACCOUNT',
  'INVALID_STAGE',
  'INVALID_COUNTER',
  'UNAUTHORIZED',
  'INVALID_STATE',
  'INVALID_UPLOAD',
  'NONCE_MISMATCH',
  'EXPIRED',
  'STAGE_INCOMPLETE',
  'ADDRESS_MISMATCH',
  'ACCOUNT_ALIASING',
  'UNSUPPORTED',
  'INVALID_INSTRUCTION',
  'PRECOMPUTE_MISMATCH',
  // On-chain precomputation errors 0x50..0x5c.
  'PRECOMPUTE_ERROR',
  // ML-DSA signature rejected by the program (custom error 65).
  'INVALID_SIGNATURE',
  // Runtime errors reported for a transaction.
  'PROGRAM_RUNTIME_ERROR',
  // Client-side errors.
  'TRANSACTION_TOO_LARGE',
  'COMPUTE_LIMIT',
  'SIMULATION_FAILED',
  'BLOCKHASH_EXPIRED',
  'RPC_UNAVAILABLE',
  'UNSUPPORTED_CLUSTER',
  'MAINNET_REJECTED',
  'PROGRAM_MISMATCH',
  'ACCOUNT_VALIDATION_FAILED',
  'STALE_AUTHORIZATION',
  'ENROLLMENT_KEY_MISMATCH',
  'NOT_ACTIVE',
  'REVOKED',
  'ABORTED',
  'INVALID_ARGUMENT',
  'AUTHORIZER_REFUSED',
  'OPERATION_IN_PROGRESS',
  'RETRY_EXHAUSTED',
] as const;

export type RegistryErrorCode = (typeof REGISTRY_ERROR_CODES)[number];

export interface RegistryErrorDetails {
  /** Custom program error code, kept numerically even when it has no name. */
  readonly programErrorCode?: number;
  /** Index of the failing instruction in its transaction. */
  readonly instructionIndex?: number;
  readonly signature?: Signature;
  /** Program or simulation logs, redacted and bounded. */
  readonly logs?: readonly string[];
  /** Redacted external text (RPC or runtime error). */
  readonly detail?: string;
  /** True when the error was observed in a simulation rather than on chain. */
  readonly simulated?: boolean;
}

export class RegistryError extends Error {
  override readonly name = 'RegistryError';
  readonly code: RegistryErrorCode;
  readonly programErrorCode?: number;
  readonly instructionIndex?: number;
  readonly signature?: Signature;
  readonly logs?: readonly string[];
  readonly detail?: string;
  readonly simulated?: boolean;

  constructor(code: RegistryErrorCode, message: string, details: RegistryErrorDetails = {}) {
    super(message);
    this.code = code;
    if (details.programErrorCode !== undefined) {
      this.programErrorCode = details.programErrorCode;
    }
    if (details.instructionIndex !== undefined) {
      this.instructionIndex = details.instructionIndex;
    }
    if (details.signature !== undefined) {
      this.signature = details.signature;
    }
    if (details.logs !== undefined) {
      this.logs = redactLogs(details.logs);
    }
    if (details.detail !== undefined) {
      this.detail = describeExternalError(details.detail);
    }
    if (details.simulated !== undefined) {
      this.simulated = details.simulated;
    }
  }

  /** Serializable form: code, message and details only. */
  toJSON(): Record<string, unknown> {
    return {
      name: this.name,
      code: this.code,
      message: this.message,
      programErrorCode: this.programErrorCode,
      instructionIndex: this.instructionIndex,
      signature: this.signature,
      logs: this.logs,
      detail: this.detail,
      simulated: this.simulated,
    };
  }
}

export function isRegistryError(value: unknown, code?: RegistryErrorCode): value is RegistryError {
  return value instanceof RegistryError && (code === undefined || value.code === code);
}

const REGISTRY_CODES: Readonly<Record<number, RegistryErrorCode>> = {
  0x60: 'INVALID_IDENTITY',
  0x61: 'INVALID_KEY_ACCOUNT',
  0x62: 'INVALID_STAGE',
  0x63: 'INVALID_COUNTER',
  0x64: 'UNAUTHORIZED',
  0x65: 'INVALID_STATE',
  0x66: 'INVALID_UPLOAD',
  0x67: 'NONCE_MISMATCH',
  0x68: 'EXPIRED',
  0x69: 'STAGE_INCOMPLETE',
  0x6a: 'ADDRESS_MISMATCH',
  0x6b: 'ACCOUNT_ALIASING',
  0x6c: 'UNSUPPORTED',
  0x6d: 'INVALID_INSTRUCTION',
  0x6e: 'PRECOMPUTE_MISMATCH',
  65: 'INVALID_SIGNATURE',
};

/** Names of the precomputation errors 0x50..0x5c (M5.4.1), for messages. */
export const PRECOMPUTE_ERROR_NAMES: Readonly<Record<number, string>> = {
  0x50: 'InvalidAccount',
  0x51: 'KeyMismatch',
  0x52: 'AddressMismatch',
  0x53: 'IntegrityMismatch',
  0x54: 'CoefficientRange',
  0x55: 'Unauthorized',
  0x56: 'InvalidTransition',
  0x57: 'InvalidTaskRange',
  0x58: 'AccountAliasing',
  0x59: 'RecipientMismatch',
  0x5a: 'AccountNotEmpty',
  0x5b: 'InvalidKeyAccount',
  0x5c: 'InvalidInstruction',
};

/**
 * Maps a custom program error code to a `RegistryErrorCode`, or `undefined` if the registry
 * program does not define it (the caller keeps the number in `programErrorCode`).
 */
export function decodeProgramError(custom: number): RegistryErrorCode | undefined {
  if (custom in REGISTRY_CODES) {
    return REGISTRY_CODES[custom];
  }
  if (custom >= 0x50 && custom <= 0x5c) {
    return 'PRECOMPUTE_ERROR';
  }
  return undefined;
}

/** Decoded form of a transaction error as returned by the JSON-RPC API. */
export interface DecodedTransactionError {
  readonly code: RegistryErrorCode;
  readonly programErrorCode?: number;
  readonly instructionIndex?: number;
  readonly description: string;
}

/**
 * Decodes a JSON-RPC `TransactionError` value: `{ InstructionError: [index, { Custom: n }] }`,
 * `{ InstructionError: [index, "Name"] }` or a bare string such as `"BlockhashNotFound"`.
 */
export function decodeTransactionError(error: unknown): DecodedTransactionError {
  if (typeof error === 'string') {
    if (error === 'BlockhashNotFound') {
      return { code: 'BLOCKHASH_EXPIRED', description: error };
    }
    return { code: 'PROGRAM_RUNTIME_ERROR', description: describeExternalError(error) };
  }
  if (typeof error === 'object' && error !== null && 'InstructionError' in error) {
    const value: unknown = error.InstructionError;
    if (Array.isArray(value) && value.length === 2) {
      const index = Number(value[0]);
      const inner: unknown = value[1];
      if (typeof inner === 'object' && inner !== null && 'Custom' in inner) {
        const custom = Number(inner.Custom);
        const code = decodeProgramError(custom) ?? 'PROGRAM_RUNTIME_ERROR';
        const name = PRECOMPUTE_ERROR_NAMES[custom];
        return {
          code,
          programErrorCode: custom,
          instructionIndex: index,
          description: `instruction ${String(index)}: custom error ${String(custom)}${name ? ` (${name})` : ''}`,
        };
      }
      return {
        code: 'PROGRAM_RUNTIME_ERROR',
        instructionIndex: index,
        description: `instruction ${String(index)}: ${describeExternalError(inner)}`,
      };
    }
  }
  return { code: 'PROGRAM_RUNTIME_ERROR', description: describeExternalError(error) };
}
