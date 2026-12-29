/**
 * Canonical 162-byte registry message (the only bytes an ML-DSA-65 key signs for the registry,
 * with an empty context). Offsets: domain 0, kind 8, version 9, network 10, program 42,
 * owner 74, key digest 106, generation 138, nonce 146, expiry 154; integers little-endian.
 *
 * @packageDocumentation
 */

import type { Address } from '@solana/kit';

import { addressBytes, bytesToAddress, equalBytes, isU64, readU64, writeU64 } from './bytes.js';
import { MESSAGE_BYTES, MESSAGE_DOMAIN, MESSAGE_VERSION, MessageKind } from './constants.js';

export interface RegistryMessageFields {
  readonly kind: MessageKind;
  /** 32-byte network identity compiled into the program. */
  readonly networkId: Uint8Array;
  readonly programId: Address;
  readonly owner: Address;
  /** 32-byte domain-separated SHA-256 of the public key. */
  readonly keyDigest: Uint8Array;
  readonly generation: bigint;
  readonly nonce: bigint;
  readonly expirySlot: bigint;
}

const KINDS: readonly number[] = Object.values(MessageKind);

function isKind(value: number): value is MessageKind {
  return KINDS.includes(value);
}

/** Encodes a message. Throws `RangeError` for any field outside its domain. */
export function encodeRegistryMessage(fields: RegistryMessageFields): Uint8Array {
  if (!isKind(fields.kind)) {
    throw new RangeError('unknown message kind');
  }
  if (fields.networkId.length !== 32 || fields.keyDigest.length !== 32) {
    throw new RangeError('network id and key digest must be 32 bytes');
  }
  for (const value of [fields.generation, fields.nonce, fields.expirySlot]) {
    if (!isU64(value)) {
      throw new RangeError('generation, nonce and expiry must be unsigned 64-bit integers');
    }
  }
  const message = new Uint8Array(MESSAGE_BYTES);
  message.set(MESSAGE_DOMAIN, 0);
  message[8] = fields.kind;
  message[9] = MESSAGE_VERSION;
  message.set(fields.networkId, 10);
  message.set(addressBytes(fields.programId), 42);
  message.set(addressBytes(fields.owner), 74);
  message.set(fields.keyDigest, 106);
  writeU64(message, 138, fields.generation);
  writeU64(message, 146, fields.nonce);
  writeU64(message, 154, fields.expirySlot);
  return message;
}

/** Strict decoder: exact length, domain, version and a known kind. Throws `RangeError`. */
export function decodeRegistryMessage(bytes: Uint8Array): RegistryMessageFields {
  if (bytes.length !== MESSAGE_BYTES) {
    throw new RangeError('a registry message is exactly 162 bytes');
  }
  if (!equalBytes(bytes.subarray(0, 8), MESSAGE_DOMAIN) || bytes[9] !== MESSAGE_VERSION) {
    throw new RangeError('not a version 1 SolQrypt registry message');
  }
  const kind = bytes[8] ?? 0;
  if (!isKind(kind)) {
    throw new RangeError('unknown message kind');
  }
  return {
    kind,
    networkId: bytes.slice(10, 42),
    programId: bytesToAddress(bytes.slice(42, 74)),
    owner: bytesToAddress(bytes.slice(74, 106)),
    keyDigest: bytes.slice(106, 138),
    generation: readU64(bytes, 138),
    nonce: readU64(bytes, 146),
    expirySlot: readU64(bytes, 154),
  };
}
