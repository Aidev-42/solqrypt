/**
 * Program-derived addresses of the registry accounts and the key digest.
 *
 * Derivation uses `@solana/kit` (`getProgramDerivedAddress`); the key digest uses WebCrypto
 * SHA-256. Nothing cryptographic is implemented here.
 *
 * @packageDocumentation
 */

import { getProgramDerivedAddress, type Address } from '@solana/kit';

import { addressBytes, sha256, writeU64 } from './bytes.js';
import {
  COUNTER_SEED,
  IDENTITY_SEED,
  KEY_DIGEST_DOMAIN,
  KEY_SEED,
  ML_DSA_65_PUBLIC_KEY_BYTES,
  PRECOMPUTE_SEED,
  STAGE_SEED,
} from './constants.js';

/** `[address, canonical bump]`. */
export type DerivedAddress = readonly [Address, number];

/** SHA-256("SolQrypt/ML-DSA-65/public-key/v1" || publicKey). */
export async function keyDigest(publicKey: Uint8Array): Promise<Uint8Array> {
  if (publicKey.length !== ML_DSA_65_PUBLIC_KEY_BYTES) {
    throw new RangeError('an ML-DSA-65 public key is 1,952 bytes');
  }
  return sha256(KEY_DIGEST_DOMAIN, publicKey);
}

async function derive(programId: Address, seeds: Uint8Array[]): Promise<DerivedAddress> {
  const [pda, bump] = await getProgramDerivedAddress({ programAddress: programId, seeds });
  return [pda, bump];
}

function u64Seed(value: bigint): Uint8Array {
  const out = new Uint8Array(8);
  writeU64(out, 0, value);
  return out;
}

export function findIdentityAddress(programId: Address, owner: Address): Promise<DerivedAddress> {
  return derive(programId, [IDENTITY_SEED, addressBytes(owner)]);
}

export function findKeyAddress(
  programId: Address,
  identity: Address,
  generation: bigint,
): Promise<DerivedAddress> {
  return derive(programId, [KEY_SEED, addressBytes(identity), u64Seed(generation)]);
}

export function findStageAddress(
  programId: Address,
  identity: Address,
  payer: Address,
): Promise<DerivedAddress> {
  return derive(programId, [STAGE_SEED, addressBytes(identity), addressBytes(payer)]);
}

export function findCounterAddress(programId: Address, identity: Address): Promise<DerivedAddress> {
  return derive(programId, [COUNTER_SEED, addressBytes(identity)]);
}

export function findPrecomputeAddress(
  programId: Address,
  identity: Address,
  key: Address,
  digest: Uint8Array,
): Promise<DerivedAddress> {
  if (digest.length !== 32) {
    throw new RangeError('the key digest is 32 bytes');
  }
  return derive(programId, [PRECOMPUTE_SEED, addressBytes(identity), addressBytes(key), digest]);
}
