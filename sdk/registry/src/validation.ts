/**
 * Address and cross-reference checks of decoded accounts. The client never trusts an address
 * read from an account or returned by the RPC: every account is re-derived from its seeds and
 * must sit at that address with the stored (canonical) bump, and identity, key, precomputation,
 * stage and counter must reference each other consistently.
 *
 * @packageDocumentation
 */

import type { Address } from '@solana/kit';

import { equalBytes } from './bytes.js';
import { IdentityStatus } from './constants.js';
import { RegistryError } from './errors.js';
import type {
  CounterAccount,
  IdentityAccount,
  KeyAccountRecord,
  PrecomputeHeader,
  StageAccount,
} from './layouts.js';
import {
  findCounterAddress,
  findIdentityAddress,
  findKeyAddress,
  findPrecomputeAddress,
  findStageAddress,
  type DerivedAddress,
} from './pda.js';

function invalid(rule: string): RegistryError {
  return new RegistryError('ACCOUNT_VALIDATION_FAILED', `account rejected: ${rule}`);
}

function samePda(derived: DerivedAddress, address: Address, bump: number, kind: string): void {
  if (derived[0] !== address || derived[1] !== bump) {
    throw invalid(`${kind} is not at its canonical program-derived address`);
  }
}

export async function validateIdentity(
  programId: Address,
  identity: IdentityAccount,
  owner: Address,
): Promise<void> {
  if (identity.owner !== owner) {
    throw invalid('identity of another owner');
  }
  samePda(await findIdentityAddress(programId, owner), identity.address, identity.bump, 'identity');
}

export async function validateKey(
  programId: Address,
  identity: IdentityAccount,
  key: KeyAccountRecord,
): Promise<void> {
  if (identity.keyAccount !== key.address || key.identity !== identity.address) {
    throw invalid('key account not referenced by its identity');
  }
  if (key.generation !== identity.generation) {
    throw invalid('key account of another generation');
  }
  samePda(
    await findKeyAddress(programId, identity.address, identity.generation),
    key.address,
    key.bump,
    'key account',
  );
  if (
    key.sealed &&
    (identity.keyDigest === null ||
      key.digest === null ||
      !equalBytes(key.digest, identity.keyDigest))
  ) {
    throw invalid('key digest differs from the identity');
  }
}

export async function validatePrecompute(
  programId: Address,
  identity: IdentityAccount,
  key: KeyAccountRecord,
  header: PrecomputeHeader,
): Promise<void> {
  if (identity.precompute !== header.address) {
    throw invalid('precomputation account not referenced by its identity');
  }
  if (
    header.authority !== identity.address ||
    header.keyAccount !== key.address ||
    header.recipient !== identity.owner ||
    identity.keyDigest === null ||
    !equalBytes(header.keyDigest, identity.keyDigest) ||
    !key.sealed ||
    !equalBytes(header.keyCopy, key.publicKeyPrefix)
  ) {
    throw invalid('precomputation header inconsistent with the identity and key');
  }
  samePda(
    await findPrecomputeAddress(programId, identity.address, key.address, header.keyDigest),
    header.address,
    header.bump,
    'precomputation account',
  );
}

export async function validateStage(
  programId: Address,
  identity: Address,
  payer: Address,
  stage: StageAccount,
): Promise<void> {
  if (stage.identity !== identity || stage.payer !== payer) {
    throw invalid('stage of another identity or payer');
  }
  samePda(await findStageAddress(programId, identity, payer), stage.address, stage.bump, 'stage');
}

export async function validateCounter(
  programId: Address,
  identity: Address,
  counter: CounterAccount,
): Promise<void> {
  if (counter.identity !== identity) {
    throw invalid('counter of another identity');
  }
  samePda(await findCounterAddress(programId, identity), counter.address, counter.bump, 'counter');
}

/**
 * Accounts an identity references must exist (except after revocation, when CloseRevoked has
 * closed the key material but the identity keeps its references as a tombstone).
 */
export function validatePresence(
  identity: IdentityAccount,
  keyExists: boolean,
  precomputeExists: boolean,
): void {
  if (identity.status === IdentityStatus.Revoked) {
    return;
  }
  if ((identity.keyAccount !== null) !== keyExists) {
    throw invalid('key account presence differs from the identity');
  }
  if ((identity.precompute !== null) !== precomputeExists) {
    throw invalid('precomputation account presence differs from the identity');
  }
}
