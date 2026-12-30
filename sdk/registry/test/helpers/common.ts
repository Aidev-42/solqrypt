/**
 * Shared test helpers: deterministic Solana signers (the same seeds as the M5.5 Python fixtures),
 * a synthetic ML-DSA stand-in for tests that do not exercise cryptography, and client factories.
 *
 * The synthetic authorizer is NOT a signature scheme: its "signature" is a SHA-256 expansion of
 * the message that the synthetic verifier recomputes. It exists only under test/ and is used
 * where the mock ledger must accept proofs without a real key (resume tests from LiteSVM
 * fixtures). Real ML-DSA-65 is exercised in the interop and full-flow tests.
 */
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import {
  address,
  createKeyPairSignerFromPrivateKeyBytes,
  type Address,
  type KeyPairSigner,
} from '@solana/kit';

import type { RegistryAuthorizer } from '../../src/authorizer.js';
import { concatBytes, equalBytes, fromHex, sha256 } from '../../src/bytes.js';
import { ML_DSA_65_SIGNATURE_BYTES } from '../../src/constants.js';
import { RegistryClient } from '../../src/client.js';
import { LOCALNET_NETWORK_ID } from '../../src/network.js';
import type { Scheduler } from '../../src/transactions.js';
import { FakeLedger } from './fake-ledger.js';
import type { Verifier } from './registry-model.js';

export const PROGRAM_ID: Address = address('8qbHbw2BbbTHBW1sbeqakYXVKRQM8Ne7pLK7m6CVfeR'); // 02..02
export const PROGRAM_DATA: Address = address('9rmWw3S6kyq2b9tK8zmQ1jFXgYJUH6Z6b7m5DqvZrPj4');

export function fixture(name: string): unknown {
  const path = fileURLToPath(new URL(`../fixtures/${name}`, import.meta.url));
  return JSON.parse(readFileSync(path, 'utf8'));
}

export function repoFile(relative: string): unknown {
  const path = fileURLToPath(new URL(`../../../../${relative}`, import.meta.url));
  return JSON.parse(readFileSync(path, 'utf8'));
}

/** Same derivation as `registry_client.test_keypair` (seed = SHA-256 of a fixed label). */
export async function testSigner(role: string): Promise<KeyPairSigner> {
  const seed = await sha256(new TextEncoder().encode(`SolQrypt/M5.5/test-identity/${role}`));
  return createKeyPairSignerFromPrivateKeyBytes(seed);
}

async function expand(message: Uint8Array): Promise<Uint8Array> {
  const out = new Uint8Array(ML_DSA_65_SIGNATURE_BYTES);
  for (let block = 0; block * 32 < out.length; block += 1) {
    const digest = await sha256(
      new TextEncoder().encode('synthetic-test-signature'),
      message,
      Uint8Array.of(block),
    );
    out.set(digest.subarray(0, Math.min(32, out.length - block * 32)), block * 32);
  }
  return out;
}

export interface CountingAuthorizer extends RegistryAuthorizer {
  readonly calls: Uint8Array[];
}

/** Synthetic authorizer (test-only stand-in, see the file comment). */
export function syntheticAuthorizer(
  publicKey: Uint8Array,
  salt = new Uint8Array(0),
): CountingAuthorizer {
  const calls: Uint8Array[] = [];
  return {
    publicKey,
    calls,
    async sign(message: Uint8Array) {
      calls.push(message.slice());
      return expand(concatBytes(publicKey.subarray(0, 32), salt, message));
    },
  };
}

/** Accepts exactly the synthetic signatures (any salt in `salts`). */
export function syntheticVerifier(salts: readonly Uint8Array[] = [new Uint8Array(0)]): Verifier {
  return async (publicKey, message, signature) => {
    for (const salt of salts) {
      if (
        equalBytes(signature, await expand(concatBytes(publicKey.subarray(0, 32), salt, message)))
      ) {
        return true;
      }
    }
    return false;
  };
}

/** A deterministic, non-cryptographic 1,952-byte "public key" for synthetic tests. */
export async function syntheticPublicKey(label: string): Promise<Uint8Array> {
  return (await expand(new TextEncoder().encode(label))).slice(0, 1952);
}

/** Each sleep advances the ledger by one slot, so waiting moves time forward. */
export function ledgerScheduler(
  ledger: FakeLedger,
  slotsPerSleep = 1n,
): Scheduler & { sleeps: number } {
  const scheduler = {
    sleeps: 0,
    sleep: () => {
      scheduler.sleeps += 1;
      ledger.advance(slotsPerSleep);
      return Promise.resolve();
    },
  };
  return scheduler;
}

export const FAST_RETRY = {
  rpcAttempts: 4,
  backoffMs: 1,
  pollIntervalMs: 400,
  rebroadcastIntervalMs: 800,
  maxRebroadcasts: 5,
  maxPolls: 30,
  maxRebuilds: 3,
} as const;

export async function newLedger(
  verifier: Verifier = syntheticVerifier(),
): Promise<{ ledger: FakeLedger; sha: string }> {
  const ledger = new FakeLedger(PROGRAM_ID, LOCALNET_NETWORK_ID, verifier);
  const sha = await ledger.installProgram(
    fromHex('7f454c46'.padEnd(512, 'a5')),
    PROGRAM_DATA,
    null,
  );
  return { ledger, sha };
}

export async function newClient(
  ledger: FakeLedger,
  extra: Partial<Parameters<typeof RegistryClient.create>[0]> = {},
): Promise<RegistryClient> {
  return RegistryClient.create({
    endpoint: 'http://127.0.0.1:8899',
    cluster: 'localnet',
    programId: PROGRAM_ID,
    rpc: ledger,
    scheduler: ledgerScheduler(ledger),
    retry: FAST_RETRY,
    ...extra,
  } as Parameters<typeof RegistryClient.create>[0]);
}
