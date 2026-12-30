/** Loads the LiteSVM account snapshots (account-fixtures.json) as raw accounts. */
import { address, type Address } from '@solana/kit';

import { fromHex } from '../../src/bytes.js';
import type { RawAccount } from '../../src/layouts.js';
import { fixture } from './common.js';

export interface FixtureAccount {
  label: string;
  address: string;
  exists: boolean;
  owner?: string;
  lamports?: string;
  length?: number;
  sha256?: string;
  data?: string;
  head?: string;
}

export interface Snapshot {
  party: string;
  owner: string;
  payer: string;
  step: string;
  slot: number;
  identityState: string;
  accounts: Record<
    'identity' | 'key' | 'precompute' | 'stage' | 'counter',
    FixtureAccount | undefined
  >;
}

export interface AccountFixtures {
  programId: string;
  binarySha256: string;
  snapshots: Snapshot[];
}

export const accountFixtures = fixture('account-fixtures.json') as AccountFixtures;

/** Raw bytes of a fixture account; precomputation accounts are rebuilt from head + zeros. */
export function fixtureData(account: FixtureAccount): Uint8Array {
  if (account.data !== undefined) {
    return fromHex(account.data);
  }
  if (account.head === undefined || account.length === undefined) {
    throw new Error(`fixture ${account.label} has no data`);
  }
  const out = new Uint8Array(account.length);
  out.set(fromHex(account.head));
  return out;
}

export function rawAccount(account: FixtureAccount): RawAccount {
  return {
    address: address(account.address),
    owner: address(account.owner ?? ''),
    lamports: BigInt(account.lamports ?? '0'),
    executable: false,
    data: fixtureData(account),
  };
}

export function snapshot(party: string, step: string): Snapshot {
  const found = accountFixtures.snapshots.find((s) => s.party === party && s.step === step);
  if (!found) {
    throw new Error(`no snapshot ${party} ${step}`);
  }
  return found;
}

export const FIXTURE_PROGRAM: Address = address(accountFixtures.programId);
