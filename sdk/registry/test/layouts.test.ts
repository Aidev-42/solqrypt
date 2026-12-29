/**
 * S3: strict decoders on LiteSVM snapshots of the sBPF v3 program.
 *
 * Every valid snapshot account is accepted. Every header byte is flipped one bit at a time and
 * the result is classified, as amendment 5 requires, instead of assuming that every mutation is
 * invalid:
 * - structural bytes (discriminator, version, algorithm, parameter set, state, lengths,
 *   reserved and padding bytes, bytes past an uploaded prefix): the decoder rejects;
 * - bound bytes (addresses, bumps, references, digests, key copies): the decoder may accept,
 *   and the address and cross-reference validation rejects;
 * - free values (sequence, nonce, expiry, slots, counter value, signature bytes, commitment):
 *   accepted by the client; the program binds them on chain (nonce, expiry and integrity checks).
 */
import { address } from '@solana/kit';
import { describe, expect, it } from 'vitest';

import { RegistryError } from '../src/errors.js';
import {
  decodeCounter,
  decodeIdentity,
  decodeKeyAccount,
  decodePrecomputeHeader,
  decodeStage,
  type RawAccount,
} from '../src/layouts.js';
import {
  validateCounter,
  validateIdentity,
  validateKey,
  validatePrecompute,
  validatePresence,
  validateStage,
} from '../src/validation.js';
import { accountFixtures, FIXTURE_PROGRAM, rawAccount, type Snapshot } from './helpers/fixtures.js';

type Kind = 'identity' | 'key' | 'precompute' | 'stage' | 'counter';
type Verdict = 'decoder' | 'validation' | 'accepted';

/** Decodes and validates a snapshot, with one account replaced. Returns where it failed. */
async function check(
  snap: Snapshot,
  replace?: { kind: Kind; account: RawAccount },
): Promise<Verdict> {
  const get = (kind: Kind): RawAccount | null => {
    if (replace?.kind === kind) {
      return replace.account;
    }
    const fixture = snap.accounts[kind];
    return fixture?.exists === true ? rawAccount(fixture) : null;
  };
  const owner = address(snap.owner);
  const payer = address(snap.payer);
  let identity, key, header, stage, counter;
  try {
    const i = get('identity');
    identity = i ? decodeIdentity(i, FIXTURE_PROGRAM) : null;
    const k = get('key');
    key = k ? decodeKeyAccount(k, FIXTURE_PROGRAM) : null;
    const p = get('precompute');
    header = p ? decodePrecomputeHeader(p, FIXTURE_PROGRAM) : null;
    const s = get('stage');
    stage = s ? decodeStage(s, FIXTURE_PROGRAM) : null;
    const c = get('counter');
    counter = c ? decodeCounter(c, FIXTURE_PROGRAM) : null;
  } catch (error) {
    expect(error).toBeInstanceOf(RegistryError);
    expect((error as RegistryError).code).toBe('ACCOUNT_VALIDATION_FAILED');
    return 'decoder';
  }
  try {
    if (identity) {
      await validateIdentity(FIXTURE_PROGRAM, identity, owner);
      validatePresence(identity, key !== null, header !== null);
      if (key) {
        await validateKey(FIXTURE_PROGRAM, identity, key);
        if (header) {
          await validatePrecompute(FIXTURE_PROGRAM, identity, key, header);
        }
      }
      if (stage) {
        await validateStage(FIXTURE_PROGRAM, identity.address, payer, stage);
      }
      if (counter) {
        await validateCounter(FIXTURE_PROGRAM, identity.address, counter);
      }
    }
  } catch (error) {
    expect((error as RegistryError).code).toBe('ACCOUNT_VALIDATION_FAILED');
    return 'validation';
  }
  return 'accepted';
}

function flip(account: RawAccount, offset: number, bit: number): RawAccount {
  const data = account.data.slice();
  data[offset] = (data[offset] ?? 0) ^ (1 << bit);
  return { ...account, data };
}

function range(start: number, end: number): number[] {
  return Array.from({ length: end - start }, (_, i) => start + i);
}

/** Header offsets whose mutation the client accepts by design (bound on chain instead). */
function freeOffsets(kind: Kind, snap: Snapshot): Set<number> {
  switch (kind) {
    case 'identity':
      // state value (domain checked exhaustively below), sequence, activation and revocation
      // slots; the generation too while no key account exists.
      return new Set([
        12,
        ...range(88, 96),
        ...range(192, 208),
        ...(snap.accounts.key?.exists === true ? [] : range(80, 88)),
      ]);
    case 'stage':
      return new Set(range(68, 84)); // nonce and expiry
    case 'counter':
      return new Set(
        snap.accounts.counter?.data?.slice(80, 96) === '0'.repeat(16) ? [] : range(40, 56),
      ); // value and last nonce once used
    case 'precompute':
      // init slot and commitment; the cursor while deriving (the program requires start = cursor)
      return new Set([
        ...range(176, 216),
        ...(snap.step.startsWith('precompute-deriving') ? [14, 15] : []),
      ]);
    case 'key':
      return new Set();
  }
}

const HEADER_BYTES: Record<Kind, number> = {
  identity: 256,
  key: 128,
  stage: 118,
  counter: 64,
  precompute: 256,
};

const snapshots = accountFixtures.snapshots;

describe('decoders accept every LiteSVM snapshot (sBPF v3 program)', () => {
  it('uses fixtures generated from the v3 localnet binary', () => {
    expect(accountFixtures.binarySha256).toBe(
      '66a4c1b2ef3c02b1b29654868d7e43cf0375366dfa76fa9bfd970714eaa3a6bc',
    );
    expect(snapshots.length).toBeGreaterThanOrEqual(25);
  });

  for (const snap of snapshots) {
    it(`${snap.party} ${snap.step}: every account decodes and validates`, async () => {
      expect(await check(snap)).toBe('accepted');
    });
  }
});

describe('mutations of every header byte are classified', () => {
  const representative: Record<Kind, Snapshot[]> = {
    identity: snapshots.filter((s) =>
      [
        'begin',
        'upload-key-2',
        'precompute-t3',
        'active',
        'revoked',
        'cancelled-generation-1',
      ].includes(s.step),
    ),
    key: snapshots.filter((s) => ['begin', 'upload-key-1', 'precompute-t3'].includes(s.step)),
    precompute: snapshots.filter((s) =>
      ['precompute-allocated-10240', 'precompute-deriving-7', 'precompute-t3'].includes(s.step),
    ),
    stage: snapshots.filter((s) =>
      ['begin', 'proof-fragment-2', 'proof-fragment-4', 'active'].includes(s.step),
    ),
    counter: snapshots.filter((s) => ['counter-created', 'increment-1'].includes(s.step)),
  };
  for (const kind of Object.keys(representative) as Kind[]) {
    for (const snap of representative[kind]) {
      it(`${kind} in ${snap.step}: structural bytes fail decoding, bound bytes fail validation`, async () => {
        const fixtureAccount = snap.accounts[kind];
        if (fixtureAccount?.exists !== true) {
          throw new Error('missing fixture account');
        }
        const account = rawAccount(fixtureAccount);
        const free = freeOffsets(kind, snap);
        const accepted: number[] = [];
        let decoderRejects = 0;
        let validationRejects = 0;
        for (const offset of range(0, HEADER_BYTES[kind])) {
          for (const bit of [0, 7]) {
            const verdict = await check(snap, { kind, account: flip(account, offset, bit) });
            if (verdict === 'accepted') {
              accepted.push(offset);
            } else if (verdict === 'decoder') {
              decoderRejects += 1;
            } else {
              validationRejects += 1;
            }
          }
        }
        expect(
          accepted.filter((o) => !free.has(o)),
          'unexpectedly accepted offsets',
        ).toEqual([]);
        expect(decoderRejects).toBeGreaterThan(0);
        expect(validationRejects + decoderRejects + accepted.length).toBe(HEADER_BYTES[kind] * 2);
      });
    }
  }

  it('wrong sizes, owners and executable flags are rejected for every kind', async () => {
    const snap = snapshots.find((s) => s.step === 'increment-1');
    const pre = snapshots.find((s) => s.step === 'precompute-t3');
    if (!snap || !pre) {
      throw new Error('missing');
    }
    for (const [kind, source] of [
      ['identity', snap],
      ['key', snap],
      ['stage', snap],
      ['counter', snap],
      ['precompute', pre],
    ] as const) {
      const fixtureAccount = source.accounts[kind];
      if (fixtureAccount?.exists !== true) {
        throw new Error('missing');
      }
      const account = rawAccount(fixtureAccount);
      const variants: RawAccount[] = [
        { ...account, data: account.data.slice(0, account.data.length - 1) },
        { ...account, data: Uint8Array.from([...account.data, 0]) },
        { ...account, data: new Uint8Array(0) },
        { ...account, owner: address('11111111111111111111111111111111') },
        { ...account, executable: true },
      ];
      for (const variant of variants) {
        expect(await check(source, { kind, account: variant }), kind).toBe('decoder');
      }
    }
  });

  it('identity: only states consistent with the stored references are accepted', async () => {
    const snap = snapshots.find((s) => s.step === 'active');
    const fixtureAccount = snap?.accounts.identity;
    if (!snap || fixtureAccount?.exists !== true) {
      throw new Error('missing');
    }
    const account = rawAccount(fixtureAccount);
    for (let state = 0; state < 256; state += 1) {
      const data = account.data.slice();
      data[12] = state;
      const verdict = await check(snap, { kind: 'identity', account: { ...account, data } });
      if (state === 3 || state === 4 || state === 5) {
        // PENDING_PROOF, ACTIVE and REVOKED all hold a key, a digest and a precomputation
        expect(verdict, String(state)).toBe('accepted');
      } else {
        expect(verdict, String(state)).toBe('decoder');
      }
    }
  });

  it('key and stage: bytes past the uploaded or staged prefix are rejected', async () => {
    const key = snapshots.find((s) => s.step === 'upload-key-1');
    const stage = snapshots.find((s) => s.step === 'proof-fragment-2');
    if (key?.accounts.key?.exists !== true || stage?.accounts.stage?.exists !== true) {
      throw new Error('missing');
    }
    const k = rawAccount(key.accounts.key);
    for (const offset of [128 + 976, 128 + 1500, 2079]) {
      expect(await check(key, { kind: 'key', account: flip(k, offset, 0) })).toBe('decoder');
    }
    const s = rawAccount(stage.accounts.stage);
    for (const offset of [118 + 1886, 118 + 3000, 3426]) {
      expect(await check(stage, { kind: 'stage', account: flip(s, offset, 0) })).toBe('decoder');
    }
  });

  it('precomputation key copy and key prefix are bound by validation', async () => {
    const snap = snapshots.find((s) => s.step === 'precompute-t3');
    if (snap?.accounts.precompute?.exists !== true || snap.accounts.key?.exists !== true) {
      throw new Error('missing');
    }
    const p = rawAccount(snap.accounts.precompute);
    for (const offset of [256, 1000, 2207]) {
      expect(await check(snap, { kind: 'precompute', account: flip(p, offset, 3) })).toBe(
        'validation',
      );
    }
    const k = rawAccount(snap.accounts.key);
    expect(await check(snap, { kind: 'key', account: flip(k, 500, 3) })).toBe('validation');
  });
});
