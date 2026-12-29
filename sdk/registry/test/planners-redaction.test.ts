/** Planners (amendment 3, enrollment schedule) and sensitive-log redaction. */
import { inspect } from 'node:util';

import { address } from '@solana/kit';
import { describe, expect, it } from 'vitest';

import { backendAuthorizer } from '../src/authorizer.js';
import { nextEnrollmentStep, planPrecomputeStep } from '../src/enrollment.js';
import { RegistryError } from '../src/errors.js';
import type { PrecomputeHeader, StageAccount } from '../src/layouts.js';
import { redactLogs, redactText } from '../src/redact.js';
import { planStaging } from '../src/staging.js';

const A = address('8qbHbw2BbbTHBW1sbeqakYXVKRQM8Ne7pLK7m6CVfeR');
const signature = new Uint8Array(3309).map((_, i) => (i * 7 + 3) % 256);

function stage(used: number, patch: Partial<StageAccount> = {}): StageAccount {
  return {
    address: A,
    payer: A,
    identity: A,
    nonce: 5n,
    expirySlot: 900n,
    used,
    complete: used === 3309,
    bump: 255,
    stagedPrefix: signature.slice(0, used),
    lamports: 1n,
    ...patch,
  };
}

const intent = { nonce: 5n, expirySlot: 900n, signature };

describe('resumable staging (amendment 3)', () => {
  it('creates a missing stage and starts a fresh one at offset 0', () => {
    expect(planStaging(null, intent, 100n)).toMatchObject({
      decision: 'create-stage',
      resumeOffset: 0,
      fragments: [0, 943, 1886, 2829],
    });
    expect(planStaging(stage(0), intent, 100n)).toMatchObject({
      decision: 'fresh',
      resumeOffset: 0,
    });
  });

  it('resumes only a matching prefix with the same nonce and expiry', () => {
    for (const used of [943, 1886, 2829]) {
      expect(planStaging(stage(used), intent, 100n)).toMatchObject({
        decision: 'resume',
        resumeOffset: used,
      });
    }
    expect(planStaging(stage(3309), intent, 100n)).toMatchObject({
      decision: 'complete',
      fragments: [],
    });
  });

  it('restarts at 0 when one byte of the prefix differs (never appends to an old prefix)', () => {
    for (const used of [943, 1886, 2829, 3309]) {
      const prefix = signature.slice(0, used);
      prefix[used - 1] = (prefix[used - 1] ?? 0) ^ 1;
      expect(planStaging(stage(used, { stagedPrefix: prefix }), intent, 100n)).toMatchObject({
        decision: 'restart-prefix-mismatch',
        resumeOffset: 0,
        fragments: [0, 943, 1886, 2829],
      });
    }
  });

  it('matching nonce and expiry are not sufficient: a new signature restarts', () => {
    const other = new Uint8Array(3309).fill(9);
    expect(planStaging(stage(1886), { ...intent, signature: other }, 100n).decision).toBe(
      'restart-prefix-mismatch',
    );
  });

  it('restarts on a different nonce or expiry, or an expired stage', () => {
    expect(planStaging(stage(943, { nonce: 4n }), intent, 100n).decision).toBe(
      'restart-nonce-or-expiry',
    );
    expect(planStaging(stage(943, { expirySlot: 901n }), intent, 100n).decision).toBe(
      'restart-nonce-or-expiry',
    );
    expect(planStaging(stage(943), intent, 901n).decision).toBe('restart-expired');
  });
});

function header(
  state: PrecomputeHeader['state'],
  length: number,
  cursor: number,
): PrecomputeHeader {
  return {
    address: A,
    state,
    bump: 1,
    cursor,
    length,
    programId: A,
    authority: A,
    keyAccount: A,
    keyDigest: new Uint8Array(32),
    recipient: A,
    initSlot: 0n,
    committed: state === 'finalized',
    keyCopy: new Uint8Array(1952),
    lamports: 1n,
  };
}

describe('precomputation schedule', () => {
  it('reproduces the M5.5 schedule and resumes from every state', () => {
    expect(planPrecomputeStep(null)).toEqual({
      init: true,
      grows: 3,
      derive: { start: 0, count: 7 },
      finalize: false,
      needsPayer: true,
    });
    expect(planPrecomputeStep(header('initializing', 10240, 0))).toMatchObject({
      init: false,
      grows: 3,
      derive: { start: 0, count: 7 },
    });
    expect(planPrecomputeStep(header('initializing', 20480, 0))).toMatchObject({ grows: 2 });
    expect(planPrecomputeStep(header('initializing', 30720, 0))).toMatchObject({ grows: 1 });
    expect(planPrecomputeStep(header('deriving', 39136, 0))).toMatchObject({
      grows: 0,
      derive: { start: 0, count: 7 },
    });
    expect(planPrecomputeStep(header('deriving', 39136, 3))).toMatchObject({
      derive: { start: 3, count: 4 },
    });
    expect(planPrecomputeStep(header('deriving', 39136, 7))).toMatchObject({
      derive: { start: 7, count: 15 },
      finalize: false,
    });
    expect(planPrecomputeStep(header('deriving', 39136, 22))).toMatchObject({
      derive: { start: 22, count: 15 },
      finalize: true,
    });
    expect(planPrecomputeStep(header('deriving', 39136, 37))).toMatchObject({
      derive: null,
      finalize: true,
      needsPayer: false,
    });
    expect(planPrecomputeStep(header('finalized', 39136, 37))).toBeNull();
  });

  it('starts with begin when there is no identity', () => {
    expect(nextEnrollmentStep({ identity: null, key: null, precompute: null })).toBe('begin');
  });
});

const PEM_MARK = '-'.repeat(5);
const PEM_KIND = ['PRIVATE', 'KEY'].join(' ');
const PHRASE = 'bravo charlie delta foxtrot hotel juliet kilo lima oscar papa quebec romeo';
const KEYPAIR_ARRAY = `[${Array.from({ length: 64 }, (_, i) => String((i * 37) % 256)).join(',')}]`;
const SECRET_BASE58 = '4'.repeat(88);
const CLI_OUTPUT = [
  '==================================================================================',
  "Recover the intermediate account's ephemeral keypair file with",
  '`solana-keygen recover` and the following 12-word seed phrase:',
  '==================================================================================',
  PHRASE,
  '==================================================================================',
].join('\n');

describe('redaction of external text', () => {
  it('removes recovery phrases, keypair arrays, long base58/hex/base64 and PEM keys', () => {
    const text = [
      CLI_OUTPUT,
      `keypair ${KEYPAIR_ARRAY}`,
      `secret ${SECRET_BASE58}`,
      `seed ${'ab'.repeat(32)}`,
      `wire ${'QUJD'.repeat(40)}`,
      // Built at run time so that repository secret scanners do not flag a fixture (no key material).
      `${PEM_MARK}BEGIN ${PEM_KIND}${PEM_MARK}\nMC4CAQAwBQYDK2VwBCIEIA==\n${PEM_MARK}END ${PEM_KIND}${PEM_MARK}`,
      'mnemonic: alpha bravo charlie',
    ].join('\n');
    const redacted = redactText(text);
    for (const secret of [
      PHRASE,
      'bravo charlie',
      KEYPAIR_ARRAY,
      SECRET_BASE58,
      'ab'.repeat(32),
      'QUJD'.repeat(40),
      'MC4CAQAw',
      'alpha bravo',
    ]) {
      expect(redacted).not.toContain(secret);
    }
    expect(redactText(redacted)).toBe(redacted);
  });

  it('keeps ordinary program logs readable', () => {
    const lines = [
      'Program 8qbHbw2BbbTHBW1sbeqakYXVKRQM8Ne7pLK7m6CVfeR consumed 910430 of 1400000 compute units',
      'Program log: Instruction: Increment',
    ];
    expect(redactLogs(lines)).toEqual(lines);
  });

  it('bounds the number and length of log lines', () => {
    const logs = redactLogs(
      Array.from({ length: 100 }, (_, i) => `line ${String(i)} ${'x'.repeat(2000)}`),
    );
    expect(logs.length).toBe(65);
    expect(logs.every((line) => line.length < 600)).toBe(true);
  });

  it('RegistryError redacts logs and details at construction', () => {
    const error = new RegistryError('SIMULATION_FAILED', 'step failed', {
      logs: [CLI_OUTPUT],
      detail: `boom ${KEYPAIR_ARRAY}`,
    });
    const serialized = JSON.stringify(error) + inspect(error) + String(error.stack);
    expect(serialized).not.toContain('bravo charlie');
    expect(serialized).not.toContain(KEYPAIR_ARRAY);
  });

  it('the authorizer never exposes its private-key handle', async () => {
    const handle = {
      algorithm: 'ML-DSA-65' as const,
      isDestroyed: false,
      destroy: () => undefined,
      secretMarker: 'PRIVATE-HANDLE-MARKER',
    };
    const scheme = {
      algorithm: 'ML-DSA-65' as const,
      generateKeyPair: () => Promise.reject(new Error('unused')),
      sign: (key: unknown) => {
        expect(key).toBe(handle);
        return Promise.resolve(new Uint8Array(3309));
      },
      verify: () => Promise.resolve(),
    };
    const authorizer = backendAuthorizer(scheme, {
      publicKey: { algorithm: 'ML-DSA-65', bytes: new Uint8Array(1952).fill(1) },
      privateKey: handle,
    });
    const views = [
      JSON.stringify(authorizer),
      inspect(authorizer, { showHidden: true, depth: 5 }),
      Object.keys(authorizer).join(','),
      Object.prototype.toString.call(authorizer),
    ];
    for (const view of views) {
      expect(view).not.toContain('PRIVATE-HANDLE-MARKER');
      expect(view).not.toContain('privateKey');
    }
    expect(Object.getOwnPropertyNames(authorizer).sort()).toEqual(['publicKey', 'sign', 'toJSON']);
    const copy = authorizer.publicKey;
    copy[0] = 99;
    expect(authorizer.publicKey[0]).toBe(1);
    await expect(authorizer.sign(new Uint8Array(161))).rejects.toMatchObject({
      code: 'AUTHORIZER_REFUSED',
    });
    await expect(authorizer.sign(new Uint8Array(162))).rejects.toMatchObject({
      code: 'AUTHORIZER_REFUSED',
    });
  });
});
