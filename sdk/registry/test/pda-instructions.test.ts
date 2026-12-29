/** S4 (PDA parity) and S5 (instruction parity) against vectors from the M5.5 Python reference. */
import { address, type Address, type Instruction } from '@solana/kit';
import { describe, expect, it } from 'vitest';

import { fromHex, toHex } from '../src/bytes.js';
import { InstructionTag } from '../src/constants.js';
import {
  activateInstruction,
  beginInstruction,
  cancelInstruction,
  closeRevokedInstruction,
  closeStageInstruction,
  createCounterInstruction,
  createStageInstruction,
  incrementInstruction,
  precomputeDeriveInstruction,
  precomputeFinalizeInstruction,
  precomputeGrowInstruction,
  precomputeInitInstruction,
  revokeInstruction,
  setComputeUnitLimitInstruction,
  signatureFragmentInstruction,
  signatureFragmentInstructions,
  uploadKeyInstruction,
} from '../src/instructions.js';
import {
  findCounterAddress,
  findIdentityAddress,
  findKeyAddress,
  findPrecomputeAddress,
  findStageAddress,
  keyDigest,
} from '../src/pda.js';
import { fixture } from './helpers/common.js';

interface PdaVector {
  kind: 'identity' | 'key' | 'stage' | 'counter' | 'precompute';
  programId: string;
  inputs: Record<string, string>;
  address: string;
  bump: number;
}

const pdas = fixture('pda-vectors.json') as { vectors: PdaVector[] };

function a(value: string | undefined): Address {
  if (value === undefined) {
    throw new Error('missing input');
  }
  return address(value);
}

async function derive(v: PdaVector): Promise<readonly [Address, number]> {
  const program = address(v.programId);
  const i = v.inputs;
  switch (v.kind) {
    case 'identity':
      return findIdentityAddress(program, a(i['owner']));
    case 'key':
      return findKeyAddress(program, a(i['identity']), BigInt(i['generation'] ?? 'x'));
    case 'stage':
      return findStageAddress(program, a(i['identity']), a(i['payer']));
    case 'counter':
      return findCounterAddress(program, a(i['identity']));
    case 'precompute':
      return findPrecomputeAddress(
        program,
        a(i['identity']),
        a(i['key']),
        fromHex(i['digest'] ?? ''),
      );
  }
}

describe('PDA parity with the Python oracle (solders)', () => {
  it('has at least 250 vectors covering every account kind', () => {
    expect(pdas.vectors.length).toBeGreaterThanOrEqual(250);
    for (const kind of ['identity', 'key', 'stage', 'counter', 'precompute']) {
      expect(pdas.vectors.filter((v) => v.kind === kind).length).toBeGreaterThanOrEqual(50);
    }
  });

  it('derives every vector to the same address and canonical bump', async () => {
    let matched = 0;
    for (const v of pdas.vectors) {
      const [derived, bump] = await derive(v);
      expect(derived, `${v.kind} ${JSON.stringify(v.inputs)}`).toBe(v.address);
      expect(bump).toBe(v.bump);
      matched += 1;
    }
    expect(matched).toBe(pdas.vectors.length);
  });

  it('computes the domain-separated key digest like Python', async () => {
    const interop = fixture('interop-vectors.json') as {
      vectors: { publicKey: string; keyDigest: string }[];
    };
    for (const v of interop.vectors) {
      expect(toHex(await keyDigest(fromHex(v.publicKey)))).toBe(v.keyDigest);
    }
    await expect(keyDigest(new Uint8Array(1951))).rejects.toThrow(RangeError);
  });
});

interface InstructionVector {
  name: string;
  programId: string;
  data: string;
  accounts: { address: string; role: number }[];
  inputs: Record<string, string | number>;
}

const instructions = fixture('instruction-vectors.json') as { vectors: InstructionVector[] };

function build(v: InstructionVector): Instruction {
  const i = v.inputs;
  const s = (key: string): Address => address(String(i[key]));
  const programId = s('programId');
  const managedOf = () => ({
    programId,
    owner: s('owner'),
    identity: s('identity'),
    key: s('key'),
    precompute: s('precompute'),
  });
  const opOf = () => ({
    programId,
    identity: s('identity'),
    key: s('key'),
    precompute: s('precompute'),
    stage: s('stage'),
  });
  const name = v.name;
  if (name === 'begin') {
    return beginInstruction({
      programId,
      payer: s('payer'),
      owner: s('owner'),
      identity: s('identity'),
      key: s('key'),
    });
  }
  if (name === 'create-stage') {
    return createStageInstruction({
      programId,
      payer: s('payer'),
      identity: s('identity'),
      stage: s('stage'),
    });
  }
  if (name.startsWith('upload-key')) {
    return uploadKeyInstruction({
      programId,
      owner: s('owner'),
      identity: s('identity'),
      key: s('key'),
      offset: Number(i['offset']) as 0 | 976,
      chunk: fromHex(String(i['chunk'])),
    });
  }
  if (name === 'precompute-init') {
    return precomputeInitInstruction({ ...managedOf(), payer: s('payer') });
  }
  if (name === 'precompute-grow') {
    return precomputeGrowInstruction(managedOf());
  }
  if (name.startsWith('precompute-derive')) {
    return precomputeDeriveInstruction({
      ...managedOf(),
      start: Number(i['start']),
      count: Number(i['count']),
    });
  }
  if (name === 'precompute-finalize') {
    return precomputeFinalizeInstruction(managedOf());
  }
  if (name.startsWith('fragment')) {
    return signatureFragmentInstruction({
      programId,
      payer: s('payer'),
      identity: s('identity'),
      stage: s('stage'),
      nonce: BigInt(i['nonce'] ?? 0),
      expirySlot: BigInt(i['expirySlot'] ?? 0),
      signature: fromHex(String(i['signature'])),
      offset: Number(i['offset']),
    });
  }
  if (name === 'activate') {
    return activateInstruction({ ...opOf(), owner: s('owner') });
  }
  if (name === 'create-counter') {
    return createCounterInstruction({
      programId,
      payer: s('payer'),
      identity: s('identity'),
      counter: s('counter'),
    });
  }
  if (name === 'increment') {
    return incrementInstruction({ ...opOf(), submitter: s('submitter'), counter: s('counter') });
  }
  if (name === 'revoke') {
    return revokeInstruction({ ...opOf(), submitter: s('submitter') });
  }
  if (name === 'close-revoked') {
    return closeRevokedInstruction(managedOf());
  }
  if (name === 'close-stage') {
    return closeStageInstruction({ programId, payer: s('payer'), stage: s('stage') });
  }
  if (name === 'cancel') {
    return cancelInstruction(managedOf());
  }
  if (name === 'cancel-before-precompute') {
    return cancelInstruction({
      programId,
      owner: s('owner'),
      identity: s('identity'),
      key: s('key'),
    });
  }
  throw new Error(`no builder for ${name}`);
}

describe('instruction parity with the Python builders', () => {
  it('covers every implemented instruction tag and all four fragments', () => {
    const tags = new Set(instructions.vectors.map((v) => fromHex(v.data)[0]));
    for (const [name, tag] of Object.entries(InstructionTag)) {
      if (name === 'Rotate' || name === 'Recover') {
        continue; // explicitly unsupported by the program; no builder exists
      }
      expect(tags.has(tag), name).toBe(true);
    }
    expect(instructions.vectors.filter((v) => v.name.startsWith('fragment')).length).toBe(4);
  });

  for (const v of instructions.vectors) {
    it(`${v.name}: data, program and account metas are identical`, () => {
      const ix = build(v);
      expect(ix.programAddress).toBe(v.programId);
      expect(toHex(Uint8Array.from(ix.data ?? []))).toBe(v.data);
      expect(ix.accounts?.map((m) => ({ address: m.address, role: m.role }))).toEqual(v.accounts);
    });
  }

  it('splits a signature into fragments of 943, 943, 943 and 480 bytes', () => {
    const signature = new Uint8Array(3309).map((_, i) => i % 251);
    const ixs = signatureFragmentInstructions({
      programId: address('8qbHbw2BbbTHBW1sbeqakYXVKRQM8Ne7pLK7m6CVfeR'),
      payer: address('8qbHbw2BbbTHBW1sbeqakYXVKRQM8Ne7pLK7m6CVfeR'),
      identity: address('8qbHbw2BbbTHBW1sbeqakYXVKRQM8Ne7pLK7m6CVfeR'),
      stage: address('8qbHbw2BbbTHBW1sbeqakYXVKRQM8Ne7pLK7m6CVfeR'),
      nonce: 3n,
      expirySlot: 9n,
      signature,
    });
    expect(ixs.map((ix) => (ix.data?.length ?? 0) - 19)).toEqual([943, 943, 943, 480]);
    expect(ixs.map((ix) => ix.data?.[0])).toEqual([0, 0, 0, 1]);
  });

  it('rejects malformed builder input', () => {
    const p = address('8qbHbw2BbbTHBW1sbeqakYXVKRQM8Ne7pLK7m6CVfeR');
    const m = { programId: p, owner: p, identity: p, key: p, precompute: p };
    expect(() => precomputeDeriveInstruction({ ...m, start: 0, count: 17 })).toThrow(RangeError);
    expect(() => precomputeDeriveInstruction({ ...m, start: 30, count: 8 })).toThrow(RangeError);
    expect(() => precomputeDeriveInstruction({ ...m, start: 0, count: 0 })).toThrow(RangeError);
    expect(() =>
      uploadKeyInstruction({ ...m, offset: 1 as 0, chunk: new Uint8Array(976) }),
    ).toThrow(RangeError);
    expect(() => uploadKeyInstruction({ ...m, offset: 0, chunk: new Uint8Array(975) })).toThrow(
      RangeError,
    );
    expect(() =>
      signatureFragmentInstruction({
        programId: p,
        payer: p,
        identity: p,
        stage: p,
        nonce: 0n,
        expirySlot: 0n,
        signature: new Uint8Array(3308),
        offset: 0,
      }),
    ).toThrow(RangeError);
    expect(() => setComputeUnitLimitInstruction(1_400_001)).toThrow(RangeError);
    expect(toHex(Uint8Array.from(setComputeUnitLimitInstruction(1_400_000).data ?? []))).toBe(
      '02c05c1500',
    );
  });
});
