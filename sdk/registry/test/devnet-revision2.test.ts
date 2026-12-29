// M5.6 P5 Rev2 regression tests for the independent-review findings F15–F17 (offline: no
// network, no cluster). Each `reproduces …` test is the reviewer's reproduction, which revision 1
// fails. Fixtures are the committed revision-1 rehearsal files (public data only).
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

import { describe, expect, it } from 'vitest';

import { approvalPhrase, DEVNET_BINARY_BYTES, LOADER_V3, profileFor } from '../devnet/common.ts';
import {
  checkDeploymentTransactions,
  decodeLoaderInstruction,
  LABELS,
  type DecodedInstruction,
  type DeploymentTx,
} from '../devnet/deploy-instructions.ts';
import { WRITE_CHUNK_BYTES } from '../devnet/estimate.ts';
import {
  assertOutputAbsent,
  signatureSetSha256,
  writeEvidenceExclusive,
} from '../devnet/evidence-io.ts';
import {
  assessEvidence,
  bindingFor,
  checkVerificationBinding,
  MIN_DEPLOYMENT_TRANSACTIONS,
  MIN_WRITE_TRANSACTIONS,
} from '../devnet/evidence-rules.ts';
import { renderReport } from '../devnet/report-devnet.ts';

const REPO = resolve(import.meta.dirname, '../../..');
const REG = resolve(import.meta.dirname, '..');
const RESULTS = join(REPO, 'experiments/sbf/registry-v3/results/p5-rev1/rehearsal');
const file = (name: string) => join(RESULTS, name);
const json = (name: string): Record<string, unknown> =>
  JSON.parse(readFileSync(file(name), 'utf8')) as Record<string, unknown>;
const sha = (bytes: Uint8Array | string) => createHash('sha256').update(bytes).digest('hex');
const clone = <T>(v: T): T => structuredClone(v);
type Rec = Record<string, unknown>;
const txsOf = (d: Rec): Rec[] => d['transactions'] as Rec[];
function nth<T>(list: readonly T[], i: number): T {
  const v = list[i];
  if (v === undefined) {
    throw new Error(`no element ${String(i)}`);
  }
  return v;
}

const NATIVE = 'evidence-devnet-elf-native.json';
const DEPLOY = 'deploy-A/deploy-evidence.json';

// ======================================================================================== F15

describe('F15 deployment evidence completeness', () => {
  it('derives the minimum from the pinned binary and WRITE_CHUNK_BYTES (107)', () => {
    expect(MIN_WRITE_TRANSACTIONS).toBe(Math.ceil(DEVNET_BINARY_BYTES / WRITE_CHUNK_BYTES));
    expect(MIN_WRITE_TRANSACTIONS).toBe(105);
    expect(MIN_DEPLOYMENT_TRANSACTIONS).toBe(107);
  });
  it('accepts the complete rehearsal deployment', () => {
    expect(assessEvidence(json(NATIVE), json(DEPLOY)).problems).toEqual([]);
  });
  it('reproduces F15: one deploy transaction with minimumTransactions 1 is rejected', () => {
    const d = clone(json(DEPLOY));
    d['transactions'] = txsOf(d).slice(-1);
    d['minimumTransactions'] = 1;
    const problems = assessEvidence(json(NATIVE), d).problems.join('; ');
    expect(problems).toMatch(/deployment transactions incomplete: 1, at least 107/);
    expect(problems).toMatch(/declared minimum differs/);
    expect(problems).toMatch(/must start with its single buffer creation/);
    expect(problems).toMatch(/0 Write transactions, at least 105/);
  });
  it.each([
    [
      'a declared minimum below the derived one',
      (d: Rec) => (d['minimumTransactions'] = 50),
      /declared minimum/,
    ],
    ['another ELF size', (d: Rec) => (d['elfBytes'] = 1_000), /ELF size/],
    ['a missing buffer address', (d: Rec) => delete d['buffer'], /buffer address missing/],
    [
      'missing Writes',
      (d: Rec) => (d['transactions'] = [...txsOf(d).slice(0, 50), ...txsOf(d).slice(-1)]),
      /Write transactions, at least 105/,
    ],
    [
      'a missing buffer creation',
      (d: Rec) => (d['transactions'] = txsOf(d).slice(1)),
      /single buffer creation/,
    ],
    [
      'a deploy that is not last',
      (d: Rec) => (d['transactions'] = [...txsOf(d).slice(-1), ...txsOf(d).slice(0, -1)]),
      /single deploy transaction|single buffer creation/,
    ],
    [
      'two deploys',
      (d: Rec) => (nth(txsOf(d), 5)['label'] = LABELS.deploy),
      /single deploy transaction/,
    ],
    ['an unknown label', (d: Rec) => (nth(txsOf(d), 5)['label'] = 'transfer'), /unknown label/],
    ['another step', (d: Rec) => (nth(txsOf(d), 5)['step'] = 'D3 enrollment'), /another step/],
    ['slots out of order', (d: Rec) => (nth(txsOf(d), 5)['slot'] = '1'), /slot order/],
  ])('rejects %s', (_n, mutate, reason) => {
    const d = clone(json(DEPLOY));
    mutate(d);
    expect(assessEvidence(json(NATIVE), d).problems.join('; ')).toMatch(reason);
  });

  // Decoded-instruction rules (the on-chain side of D8 and of deploy-record.ts).
  const BIN = Uint8Array.from({ length: 2_000 }, (_, i) => (i * 7 + 3) % 256);
  const BUFFER = 'Vote111111111111111111111111111111111111111';
  const PROGRAM = '9j38hY6g8iQALtuTMRQEvjv6UA1iXJxKxPMpycj6SkZh';
  const PDATA = 'SysvarRent111111111111111111111111111111111';
  const AUTH = 'FK4VTzqLAKa3hx7X8upWdgTycxbThuZBKpqUTRFgYTPS';
  const u32 = (v: number) => {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, v, true);
    return b;
  };
  const u64 = (v: bigint) => {
    const b = new Uint8Array(8);
    new DataView(b.buffer).setBigUint64(0, v, true);
    return b;
  };
  const cat = (...parts: Uint8Array[]) => Uint8Array.from(parts.flatMap((p) => [...p]));
  const init = (buffer = BUFFER): DecodedInstruction => ({
    programId: LOADER_V3,
    accounts: [buffer, AUTH],
    data: u32(0),
  });
  const write = (offset: number, bytes: Uint8Array, buffer = BUFFER): DecodedInstruction => ({
    programId: LOADER_V3,
    accounts: [buffer, AUTH],
    data: cat(u32(1), u32(offset), u64(BigInt(bytes.length)), bytes),
  });
  const deploy = (program = PROGRAM, max = BigInt(BIN.length)): DecodedInstruction => ({
    programId: LOADER_V3,
    accounts: ['payer', PDATA, program, BUFFER, 'rent', 'clock', 'system', AUTH],
    data: cat(u32(2), u64(max)),
  });
  const system: DecodedInstruction = {
    programId: '11111111111111111111111111111111',
    accounts: [],
    data: u32(0),
  };
  const chunks = () => {
    const out: DeploymentTx[] = [];
    for (let o = 0; o < BIN.length; o += WRITE_CHUNK_BYTES) {
      out.push({
        signature: `w${String(o)}`,
        label: LABELS.write,
        instructions: [write(o, BIN.subarray(o, o + WRITE_CHUNK_BYTES))],
      });
    }
    return out;
  };
  const complete = (): DeploymentTx[] => [
    { signature: 'create', label: LABELS.create, instructions: [system, init()] },
    ...chunks(),
    { signature: 'deploy', label: LABELS.deploy, instructions: [deploy()] },
  ];
  const expectation = { programId: PROGRAM, buffer: BUFFER, programData: PDATA, binary: BIN };

  it('decodes loader-v3 InitializeBuffer, Write and DeployWithMaxDataLen', () => {
    expect(decodeLoaderInstruction(init())).toMatchObject({
      kind: 'initialize-buffer',
      buffer: BUFFER,
    });
    expect(decodeLoaderInstruction(write(916, BIN.subarray(916, 1832)))).toMatchObject({
      kind: 'write',
      offset: 916,
    });
    expect(decodeLoaderInstruction(deploy())).toMatchObject({
      kind: 'deploy',
      program: PROGRAM,
      maxDataLen: 2000n,
    });
    expect(decodeLoaderInstruction(system)).toBeNull();
  });
  it('accepts one complete deployment of the binary', () => {
    expect(checkDeploymentTransactions(complete(), expectation)).toEqual([]);
  });
  it.each([
    ['an uncovered chunk', (t: DeploymentTx[]) => t.splice(2, 1), /bytes of the binary unwritten/],
    [
      'bytes that differ from the binary',
      (t: DeploymentTx[]) =>
        (t[1] = { ...nth(t, 1), instructions: [write(0, new Uint8Array(916))] }),
      /differ from the pinned binary/,
    ],
    [
      'a Write to another buffer',
      (t: DeploymentTx[]) =>
        (t[1] = { ...nth(t, 1), instructions: [write(0, BIN.subarray(0, 916), PDATA)] }),
      /another buffer/,
    ],
    [
      'a deploy of another program',
      (t: DeploymentTx[]) =>
        (t[t.length - 1] = {
          signature: 'deploy',
          label: LABELS.deploy,
          instructions: [deploy(AUTH)],
        }),
      /another program/,
    ],
    [
      'a wrong maximum length',
      (t: DeploymentTx[]) =>
        (t[t.length - 1] = {
          signature: 'deploy',
          label: LABELS.deploy,
          instructions: [deploy(PROGRAM, 10_000n)],
        }),
      /maximum data length/,
    ],
    [
      'a mislabelled transaction',
      (t: DeploymentTx[]) => (t[1] = { ...nth(t, 1), label: LABELS.deploy }),
      /recorded as/,
    ],
    ['a missing buffer creation', (t: DeploymentTx[]) => t.shift(), /0 buffer creations/],
    ['a missing deploy', (t: DeploymentTx[]) => t.pop(), /0 deploy instructions/],
    [
      'a transaction that is not part of a deployment',
      (t: DeploymentTx[]) =>
        t.splice(1, 0, { signature: 'x', label: LABELS.write, instructions: [system] }),
      /not a buffer creation/,
    ],
  ])('rejects %s', (_n, mutate, reason) => {
    const t = complete();
    mutate(t);
    expect(checkDeploymentTransactions(t, expectation).join('; ')).toMatch(reason);
  });
  it('rejects an empty deployment', () => {
    expect(checkDeploymentTransactions([], expectation)).toEqual(['no deployment transactions']);
  });
});

// ======================================================================================== F16

describe('F16 D8 verification bound to the exact evidence', () => {
  const digests = {
    evidence: sha(readFileSync(file(NATIVE))),
    deploy: sha(readFileSync(file(DEPLOY))),
  };
  const record = (over: Rec = {}, bindingOver: Rec = {}) => {
    const evidence = json(NATIVE);
    const binding = bindingFor(evidence, json(DEPLOY), digests);
    return {
      tool: 'solqrypt-devnet-verify-evidence',
      version: 3,
      binding: { ...binding, ...bindingOver },
      verified: 154,
      mismatches: [],
      pass: true,
      ...over,
    };
  };

  it('binds the record to the SHA-256 of both files and to what they say', () => {
    const b = bindingFor(json(NATIVE), json(DEPLOY), digests);
    expect(b).toMatchObject({
      evidenceSha256: digests.evidence,
      deploySha256: digests.deploy,
      mode: 'rehearsal-devnet-elf',
      topology: 'single-program',
      scenarioTransactions: 47,
      deploymentTransactions: 107,
    });
    const sigs = [...txsOf(json(NATIVE)), ...txsOf(json(DEPLOY))].map((t) =>
      String(t['signature']),
    );
    expect(b?.signatureSetSha256).toBe(signatureSetSha256(sigs));
  });
  it('accepts a matching passed record and states the binding in the report', () => {
    expect(checkVerificationBinding(record(), json(NATIVE), json(DEPLOY), digests)).toEqual([]);
    const md = renderReport(json(NATIVE) as never, json(DEPLOY) as never, record(), digests);
    expect(md).toContain(`bound to evidence SHA-256 \`${digests.evidence}\``);
  });
  it('reproduces F16: the native evidence with verification-localnet.json from another program is refused', () => {
    const other = json('verification-localnet.json');
    expect(
      checkVerificationBinding(other, json(NATIVE), json(DEPLOY), digests).length,
    ).toBeGreaterThan(0);
    expect(() =>
      renderReport(json(NATIVE) as never, json(DEPLOY) as never, other as never, digests),
    ).toThrow(/mismatched verification record/);
    // The same record upgraded to the version 3 format but describing the localnet run.
    const localDigests = {
      evidence: sha(readFileSync(file('evidence-localnet.json'))),
      deploy: digests.deploy,
    };
    const forged = {
      ...record(),
      binding: bindingFor(json('evidence-localnet.json'), json(DEPLOY), localDigests),
    };
    expect(
      checkVerificationBinding(forged, json(NATIVE), json(DEPLOY), digests).join('; '),
    ).toMatch(/evidenceSha256.*mode|mode.*evidenceSha256|evidenceSha256/);
  });
  it.each([
    ['another evidence file', {}, { evidenceSha256: '0'.repeat(64) }, /evidenceSha256/],
    ['another deployment file', {}, { deploySha256: '1'.repeat(64) }, /deploySha256/],
    ['another mode', {}, { mode: 'devnet' }, /mode/],
    [
      'another genesis',
      {},
      { genesisHash: 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG' },
      /genesisHash/,
    ],
    ['another topology', {}, { topology: 'two-program-rehearsal' }, /topology/],
    [
      'another program',
      {},
      { programId: 'FK4VTzqLAKa3hx7X8upWdgTycxbThuZBKpqUTRFgYTPS' },
      /programId/,
    ],
    [
      'another deployed program',
      {},
      { deployProgramId: 'FK4VTzqLAKa3hx7X8upWdgTycxbThuZBKpqUTRFgYTPS' },
      /deployProgramId/,
    ],
    ['another binary', {}, { programSha256: '2'.repeat(64) }, /programSha256/],
    ['another deployed binary', {}, { deployedSha256: '3'.repeat(64) }, /deployedSha256/],
    ['another signature set', {}, { signatureSetSha256: '4'.repeat(64) }, /signatureSetSha256/],
    ['other counts', {}, { scenarioTransactions: 46 }, /scenarioTransactions/],
    ['a failed outcome', { pass: false }, {}, /complete pass/],
    ['reported mismatches', { mismatches: [{ reason: 'x' }] }, {}, /complete pass/],
    ['a partial verification', { verified: 47 }, {}, /complete pass/],
    ['an older record format', { version: 2 }, {}, /version 3/],
  ])('rejects a record for %s', (_n, over, bindingOver, reason) => {
    const problems = checkVerificationBinding(
      record(over, bindingOver),
      json(NATIVE),
      json(DEPLOY),
      digests,
    );
    expect(problems.join('; ')).toMatch(reason);
  });
  it('a verification record without the file digests is refused', () => {
    expect(() =>
      renderReport(json(NATIVE) as never, json(DEPLOY) as never, record() as never),
    ).toThrow(/digests/);
  });
});

// ======================================================================================== F17

describe('F17 existing evidence is preserved', () => {
  const dir = mkdtempSync(join(tmpdir(), 'sq-rev2-'));
  const existing = join(dir, 'existing.json');
  writeFileSync(existing, '{"original":true}\n');
  const original = readFileSync(existing);

  it('reproduces F17: exclusive creation refuses an existing file and leaves it intact', () => {
    expect(() => {
      writeEvidenceExclusive(existing, { replaced: true });
    }).toThrow(/existing evidence is preserved/);
    expect(readFileSync(existing)).toEqual(original);
    expect(() => {
      assertOutputAbsent(existing);
    }).toThrow(/exists/);
  });
  it('refuses a dangling link and a directory as output', () => {
    const link = join(dir, 'link.json');
    symlinkSync(join(dir, 'nowhere.json'), link);
    expect(() => {
      writeEvidenceExclusive(link, {});
    }).toThrow(/exists/);
    expect(() => {
      assertOutputAbsent(dir);
    }).toThrow(/exists/);
  });
  it('creates a new file once', () => {
    const fresh = join(dir, 'fresh.json');
    writeEvidenceExclusive(fresh, { n: 1n });
    expect(JSON.parse(readFileSync(fresh, 'utf8'))).toEqual({ n: '1' });
    expect(() => {
      writeEvidenceExclusive(fresh, { n: 2n });
    }).toThrow();
  });
  it('no Devnet tool writes evidence through the overwriting P4 writer', () => {
    for (const f of readdirSync(join(REG, 'devnet')).filter((n) => n.endsWith('.ts'))) {
      const src = readFileSync(join(REG, 'devnet', f), 'utf8');
      expect(src, f).not.toMatch(/\bwriteEvidence\(/);
      expect(src, f).not.toMatch(/writeFileSync\(out\b/);
    }
  });

  const run = (script: string, args: string[]) =>
    spawnSync(process.execPath, [join(REG, 'devnet', script), ...args], {
      encoding: 'utf8',
      timeout: 60_000,
    });
  const url = 'http://127.0.0.1:1';
  const P = '9j38hY6g8iQALtuTMRQEvjv6UA1iXJxKxPMpycj6SkZh';

  it('acceptance refuses an existing output before any network access or transaction', () => {
    const r = run('acceptance-devnet.ts', [
      '--rehearsal-devnet-elf',
      '--url',
      url,
      '--program',
      P,
      '--approve',
      approvalPhrase(`RUN ACCEPTANCE ON ${P}`, profileFor('rehearsal-devnet-elf'), url),
      '--owner-a',
      'a',
      '--relayer',
      'r',
      '--owner-b',
      'b',
      '--out',
      existing,
    ]);
    expect(r.status).toBe(2);
    expect(r.stderr).toMatch(/existing evidence is preserved/);
    expect(r.stderr).not.toMatch(/fetch failed|ECONNREFUSED/);
    expect(readFileSync(existing)).toEqual(original);
  });
  it('verification refuses an existing output before any network access', () => {
    const r = run('verify-evidence.ts', [
      '--url',
      url,
      '--evidence',
      file(NATIVE),
      '--deploy',
      file(DEPLOY),
      '--out',
      existing,
    ]);
    expect(r.status).toBe(2);
    expect(r.stderr).toMatch(/existing evidence is preserved/);
    expect(readFileSync(existing)).toEqual(original);
  });
  it('recovery (deploy-record) refuses an existing output before any network access', () => {
    const r = run('deploy-record.ts', [
      '--url',
      url,
      '--intent',
      file('deploy-A/deploy-intent.json'),
      '--out',
      existing,
    ]);
    expect(r.status).toBe(2);
    expect(r.stderr).toMatch(/existing evidence is preserved/);
    expect(readFileSync(existing)).toEqual(original);
  });
  it('cleans up', () => {
    rmSync(dir, { recursive: true, force: true });
  });
});
