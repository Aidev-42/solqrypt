// M5.6 P5 Rev3 (final operational patch) regression tests (offline: no network, no cluster):
// 1. evidence output readiness (parent directory checked, destination reserved before anything
//    is sent, signatures journaled), 2. runbook preflight filenames, 3. transaction-to-step
//    correspondence against the executed registry instructions. Each `reproduces …` test is the
//    reviewer's reproduction, which revision 2 fails. Fixtures are the committed revision-1
//    rehearsal files (public data only).
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

import { address } from '@solana/kit';
import {
  incrementInstruction,
  ML_DSA_65_SIGNATURE_BYTES,
  revokeInstruction,
  signatureFragmentInstructions,
} from '@solqrypt/registry';
import { describe, expect, it } from 'vitest';

import { approvalPhrase, profileFor } from '../devnet/common.ts';
import {
  assertOutputAbsent,
  reserveEvidence,
  writeEvidenceExclusive,
} from '../devnet/evidence-io.ts';
import { assessEvidence } from '../devnet/evidence-rules.ts';
import { collectSignatures } from '../devnet/recover-signatures.ts';
import { renderReport } from '../devnet/report-devnet.ts';
import { A, fixtureTransactions, scenarioFrom } from './helpers/scenario-fixture.ts';
import {
  checkScenarioSteps,
  registryKind,
  STEP_RULES,
  type ScenarioTx,
} from '../devnet/scenario-instructions.ts';

const REPO = resolve(import.meta.dirname, '../../..');
const REG = resolve(import.meta.dirname, '..');
const RESULTS = join(REPO, 'experiments/sbf/registry-v3/results/p5-rev1/rehearsal');
const file = (name: string) => join(RESULTS, name);
type Rec = Record<string, unknown>;
const json = (name: string): Rec => JSON.parse(readFileSync(file(name), 'utf8')) as Rec;
const NATIVE = 'evidence-devnet-elf-native.json';
const DEPLOY = 'deploy-A/deploy-evidence.json';
const isRoot = process.getuid?.() === 0;

// ============================================================== 1. evidence output readiness

describe('1 evidence output readiness', () => {
  const dir = mkdtempSync(join(tmpdir(), 'sq-rev3-'));
  const plain = join(dir, 'plain-file');
  writeFileSync(plain, '');

  it('reproduces item 1: a path whose parent does not exist is refused by the initial check', () => {
    expect(() => {
      assertOutputAbsent(join(dir, 'missing', 'evidence.json'));
    }).toThrow(/does not exist/);
    expect(() => {
      writeEvidenceExclusive(join(dir, 'missing', 'evidence.json'), {});
    }).toThrow(/does not exist/);
    expect(existsSync(join(dir, 'missing'))).toBe(false);
  });
  it('reproduces item 1: a path under a regular file is refused by the initial check', () => {
    expect(() => {
      assertOutputAbsent(join(plain, 'evidence.json'));
    }).toThrow(/is not a directory/);
    expect(() => {
      reserveEvidence(join(plain, 'evidence.json'), {});
    }).toThrow(/is not a directory/);
    expect(readFileSync(plain, 'utf8')).toBe('');
  });
  it.skipIf(isRoot || process.platform === 'win32')(
    'refuses a parent directory that is not writable',
    () => {
      const ro = mkdtempSync(join(dir, 'ro-'));
      spawnSync('chmod', ['555', ro]);
      expect(() => {
        assertOutputAbsent(join(ro, 'evidence.json'));
      }).toThrow(/not writable/);
    },
  );
  it('refuses an injected parent access denial without creating evidence', () => {
    const target = mkdtempSync(join(dir, 'denied-'));
    const child = join(REG, 'test/helpers/evidence-fault-child.ts');
    try {
      const r = spawnSync(process.execPath, [child, 'output-parent-access-denied', target], {
        encoding: 'utf8',
        timeout: 60_000,
      });
      expect(r.error).toBeUndefined();
      expect(r.status, r.stderr).toBe(0);
      const result = JSON.parse(readFileSync(join(target, 'result.json'), 'utf8')) as Rec;
      expect(result['error']).toBe('INVALID_ARGUMENT');
      expect(result['message']).toMatch(/not writable/);
      expect(result['evidenceExists']).toBe(false);
      expect(result['journalExists']).toBe(false);
    } finally {
      rmSync(target, { recursive: true, force: true });
    }
  });
  it('reserves the destination exclusively with a placeholder that is never valid evidence', () => {
    const path = join(dir, 'reserved.json');
    const r = reserveEvidence(path, { tool: 'solqrypt-devnet-acceptance', version: 2 });
    const placeholder = JSON.parse(readFileSync(path, 'utf8')) as Rec;
    expect(placeholder).toMatchObject({ reserved: true, incomplete: true, version: 2 });
    expect(assessEvidence(placeholder).problems.length).toBeGreaterThan(0);
    expect(() => renderReport(placeholder as never)).toThrow();
    expect(() => reserveEvidence(path, {})).toThrow(/existing evidence is preserved/);
    r.write({ step: 1, n: 7n });
    expect(JSON.parse(readFileSync(path, 'utf8'))).toEqual({ step: 1, n: '7' });
    r.write({ step: 2 });
    expect(JSON.parse(readFileSync(path, 'utf8'))).toEqual({ step: 2 }); // fully replaced
    r.abandon(); // written content is kept
    expect(existsSync(path)).toBe(true);
  });
  it('abandons only its own placeholder', () => {
    const path = join(dir, 'abandoned.json');
    reserveEvidence(path, {}).abandon();
    expect(existsSync(path)).toBe(false);
    const other = join(dir, 'replaced.json');
    const r = reserveEvidence(other, {});
    unlinkSync(other);
    writeFileSync(other, '{"someone":"else"}\n');
    r.abandon(); // a different file now sits at the path: left alone
    expect(readFileSync(other, 'utf8')).toBe('{"someone":"else"}\n');
  });
  it('applies the secret guard to every write of a reservation', () => {
    const path = join(dir, 'guarded.json');
    const r = reserveEvidence(path, {});
    expect(() => {
      r.write({ secretKey: Array.from({ length: 64 }, (_, i) => i) });
    }).toThrow();
    r.close();
  });

  const run = (script: string, args: string[]) =>
    spawnSync(process.execPath, [join(REG, 'devnet', script), ...args], {
      encoding: 'utf8',
      timeout: 60_000,
    });
  const url = 'http://127.0.0.1:1';
  const P = '9j38hY6g8iQALtuTMRQEvjv6UA1iXJxKxPMpycj6SkZh';
  const acceptance = (out: string, env: Record<string, string> = {}) =>
    spawnSync(
      process.execPath,
      [
        join(REG, 'devnet', 'acceptance-devnet.ts'),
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
        out,
      ],
      { encoding: 'utf8', timeout: 60_000, env: { ...process.env, ...env } },
    );

  it('reproduces item 1: acceptance refuses a missing output directory before any network access', () => {
    const r = acceptance(join(dir, 'missing', 'evidence.json'));
    expect(r.status).toBe(2);
    expect(r.stderr).toMatch(/REFUSED .*does not exist/);
    expect(r.stderr).not.toMatch(/fetch failed|ECONNREFUSED/);
    expect(existsSync(join(dir, 'missing'))).toBe(false);
  });
  it('reproduces item 1: acceptance refuses an output under a regular file', () => {
    const r = acceptance(join(plain, 'evidence.json'));
    expect(r.status).toBe(2);
    expect(r.stderr).toMatch(/is not a directory/);
    expect(r.stderr).not.toMatch(/ENOTDIR/);
  });
  it('acceptance removes its placeholder when it stops before the scenario starts', () => {
    const out = join(dir, 'early-stop.json');
    const r = acceptance(out); // unreachable endpoint: stops at the first read, nothing sent
    expect(r.status).toBe(2);
    expect(existsSync(out)).toBe(false);
  });
  it('the kill-after-confirmed test hook is refused outside rehearsals', () => {
    const r = spawnSync(
      process.execPath,
      [
        join(REG, 'devnet', 'acceptance-devnet.ts'),
        '--url',
        'https://api.devnet.solana.com',
        '--program',
        P,
        '--approve',
        approvalPhrase(
          `RUN ACCEPTANCE ON ${P}`,
          profileFor('devnet'),
          'https://api.devnet.solana.com',
        ),
        '--out',
        join(dir, 'hook.json'),
      ],
      {
        encoding: 'utf8',
        timeout: 60_000,
        env: { ...process.env, SOLQRYPT_TEST_KILL_AFTER_CONFIRMED: '1' },
      },
    );
    expect(r.status).toBe(2);
    expect(r.stderr).toMatch(/rehearsal-only test hook/);
    expect(existsSync(join(dir, 'hook.json'))).toBe(false);
  });
  for (const [script, extra] of [
    ['verify-evidence.ts', ['--evidence', file(NATIVE), '--deploy', file(DEPLOY)]],
    ['deploy-record.ts', ['--intent', file('deploy-A/deploy-intent.json')]],
    ['preflight.ts', ['--rehearsal-devnet-elf', '--purpose', 'info']],
  ] as const) {
    it(`${script} refuses a missing output directory before any network access`, () => {
      const r = run(script, ['--url', url, ...extra, '--out', join(dir, 'missing', 'x.json')]);
      expect(r.status).toBe(2);
      expect(r.stderr).toMatch(/does not exist/);
      expect(r.stderr).not.toMatch(/fetch failed|ECONNREFUSED/);
      expect(existsSync(join(dir, 'missing'))).toBe(false);
    });
    it(`${script} never leaves a bare placeholder after an unreachable endpoint`, () => {
      const out = join(dir, `failed-${script}.json`);
      const r = run(script, ['--url', url, ...extra, '--out', out]);
      if (script === 'preflight.ts' && existsSync(out)) {
        // With the sBPF build present, the preflight records unreachable checks as its result
        // (a record, not a placeholder); without it, it stops and removes its placeholder.
        expect(JSON.parse(readFileSync(out, 'utf8'))).not.toHaveProperty('reserved');
      } else {
        expect(r.status).toBe(2);
        expect(existsSync(out)).toBe(false);
      }
    });
  }
  it('acceptance persists a journal of sent and confirmed signatures on every event', () => {
    const src = readFileSync(join(REG, 'devnet', 'acceptance-devnet.ts'), 'utf8');
    expect(src).toMatch(/const reservation = reserveEvidence\(\s*out/);
    // The reservation is made before the first network read.
    expect(src.indexOf('const reservation = reserveEvidence(')).toBeLessThan(
      src.indexOf('getGenesisHash()'),
    );
    expect(src).toMatch(
      /e\.type === 'transaction-sent' \|\|\s+e\.type === 'transaction-confirmed'/,
    );
    expect(src).toMatch(/journal\.push[\s\S]{0,400}persist\(\);/);
    // Raw sends record their signature before the first broadcast.
    expect(src.match(/journalSent,/g)?.length).toBe(3);
    expect(src).not.toMatch(/writeEvidenceExclusive|assertOutputAbsent/);
  });
  it('collects journaled signatures, confirmed or only sent, for recovery', () => {
    const list = collectSignatures({
      journal: [
        { event: 'sent', label: 'begin + create stage', signature: 'S1' },
        { event: 'confirmed', label: 'begin + create stage', signature: 'S1' },
        { event: 'sent', label: 'upload key 1/2', signature: 'S2' },
      ],
      transactions: [{ signature: 'S0', label: 'create counter' }],
    });
    // Rev5: each entry also carries the recorded blockhash and journal events (F-R4-04).
    expect(list).toEqual([
      {
        signature: 'S1',
        label: 'begin + create stage',
        confirmed: true,
        blockhash: null,
        events: ['sent', 'confirmed'],
      },
      {
        signature: 'S2',
        label: 'upload key 1/2',
        confirmed: false,
        blockhash: null,
        events: ['sent'],
      },
      {
        signature: 'S0',
        label: 'create counter',
        confirmed: true,
        blockhash: null,
        events: ['confirmed'],
      },
    ]);
  });
  it('cleans up', () => {
    rmSync(dir, { recursive: true, force: true });
  });
});

// ============================================================== 2. runbook consistency

describe('2 runbook preflight filenames', () => {
  const docs = ['README.md', 'CLEANUP-AND-UPGRADE-AUTHORITY.md', 'SECURITY-CHECKLIST.md'].map(
    (n) => [n, readFileSync(join(REG, 'devnet', n), 'utf8')] as const,
  );
  it('reproduces item 2: no fixed preflight output filename remains', () => {
    for (const [name, text] of docs) {
      expect(text, name).not.toMatch(/--out (devnet-run\/)?preflight-(deploy|accept)\.json/);
      expect(text, name).not.toMatch(/--preflight preflight-deploy\.json/);
    }
  });
  it('the runbook generates a unique timestamped preflight filename per attempt', () => {
    const readme = nthDoc(docs, 'README.md');
    expect(readme).toMatch(/PF_DEPLOY="preflight-deploy-\$\(date -u \+%Y%m%dT%H%M%SZ\)\.json"/);
    expect(readme).toMatch(
      /PF_ACCEPT="devnet-run\/preflight-accept-\$\(date -u \+%Y%m%dT%H%M%SZ\)\.json"/,
    );
    expect(readme).toMatch(/--out "\$PF_DEPLOY"/);
    expect(readme).toMatch(/--preflight "\$PF_DEPLOY"/);
    expect(readme).toMatch(/--out "\$PF_ACCEPT"/);
  });
});

function nthDoc(docs: readonly (readonly [string, string])[], name: string): string {
  const doc = docs.find(([n]) => n === name);
  if (doc === undefined) {
    throw new Error(`no ${name}`);
  }
  return doc[1];
}

// ============================================================== 3. step correspondence

// Rev4: the correspondence also checks instruction accounts and data, so the transactions carry
// the realistic instructions of test/helpers/scenario-fixture.ts (built from the original,
// unswapped steps), instead of tag-only instructions; every assertion below is unchanged.
const PROGRAM: string = A.program;
const COMPUTE_BUDGET = 'ComputeBudget111111111111111111111111111111';
const ORIGINAL = new Map(
  scenarioFrom(fixtureTransactions(file(NATIVE))).map((t) => [t.signature, t] as const),
);

function scenario(evidence: Rec): ScenarioTx[] {
  return (evidence['transactions'] as Rec[]).map((t) => {
    const original = ORIGINAL.get(t['signature'] as string);
    if (original === undefined) {
      throw new Error('transaction not in the fixture');
    }
    return { ...original, step: t['step'] as string, slot: BigInt(t['slot'] as string) };
  });
}

function swapSteps(evidence: Rec, a: [string, string], b: [string, string]): Rec {
  const e = structuredClone(evidence);
  const txs = e['transactions'] as Rec[];
  const i = txs.findIndex((t) => t['step'] === a[0] && t['label'] === a[1]);
  const j = txs.findIndex((t) => t['step'] === b[0] && t['label'] === b[1]);
  const ti = txs[i];
  const tj = txs[j];
  if (ti === undefined || tj === undefined) {
    throw new Error('transactions to swap not found');
  }
  [ti['step'], tj['step']] = [tj['step'], ti['step']];
  return e;
}

describe('3 transaction-to-step correspondence', () => {
  const native = json(NATIVE);

  it('decodes the kinds produced by the real instruction builders', () => {
    const P = address(PROGRAM);
    const A = address('11111111111111111111111111111111');
    const fragments = signatureFragmentInstructions({
      programId: P,
      payer: A,
      identity: A,
      stage: A,
      nonce: 1n,
      expirySlot: 2n,
      signature: new Uint8Array(ML_DSA_65_SIGNATURE_BYTES),
    });
    expect(fragments.map((f) => registryKind(f.data ?? []))).toEqual([
      'Fragment',
      'Fragment',
      'Fragment',
      'Fragment',
    ]);
    const accounts = { programId: P, identity: A, key: A, precompute: A, submitter: A, stage: A };
    expect(registryKind(incrementInstruction({ ...accounts, counter: A }).data ?? [])).toBe(
      'Increment',
    );
    expect(registryKind(revokeInstruction(accounts).data ?? [])).toBe('Revoke');
    expect(registryKind(Uint8Array.of(0x7f))).toBeNull();
    expect(registryKind(new Uint8Array())).toBeNull();
  });
  it('accepts the rehearsal scenario (every step and the scenario order)', () => {
    expect(checkScenarioSteps(scenario(native), PROGRAM)).toEqual([]);
    expect(STEP_RULES.map(([s]) => s)).toHaveLength(9);
  });
  it('reproduces item 3: swapping the D3 activation with a D4 increment keeps every count but fails', () => {
    const swapped = swapSteps(
      native,
      ['D3 enrollment', 'activate (proof of possession)'],
      ['D4 increments', 'increment'],
    );
    // Per-step counts are unchanged, so the count-based assessment alone accepts it.
    expect(assessEvidence(swapped, json(DEPLOY)).problems).toEqual([]);
    const problems = checkScenarioSteps(scenario(swapped), PROGRAM).join('; ');
    expect(problems).toMatch(/executes Activate, which does not belong to step "D4 increments"/);
    expect(problems).toMatch(/executes Increment, which does not belong to step "D3 enrollment"/);
    expect(problems).toMatch(/step "D3 enrollment" has 0 transactions executing Activate/);
    expect(problems).toMatch(/step "D4 increments" has 2 transactions executing Increment/);
  });
  it('reproduces item 3: swapping same-kind fragments between D3 and D4 fails on the scenario order', () => {
    const swapped = swapSteps(
      native,
      ['D3 enrollment', 'stage fragment 1/4'],
      ['D4 increments', 'stage fragment 1/4'],
    );
    expect(assessEvidence(swapped, json(DEPLOY)).problems).toEqual([]);
    const problems = checkScenarioSteps(scenario(swapped), PROGRAM).join('; ');
    expect(problems).toMatch(/before the end of step "D3 enrollment"/);
  });
  it('rejects swapping every enrollment and increment label', () => {
    const e = structuredClone(native);
    for (const t of e['transactions'] as Rec[]) {
      if (t['step'] === 'D3 enrollment') t['step'] = 'D4 increments';
      else if (t['step'] === 'D4 increments') t['step'] = 'D3 enrollment';
    }
    expect(checkScenarioSteps(scenario(e), PROGRAM).length).toBeGreaterThan(0);
  });
  it('rejects transactions without registry instructions, unknown tags and unknown steps', () => {
    const txs = scenario(native);
    const first = txs[0];
    if (first === undefined) throw new Error('empty fixture');
    const problems = checkScenarioSteps(
      [
        { ...first, instructions: [] },
        {
          ...first,
          signature: 'X'.repeat(64),
          instructions: [{ programId: PROGRAM, accounts: [], data: Uint8Array.of(0x7f) }],
        },
        { ...first, signature: 'Y'.repeat(64), step: 'D9 extra' },
        { ...first, signature: 'Z'.repeat(64), instructions: undefined },
      ],
      PROGRAM,
    ).join('; ');
    expect(problems).toMatch(/executes no registry instruction/);
    expect(problems).toMatch(/unknown registry instruction/);
    expect(problems).toMatch(/unknown scenario step "D9 extra"/);
    expect(problems).toMatch(/instructions not available/);
  });
  it('ignores instructions of other programs (another program cannot stand in for the registry)', () => {
    const txs = scenario(native).map((t) => ({
      ...t,
      instructions: (t.instructions ?? []).map((ix) => ({ ...ix, programId: COMPUTE_BUDGET })),
    }));
    expect(checkScenarioSteps(txs, PROGRAM).join('; ')).toMatch(/executes no registry instruction/);
  });
  it('verify-evidence runs the correspondence check on the decoded on-chain instructions', () => {
    const src = readFileSync(join(REG, 'devnet', 'verify-evidence.ts'), 'utf8');
    expect(src).toMatch(/checkScenarioSteps\(/);
    expect(src).toMatch(/instructions: chain\?\.instructions/);
    expect(src).toMatch(/slot: chain\?\.slot \?\? null/);
  });
});
