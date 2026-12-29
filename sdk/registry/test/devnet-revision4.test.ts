// M5.6 P5 Rev4 regression tests (offline: no network, no cluster).
// F-R3-01/03/04: crash-safe evidence persistence, driven through test/helpers/evidence-fault-child.ts
// (process termination at every persistence step, short, zero-byte, interrupted and failed writes,
// failed flushes, initialization failures, concurrent reservations, random kills). F-R3-02:
// authoritative transaction-to-step correspondence (block order and account/data relationships).
// Each `reproduces …` test is a reproduction that revision 3 fails (see the Rev3 probe).
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

import { address } from '@solana/kit';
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
  signatureFragmentInstruction,
  uploadKeyInstruction,
} from '@solqrypt/registry';
import { describe, expect, it } from 'vitest';

import { journalPathOf, readJournal, reserveEvidence } from '../devnet/evidence-io.ts';
import { loadRecoverable } from '../devnet/recover-signatures.ts';
import {
  checkScenarioSteps,
  IDENTITY_INDEX,
  registryKind,
  slotsNeedingBlockOrder,
  STAGE_INDEX,
  type ScenarioTx,
} from '../devnet/scenario-instructions.ts';
import { withBlockOrder } from '../devnet/verify-evidence.ts';
import {
  A,
  fixtureTransactions,
  scenarioFrom,
  signatureBytes,
} from './helpers/scenario-fixture.ts';

const REG = resolve(import.meta.dirname, '..');
const REPO = resolve(REG, '../..');
const CHILD = join(REG, 'test/helpers/evidence-fault-child.ts');
const RESULTS = join(REPO, 'experiments/sbf/registry-v3/results/p5-rev1/rehearsal');
type Rec = Record<string, unknown>;

function runFault(scenario: string): {
  dir: string;
  status: number | null;
  signal: string | null;
  result: Rec;
} {
  const dir = mkdtempSync(join(tmpdir(), `sq-rev4-${scenario}-`));
  const r = spawnSync(process.execPath, [CHILD, scenario, dir], {
    encoding: 'utf8',
    timeout: 60_000,
  });
  expect(r.error).toBeUndefined();
  const resultPath = join(dir, 'result.json');
  if (existsSync(resultPath)) expect(r.status, r.stderr).toBe(0);
  const result = existsSync(resultPath)
    ? (JSON.parse(readFileSync(resultPath, 'utf8')) as Rec)
    : {};
  return { dir, status: r.status, signal: r.signal, result };
}
const windows = process.platform === 'win32';
function expectTerminated(c: ReturnType<typeof runFault>, scenario: string): void {
  expect(readFileSync(join(c.dir, 'kill.trigger'), 'utf8')).toBe(scenario);
  expect(c.result).toEqual({});
  if (windows) {
    expect(c.signal).toBeNull();
    expect(c.status).toBe(1);
  } else {
    expect(c.signal).toBe('SIGKILL');
    expect(c.status).toBeNull();
  }
}
const evidenceOf = (dir: string): Rec =>
  JSON.parse(readFileSync(join(dir, 'evidence.json'), 'utf8')) as Rec;
const journalOf = (dir: string) => readJournal(journalPathOf(join(dir, 'evidence.json')));
const signaturesIn = (records: readonly Rec[]) =>
  records.map((r) => r['signature']).filter((s): s is string => typeof s === 'string');
const sigN = (n: number) => `S${String(n).padStart(4, '0')}${'z'.repeat(83)}`;
const snapshotSignatures = (dir: string) =>
  ((evidenceOf(dir)['journal'] ?? []) as Rec[]).map((r) => r['signature']);
const leftovers = (dir: string) => readdirSync(dir).filter((n) => n.includes('.tmp-'));

// ======================================================= F-R3-01 process termination

describe('F-R3-01 crash-safe persistence: process termination', () => {
  it('reproduces F-R3-01: a kill inside a journal append keeps every earlier durable record', () => {
    const c = runFault('kill-during-journal-append');
    expectTerminated(c, 'kill-during-journal-append');
    const j = journalOf(c.dir);
    expect(signaturesIn(j.records)).toEqual([sigN(1), sigN(2), sigN(3)]);
    expect(j.invalidLines).toHaveLength(1); // the torn record 4, skipped
    expect(snapshotSignatures(c.dir)).toEqual([sigN(1), sigN(2), sigN(3)]);
    rmSync(c.dir, { recursive: true, force: true });
  });
  it('a kill while the new snapshot is written leaves the previous snapshot intact', () => {
    const c = runFault('kill-during-snapshot-write');
    expectTerminated(c, 'kill-during-snapshot-write');
    expect(snapshotSignatures(c.dir)).toEqual([sigN(1), sigN(2), sigN(3)]);
    expect(signaturesIn(journalOf(c.dir).records)).toEqual([sigN(1), sigN(2), sigN(3)]);
    expect(leftovers(c.dir)).toHaveLength(1); // a temporary file, never named as evidence
    rmSync(c.dir, { recursive: true, force: true });
  });
  it('a kill just before the rename leaves the previous snapshot intact', () => {
    const c = runFault('kill-before-rename');
    expectTerminated(c, 'kill-before-rename');
    expect(snapshotSignatures(c.dir)).toEqual([sigN(1), sigN(2), sigN(3)]);
    rmSync(c.dir, { recursive: true, force: true });
  });
  it('a kill after the actual rename leaves the complete new snapshot', () => {
    const c = runFault('kill-after-rename');
    expectTerminated(c, 'kill-after-rename');
    expect(snapshotSignatures(c.dir)).toEqual([sigN(1), sigN(2), sigN(3), sigN(4)]);
    rmSync(c.dir, { recursive: true, force: true });
  });
  it('reproduces F-R3-01b: random SIGKILLs during repeated updates never lose a durable record or snapshot', async () => {
    let failures = 0;
    for (let round = 0; round < 25; round += 1) {
      const dir = mkdtempSync(join(tmpdir(), 'sq-rev4-stress-'));
      const p = spawn(process.execPath, [CHILD, 'stress', dir], { stdio: 'ignore' });
      const completion = new Promise<{
        code: number | null;
        signal: NodeJS.Signals | null;
        error?: Error;
      }>((done) => {
        p.once('exit', (code, signal) => {
          done({ code, signal });
        });
        p.once('error', (error) => {
          done({ code: null, signal: null, error });
        });
      });
      try {
        // Do not mistake a slow child startup for an interruption of the writer.
        const ready = join(dir, 'stress.ready');
        const deadline = Date.now() + 10_000;
        while (!existsSync(ready)) {
          if (p.exitCode !== null || p.signalCode !== null || Date.now() >= deadline) {
            throw new Error('stress child did not reach its first durable snapshot');
          }
          await new Promise((r) => setTimeout(r, 20));
        }
        expect(readFileSync(join(dir, 'durable.log'), 'utf8')).toMatch(/^snapshot 1$/m);
        await new Promise((r) => setTimeout(r, 500 + Math.floor(Math.random() * 700)));
        expect(p.kill('SIGKILL')).toBe(true);
        const ended = await completion;
        expect(ended.error).toBeUndefined();
        if (windows && ended.signal === null) expect(ended.code).toBe(1);
        else expect(ended.signal).toBe('SIGKILL');
      } finally {
        if (p.exitCode === null && p.signalCode === null) p.kill('SIGKILL');
        await completion;
      }
      const log = existsSync(join(dir, 'durable.log'))
        ? readFileSync(join(dir, 'durable.log'), 'utf8').trim().split('\n')
        : [];
      const lastRecord = Math.max(
        0,
        ...log.filter((l) => l.startsWith('record')).map((l) => Number(l.split(' ')[1])),
      );
      const lastSnapshot = Math.max(
        0,
        ...log.filter((l) => l.startsWith('snapshot')).map((l) => Number(l.split(' ')[1])),
      );
      const journaled = new Set(signaturesIn(journalOf(dir).records));
      let snapshotSeq: number;
      try {
        snapshotSeq = Number(evidenceOf(dir)['seq'] ?? 0);
      } catch {
        snapshotSeq = -1; // unreadable snapshot: counted as a failure
      }
      const recordsKept = Array.from({ length: lastRecord }, (_, k) => sigN(k + 1)).every((s) =>
        journaled.has(s),
      );
      if (!recordsKept || snapshotSeq < lastSnapshot) {
        failures += 1;
      }
      rmSync(dir, { recursive: true, force: true });
    }
    expect(failures).toBe(0);
  }, 120_000);
});

// ======================================================= F-R3-03 partial and failed writes

describe('F-R3-03 partial, zero-byte, interrupted and failed writes', () => {
  it('reproduces F-R3-03: short writes are completed (the return value of writeSync is honoured)', () => {
    const c = runFault('short-writes');
    expect(c.result['ok']).toBe(true);
    const j = journalOf(c.dir);
    expect(signaturesIn(j.records)).toEqual([sigN(1), sigN(2), sigN(3), sigN(4)]);
    expect(j.invalidLines).toEqual([]);
    expect(snapshotSignatures(c.dir)).toEqual([sigN(1), sigN(2), sigN(3), sigN(4)]);
    rmSync(c.dir, { recursive: true, force: true });
  });
  it('reproduces F-R3-03: transient zero-byte writes are retried', () => {
    const c = runFault('zero-byte-writes-transient');
    expect(c.result['ok']).toBe(true);
    expect(snapshotSignatures(c.dir)).toHaveLength(4);
    rmSync(c.dir, { recursive: true, force: true });
  });
  it('reproduces F-R3-03: persistent zero-byte writes fail without touching durable evidence', () => {
    const c = runFault('zero-byte-writes-persistent');
    expect(c.result['errors']).toEqual(['EIO', 'EIO']);
    expect(signaturesIn(journalOf(c.dir).records)).toEqual([sigN(1), sigN(2), sigN(3)]);
    expect(snapshotSignatures(c.dir)).toEqual([sigN(1), sigN(2), sigN(3)]);
    expect(leftovers(c.dir)).toEqual([]);
    rmSync(c.dir, { recursive: true, force: true });
  });
  it('reproduces F-R3-03: interrupted writes (EINTR) are retried', () => {
    const c = runFault('interrupted-writes-transient');
    expect(c.result['ok']).toBe(true);
    expect(snapshotSignatures(c.dir)).toHaveLength(4);
    rmSync(c.dir, { recursive: true, force: true });
  });
  it('persistently interrupted writes (EAGAIN) fail without touching durable evidence', () => {
    const c = runFault('interrupted-writes-persistent');
    expect(c.result['errors']).toEqual(['EAGAIN', 'EAGAIN']);
    expect(snapshotSignatures(c.dir)).toEqual([sigN(1), sigN(2), sigN(3)]);
    rmSync(c.dir, { recursive: true, force: true });
  });
  it('reproduces F-R3-03: a filesystem error mid-record keeps earlier records, and later records stay recoverable', () => {
    const c = runFault('filesystem-error-then-recovery');
    expect(c.result['errors']).toEqual(['ENOSPC', 'ENOSPC']);
    expect(c.result['leftovers']).toEqual([]);
    const j = journalOf(c.dir);
    expect(signaturesIn(j.records)).toEqual([sigN(1), sigN(2), sigN(3), sigN(5)]);
    expect(j.invalidLines).toHaveLength(1); // the half-written record 4
    expect(snapshotSignatures(c.dir)).toEqual([sigN(1), sigN(2), sigN(3)]);
    rmSync(c.dir, { recursive: true, force: true });
  });
  it('a failed flush (fsync) is reported and leaves the previous snapshot in place', () => {
    const c = runFault('fsync-failure');
    expect(c.result['errors']).toEqual(['EIO', 'EIO']);
    expect(c.result['leftovers']).toEqual([]);
    expect(snapshotSignatures(c.dir)).toEqual([sigN(1), sigN(2), sigN(3)]);
    expect(signaturesIn(journalOf(c.dir).records).slice(0, 3)).toEqual([sigN(1), sigN(2), sigN(3)]);
    rmSync(c.dir, { recursive: true, force: true });
  });
});

// ======================================================= F-R3-04 failure cleanup

describe('F-R3-04 failure cleanup', () => {
  it('reproduces F-R3-04: abandon() after a failed first journal append keeps the recorded signature', () => {
    const c = runFault('failed-first-update-then-abandon');
    expect(c.result['error']).toBe('EIO');
    expect(signaturesIn(journalOf(c.dir).records)).toEqual([sigN(1)]);
    expect(existsSync(join(c.dir, 'evidence.json'))).toBe(true);
    rmSync(c.dir, { recursive: true, force: true });
  });
  it('F-R3-04: abandon() keeps the written snapshot (directory flush fault where supported)', () => {
    const c = runFault('failed-first-snapshot-then-abandon');
    expect(c.result['directoryFlushes']).toBe(windows ? 0 : 1);
    expect(c.result['error']).toBe(windows ? '' : 'EIO');
    expect(evidenceOf(c.dir)['transactions']).toHaveLength(1);
    rmSync(c.dir, { recursive: true, force: true });
  });
  it('reproduces F-R3-04: an initialization failure releases every descriptor and removes only its own files', () => {
    const c = runFault('initialization-failure');
    expect(c.result['outcomes']).toEqual([
      'ENOSPC',
      expect.stringMatching(/cannot create .*journal \(EACCES\)/),
    ]);
    expect(c.result['fdScope']).toBe(windows ? 'writer-tracked' : 'process-wide');
    expect(c.result['leakedFds']).toBe(0);
    expect(c.result['leftovers']).toEqual([]);
    expect(c.result['retried']).toBe(true); // nothing blocks a new reservation
    rmSync(c.dir, { recursive: true, force: true });
  });
  it('abandon() without any update removes the placeholder and the journal header', () => {
    const dir = mkdtempSync(join(tmpdir(), 'sq-rev4-abandon-'));
    const path = join(dir, 'evidence.json');
    reserveEvidence(path, { tool: 'x' }, { journal: true }).abandon();
    expect(readdirSync(dir)).toEqual([]);
    rmSync(dir, { recursive: true, force: true });
  });
  it('a file substituted at the evidence path is refused (ESTALE) and left untouched', () => {
    const c = runFault('replaced-by-another-file');
    expect(c.result['error']).toBe('ESTALE');
    expect(readFileSync(join(c.dir, 'evidence.json'), 'utf8')).toBe('{"someone":"else"}\n');
    rmSync(c.dir, { recursive: true, force: true });
  });
});

// ======================================================= reservation semantics

describe('reservation: existing evidence and concurrency', () => {
  it('existing evidence (or an existing journal) is refused and preserved', () => {
    const dir = mkdtempSync(join(tmpdir(), 'sq-rev4-existing-'));
    const path = join(dir, 'evidence.json');
    writeFileSync(path, 'original\n');
    expect(() => reserveEvidence(path, {}, { journal: true })).toThrow(
      /existing evidence is preserved/,
    );
    expect(readFileSync(path, 'utf8')).toBe('original\n');
    const other = join(dir, 'other.json');
    writeFileSync(journalPathOf(other), 'journal\n');
    expect(() => reserveEvidence(other, {}, { journal: true })).toThrow(/journal exists/);
    expect(existsSync(other)).toBe(false);
    expect(readFileSync(journalPathOf(other), 'utf8')).toBe('journal\n');
    rmSync(dir, { recursive: true, force: true });
  });
  it('concurrent reservations of one path: exactly one process wins, the others are refused', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'sq-rev4-concurrent-'));
    const children = Array.from({ length: 8 }, () =>
      spawn(process.execPath, [CHILD, 'reserve-once', dir], { stdio: 'ignore' }),
    );
    await Promise.all(children.map((p) => new Promise((r) => p.on('exit', r))));
    const results = readdirSync(dir)
      .filter((n) => n.startsWith('result-'))
      .map((n) => JSON.parse(readFileSync(join(dir, n), 'utf8')) as Rec);
    expect(results).toHaveLength(8);
    expect(results.filter((r) => r['reserved'] === true)).toHaveLength(1);
    for (const r of results.filter((x) => x['reserved'] !== true)) {
      expect(String(r['message'])).toMatch(/exists; existing evidence is preserved/);
    }
    const j = journalOf(dir);
    expect(j.invalidLines).toEqual([]);
    expect(signaturesIn(j.records)).toHaveLength(1); // only the winner wrote
    rmSync(dir, { recursive: true, force: true });
  }, 60_000);
});

// ======================================================= recovery from incomplete records

describe('recovery from an incomplete journal and a damaged snapshot', () => {
  it('recovers every complete record when the snapshot is damaged and the journal has a torn record', () => {
    const c = runFault('kill-during-journal-append');
    const path = join(c.dir, 'evidence.json');
    writeFileSync(path, '{"tool":"solqrypt-devnet-acc'); // a damaged snapshot (not written by the tool)
    const loaded = loadRecoverable(path);
    expect(loaded.snapshotReadable).toBe(false);
    expect(loaded.journalRecords).toBe(3);
    expect(loaded.invalidJournalLines).toHaveLength(1);
    expect(loaded.evidence.tool).toBe('solqrypt-devnet-acceptance');
    expect(loaded.evidence.mode).toBe('rehearsal-localnet');
    expect(loaded.evidence.journal?.map((e) => e.signature)).toEqual([sigN(1), sigN(2), sigN(3)]);
    rmSync(c.dir, { recursive: true, force: true });
  });
  it('rejects records whose checksum does not match', () => {
    const dir = mkdtempSync(join(tmpdir(), 'sq-rev4-journal-'));
    const path = join(dir, 'evidence.json');
    const r = reserveEvidence(path, { tool: 'x' }, { journal: true });
    r.append({ event: 'confirmed', label: 'a', signature: sigN(1) });
    r.close();
    const text = readFileSync(journalPathOf(path), 'utf8');
    writeFileSync(journalPathOf(path), text.replace(sigN(1), sigN(9)));
    const j = readJournal(journalPathOf(path));
    expect(signaturesIn(j.records)).toEqual([]);
    expect(j.invalidLines).toHaveLength(1);
    rmSync(dir, { recursive: true, force: true });
  });
  it('the acceptance tool journals before it replaces the snapshot and stops after a persistence failure', () => {
    const src = readFileSync(join(REG, 'devnet', 'acceptance-devnet.ts'), 'utf8');
    expect(src).toMatch(/\{ journal: true \}/);
    expect(src).toMatch(/journal\.push\(entry\);\s+try \{\s+reservation\.append\(entry\);/);
    expect(src).toMatch(/record\(\{ event: 'sent', label, signature \}\);\s+assertPersisted\(\);/);
    expect(src.match(/assertPersisted\(\);/g)?.length).toBeGreaterThanOrEqual(3);
    expect(src).toMatch(/UNPERSISTED/);
    expect(src).not.toMatch(/ftruncateSync|writeFileSync/);
    const io = readFileSync(join(REG, 'devnet', 'evidence-io.ts'), 'utf8');
    expect(io).not.toMatch(/ftruncateSync/);
  });
});

// ======================================================= F-R3-02 step correspondence

const native = fixtureTransactions(join(RESULTS, 'evidence-devnet-elf-native.json'));

/** Without landed failures; `slotOf` and `indexOf` override chain positions per signature. */
function sameSlotRun(): { txs: ScenarioTx[]; replay: string; revocation: string } {
  const base = native.filter((t) => t.step !== 'D5 landed failures');
  const lastReplay = base.filter((t) => t.step === 'D5 replay staging').at(-1);
  const firstRevocation = base.find((t) => t.step === 'D6 revocation');
  if (lastReplay === undefined || firstRevocation === undefined) throw new Error('fixture');
  const txs = scenarioFrom(base).map((t) =>
    t.signature === firstRevocation.signature
      ? { ...t, slot: BigInt(lastReplay.slot), blockIndex: 1 }
      : t,
  );
  return { txs, replay: lastReplay.signature, revocation: firstRevocation.signature };
}

function swapSteps(txs: ScenarioTx[], a: string, b: string): ScenarioTx[] {
  const sa = txs.find((t) => t.signature === a)?.step ?? '';
  const sb = txs.find((t) => t.signature === b)?.step ?? '';
  return txs.map((t) =>
    t.signature === a ? { ...t, step: sb } : t.signature === b ? { ...t, step: sa } : t,
  );
}

describe('F-R3-02 authoritative transaction-to-step correspondence', () => {
  it('the identity and stage account indices match the real instruction builders', () => {
    const P = address(A.program);
    const id = A.identityA;
    const st = A.ownerStage;
    const k = A.keyA;
    const pc = A.precomputeA;
    const o = A.ownerA;
    const m = { programId: P, owner: o, identity: id, key: k, precompute: pc };
    const op = { programId: P, identity: id, key: k, precompute: pc, stage: st };
    const sig = signatureBytes(1);
    const built = [
      beginInstruction({ programId: P, payer: o, owner: o, identity: id, key: k }),
      uploadKeyInstruction({
        programId: P,
        owner: o,
        identity: id,
        key: k,
        offset: 0,
        chunk: new Uint8Array(976),
      }),
      precomputeInitInstruction({ ...m, payer: o }),
      precomputeGrowInstruction(m),
      precomputeDeriveInstruction({ ...m, start: 0, count: 1 }),
      precomputeFinalizeInstruction(m),
      createStageInstruction({ programId: P, payer: o, identity: id, stage: st }),
      signatureFragmentInstruction({
        programId: P,
        payer: o,
        identity: id,
        stage: st,
        nonce: 1n,
        expirySlot: 2n,
        signature: sig,
        offset: 0,
      }),
      activateInstruction({ ...op, owner: o }),
      incrementInstruction({ ...op, submitter: o, counter: A.counter }),
      revokeInstruction({ ...op, submitter: o }),
      createCounterInstruction({ programId: P, payer: o, identity: id, counter: A.counter }),
      cancelInstruction({ programId: P, owner: o, identity: id, key: k }),
      closeRevokedInstruction(m),
      closeStageInstruction({ programId: P, payer: o, stage: st }),
    ];
    for (const ix of built) {
      const kind = registryKind(ix.data ?? []);
      expect(kind).not.toBeNull();
      if (kind === null) continue;
      const accounts = (ix.accounts ?? []).map((a) => a.address);
      const ii = IDENTITY_INDEX[kind];
      const si = STAGE_INDEX[kind];
      expect(
        ii === undefined ? !accounts.includes(id) : accounts[ii] === id,
        `${kind} identity`,
      ).toBe(true);
      expect(si === undefined ? !accounts.includes(st) : accounts[si] === st, `${kind} stage`).toBe(
        true,
      );
      expect(accounts[0], `${kind} signer`).toBe(o);
    }
  });
  it('accepts the scenario built from the committed native, WASM and localnet rehearsal evidence', () => {
    for (const f of [
      'evidence-devnet-elf-native.json',
      'evidence-devnet-elf-wasm.json',
      'evidence-localnet.json',
    ]) {
      expect(
        checkScenarioSteps(scenarioFrom(fixtureTransactions(join(RESULTS, f))), A.program),
        f,
      ).toEqual([]);
    }
    const { txs } = sameSlotRun();
    expect(checkScenarioSteps(txs, A.program)).toEqual([]); // same slot, true labels, block order
  });
  it('reproduces F-R3-02: a same-slot D5/D6 fragment-label substitution with unchanged counts is rejected', () => {
    const { txs, replay, revocation } = sameSlotRun();
    const swapped = swapSteps(txs, replay, revocation);
    const problems = checkScenarioSteps(swapped, A.program).join('; ');
    expect(problems).toMatch(
      /fragment group \(nonce 3\) in step "D6 revocation" is not one complete signature/,
    );
    expect(problems).toMatch(
      /fragment group \(nonce 4\) in step "D5 replay staging" is not one complete signature/,
    );
    expect(problems).toMatch(/fragment group \(nonce 3\) in step "D6 revocation" is not consumed/);
    expect(problems).toMatch(
      /the D6 revocation does not use the nonce following the D4 increments/,
    );
    expect(problems).toMatch(
      /step "D5 replay staging" is not a replay of the third D4 authorization/,
    );
  });
  it('a same-slot comparison without a finalized block index fails closed', () => {
    const { txs, revocation } = sameSlotRun();
    const unresolved = txs.map((t) =>
      t.signature === revocation || t.slot === txs.find((x) => x.signature === revocation)?.slot
        ? { ...t, blockIndex: null }
        : t,
    );
    expect(checkScenarioSteps(unresolved, A.program).join('; ')).toMatch(
      /order inside slot \d+ is unresolved/,
    );
  });
  it('true labels in the wrong block order inside one slot are rejected', () => {
    const { txs, replay, revocation } = sameSlotRun();
    const inverted = txs.map((t) =>
      t.signature === replay
        ? { ...t, blockIndex: 2 }
        : t.signature === revocation
          ? { ...t, blockIndex: 1 }
          : t,
    );
    const problems = checkScenarioSteps(inverted, A.program).join('; ');
    expect(problems).toMatch(
      /step "D6 revocation" has transactions before the end of step "D5 replay staging"/,
    );
  });
  it('a D3/D6 swap of fragments with the same stage and payer is rejected by the nonces, whatever the slots', () => {
    const txs = scenarioFrom(native);
    const d3 = native.find((t) => t.step === 'D3 enrollment' && t.label === 'stage fragment 2/4');
    const d6 = native.find((t) => t.step === 'D6 revocation' && t.label === 'stage fragment 2/4');
    if (d3 === undefined || d6 === undefined) throw new Error('fixture');
    // Even with both moved into one slot in an order that suits the swap:
    const moved = swapSteps(txs, d3.signature, d6.signature).map((t) =>
      t.signature === d6.signature
        ? { ...t, slot: BigInt(d3.slot), blockIndex: 1 }
        : t.signature === d3.signature
          ? { ...t, blockIndex: 0 }
          : t,
    );
    const problems = checkScenarioSteps(moved, A.program).join('; ');
    expect(problems).toMatch(/not one complete signature/);
  });
  it('an owner A / owner B label swap with unchanged counts is rejected by the identities', () => {
    const txs = scenarioFrom(native);
    const a = native.find((t) => t.step === 'D3 enrollment' && t.label === 'upload key 1/2');
    const b = native.find(
      (t) => t.step === 'owner B partial enrollment' && t.label === 'upload key 1/2',
    );
    if (a === undefined || b === undefined) throw new Error('fixture');
    const problems = checkScenarioSteps(swapSteps(txs, a.signature, b.signature), A.program).join(
      '; ',
    );
    expect(problems).toMatch(
      /UploadKey in step "D3 enrollment" references the identity of another owner/,
    );
    expect(problems).toMatch(
      /UploadKey in step "owner B partial enrollment" references the identity of another owner/,
    );
  });
  it('swapping fragments between two D4 authorizations keeps labels but breaks their consumers', () => {
    // Moving one fragment of the second increment's group into D5 replay staging (and a replay
    // fragment into D4) keeps every count; the groups no longer match their consumers.
    const txs = scenarioFrom(native);
    const d4 = native.filter(
      (t) => t.step === 'D4 increments' && t.label === 'stage fragment 1/4',
    )[1];
    const d5 = native.find(
      (t) => t.step === 'D5 replay staging' && t.label.startsWith('replay fragment 1/4'),
    );
    if (d4 === undefined || d5 === undefined) throw new Error('fixture');
    expect(
      checkScenarioSteps(swapSteps(txs, d4.signature, d5.signature), A.program).length,
    ).toBeGreaterThan(0);
  });
  it('block order is read for shared slots and step boundaries; a missing block or transaction is a problem', async () => {
    const { txs } = sameSlotRun();
    const needed = slotsNeedingBlockOrder(txs);
    const shared = txs
      .filter((t) => txs.filter((x) => x.slot === t.slot).length > 1)
      .map((t) => t.slot);
    for (const s of shared) expect(needed).toContain(s);
    const asked: bigint[] = [];
    const ordered = await withBlockOrder(
      txs.map((t) => ({ ...t, blockIndex: null })),
      (slot) => {
        asked.push(slot);
        const inSlot = txs
          .filter((t) => t.slot === slot)
          .sort((a, b) => (a.blockIndex ?? 0) - (b.blockIndex ?? 0));
        return Promise.resolve(['OtherTx1', ...inSlot.map((t) => t.signature)]);
      },
    );
    expect(ordered.problems).toEqual([]);
    expect(asked).toEqual(needed);
    expect(checkScenarioSteps(ordered.txs, A.program)).toEqual([]);
    const missing = await withBlockOrder(txs, (slot) =>
      Promise.resolve(slot === needed[0] ? null : []),
    );
    expect(missing.problems.join('; ')).toMatch(/finalized block \d+ is not available/);
    expect(missing.problems.join('; ')).toMatch(/not in its finalized block/);
  });
  it('verify-evidence orders by finalized block index and checks the relationships', () => {
    const src = readFileSync(join(REG, 'devnet', 'verify-evidence.ts'), 'utf8');
    expect(src).toMatch(/withBlockOrder\(/);
    expect(src).toMatch(
      /\.getBlock\(slot, \{\s+commitment: 'finalized',\s+transactionDetails: 'signatures'/,
    );
    expect(src).toMatch(/checkScenarioSteps\(ordered\.txs, evidence\.programId\)/);
  });
});
