// M5.6 P5 Rev6 regression tests (offline, deterministic: loopback JSON-RPC stub, no cluster).
// F-R5-01 damaged, schema-invalid and inconsistent journal records; F-R5-02 expiry is not proof
// of non-inclusion; F-R5-03 incomplete or malformed RPC answers; F-R5-04 missing evidence and
// vacuous completeness; and the broadcast paths of the acceptance tool (client sends, raw sends,
// rebroadcasts) behind the guard. Each `reproduces …` test is a reproduction that revision 5
// fails (see tooling/demonstrate/probe-rev5.ts).
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { appendFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

import { address, createKeyPairSignerFromPrivateKeyBytes, getBase58Decoder } from '@solana/kit';
import { describe, expect, it } from 'vitest';

import { BroadcastRefused, createBroadcastGuard } from '../devnet/broadcast-guard.ts';
import { reserveEvidence } from '../devnet/evidence-io.ts';
import {
  candidateSignatures,
  collectSignatures,
  reconcile,
  recordSchemaProblem,
  recoveryOutcome,
  RpcResponseInvalid,
  validateStatuses,
  type Reconciled,
  type RecoveryRpc,
} from '../devnet/recover-signatures.ts';
import { sendRaw } from '../integration/raw.ts';

const REG = resolve(import.meta.dirname, '..');
const b58 = getBase58Decoder();
const sig = (n: number) =>
  b58.decode(Uint8Array.from({ length: 64 }, (_, i) => (n * 41 + i * 7 + 1) & 255));
const hash = (n: number) =>
  b58.decode(Uint8Array.from({ length: 32 }, (_, i) => (n * 13 + i * 3 + 5) & 255));
// The acceptance tool's reservation placeholder, exactly as acceptance-devnet.ts passes it.
const PROGRAM = '11111111111111111111111111111111';
const HEADER = {
  tool: 'solqrypt-devnet-acceptance',
  version: 2,
  mode: 'rehearsal-localnet',
  programId: PROGRAM,
};
type St = null | { confirmationStatus: string; err: unknown };

/** One journal line, optionally with a corrupted checksum. */
function line(record: unknown, corrupt = false): string {
  const json = JSON.stringify(record);
  const h = createHash('sha256').update(json).digest('hex');
  return `\nJ1 ${corrupt ? `${h.startsWith('0') ? '1' : '0'}${h.slice(1)}` : h} ${json}`;
}

interface Stub {
  chain?: Map<string, St>;
  valid?: Set<string>;
  firstAvailable?: unknown;
  statuses?: (requested: string[]) => unknown;
  blockhashValue?: (h: string) => unknown;
}

/** Runs recover-signatures against a loopback stub; returns exit code, output and requests. */
async function recover(
  evidence: string,
  stub: Stub,
  extra: string[] = [],
): Promise<{ code: number | null; out: string; methods: string[]; commitments: string[] }> {
  const methods: string[] = [];
  const commitments: string[] = [];
  const server = createServer((req, res) => {
    let body = '';
    req.on('data', (c: Buffer) => (body += c.toString()));
    req.on('end', () => {
      const m = JSON.parse(body) as { id: number; method: string; params: unknown[] };
      methods.push(m.method);
      let result: unknown = null;
      if (m.method === 'getSignatureStatuses') {
        const requested = m.params[0] as string[];
        const value =
          stub.statuses?.(requested) ??
          requested.map((s) => {
            const st = stub.chain?.get(s) ?? null;
            return st === null
              ? null
              : {
                  slot: 900,
                  confirmations: null,
                  err: st.err,
                  status: st.err === null ? { Ok: null } : { Err: st.err },
                  confirmationStatus: st.confirmationStatus,
                };
          });
        result = { context: { slot: 1000 }, value };
      } else if (m.method === 'isBlockhashValid') {
        commitments.push(String((m.params[1] as { commitment?: string } | undefined)?.commitment));
        const h = m.params[0] as string;
        result = {
          context: { slot: 1000 },
          value: stub.blockhashValue?.(h) ?? stub.valid?.has(h) ?? false,
        };
      } else if (m.method === 'getFirstAvailableBlock') {
        result = stub.firstAvailable ?? 0;
      }
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ jsonrpc: '2.0', id: m.id, result }));
    });
  });
  await new Promise<void>((r) => {
    server.listen(0, '127.0.0.1', () => {
      r();
    });
  });
  const port = (server.address() as { port: number }).port;
  const child = spawn(
    process.execPath,
    [
      join(REG, 'devnet/recover-signatures.ts'),
      '--url',
      `http://127.0.0.1:${String(port)}`,
      '--evidence',
      evidence,
      '--wait-seconds',
      '0',
      ...extra,
    ],
    { stdio: ['ignore', 'pipe', 'pipe'] },
  );
  let out = '';
  child.stdout.on('data', (c: Buffer) => (out += c.toString()));
  child.stderr.on('data', (c: Buffer) => (out += c.toString()));
  const code = await new Promise<number | null>((res) => {
    child.on('exit', (c) => {
      res(c);
    });
  });
  server.close();
  return { code, out, methods, commitments };
}

function workdir(): { dir: string; evidence: string; done: () => void } {
  const dir = mkdtempSync(join(tmpdir(), 'sq-rev6-'));
  return {
    dir,
    evidence: join(dir, 'evidence.json'),
    done: () => {
      rmSync(dir, { recursive: true, force: true });
    },
  };
}
const stateOf = (out: string, s: string) =>
  out
    .split('\n')
    .find((l) => l.includes(s))
    ?.split(/\s+/)[0];
const FINAL_OK: St = { confirmationStatus: 'finalized', err: null };

/** A clean journal: header, run-start, then `records`. */
function journal(
  evidence: string,
  records: Record<string, unknown>[],
  runStart: bigint | null = 10n,
): void {
  const r = reserveEvidence(evidence, HEADER, { journal: true });
  if (runStart !== null) r.append({ event: 'run-start', finalizedSlot: runStart });
  for (const rec of records) r.append(rec);
  r.close();
}

// ======================================================= F-R5-01

describe('F-R5-01 damaged, invalid and inconsistent journal records', () => {
  it('reproduces F-R5-01: a damaged record is never reported as COMPLETE; its signature is still reconciled, unverified', async () => {
    const w = workdir();
    journal(w.evidence, [
      { event: 'sent', label: 'begin', signature: sig(1) },
      { event: 'confirmed', label: 'begin', signature: sig(1) },
    ]);
    appendFileSync(
      `${w.evidence}.journal`,
      line({ event: 'sent', label: 'upload key', signature: sig(2) }, true),
    );
    const r = await recover(w.evidence, {
      chain: new Map([
        [sig(1), FINAL_OK],
        [sig(2), FINAL_OK],
      ]),
    });
    expect(r.code).toBe(3);
    expect(r.out).toMatch(
      /evidence completeness: NOT ESTABLISHED \(1 damaged journal records \(lines \d+\)\)/,
    );
    expect(r.out).toMatch(/outcome: EVIDENCE_INCOMPLETE/);
    expect(stateOf(r.out, sig(1))).toBe('finalized-succeeded');
    expect(r.out).toMatch(
      new RegExp(
        `finalized-succeeded\\s+${sig(2)} \\(from a damaged record\\) \\[unverified: from a damaged record\\]`,
      ),
    );
    expect(r.out).toMatch(/signature reconciliation: 2 of 2 readable signatures resolved/);
    w.done();
  });
  it('reproduces F-R5-01b: a header for another evidence file or mode, and schema-invalid records, prevent COMPLETE', async () => {
    const w = workdir();
    writeFileSync(w.evidence, JSON.stringify({ ...HEADER, reserved: true, incomplete: true }));
    writeFileSync(
      `${w.evidence}.journal`,
      line({
        journal: 'solqrypt-signature-journal',
        evidence: 'some-other-run.json',
        ...HEADER,
        mode: 'devnet',
      }) +
        line({ event: 'sent', label: 'tx', signature: sig(3) }) +
        line({ event: 'sent', label: 'tx', sig: sig(4) }) +
        line({ event: 'sent', label: 'tx', signature: sig(5), extra: 1 }) +
        line({ event: 'teleported', label: 'tx', signature: sig(6) }),
    );
    const r = await recover(w.evidence, {
      chain: new Map([
        [sig(3), FINAL_OK],
        [sig(4), FINAL_OK],
        [sig(5), FINAL_OK],
        [sig(6), FINAL_OK],
      ]),
    });
    expect(r.code).toBe(3);
    expect(r.out).toMatch(/journal header names another evidence file \("some-other-run\.json"\)/);
    expect(r.out).toMatch(/snapshot and journal header disagree on mode/);
    expect(r.out).toMatch(
      /3 schema-invalid journal records \(line \d+: unexpected fields; line \d+: unexpected fields; line \d+: unknown event "teleported"\)/,
    );
    for (const n of [4, 5, 6]) expect(r.out).toContain(sig(n)); // recoverable information kept
    w.done();
  });
  it('reproduces F-R5-01c: an invalid signature value no longer aborts recovery of the valid records', async () => {
    const w = workdir();
    journal(w.evidence, [{ event: 'confirmed', label: 'tx', signature: sig(9) }]);
    appendFileSync(
      `${w.evidence}.journal`,
      line({ event: 'sent', label: 'tx', signature: 'not-a-signature' }),
    );
    const r = await recover(w.evidence, { chain: new Map([[sig(9), FINAL_OK]]) });
    expect(r.code).toBe(3);
    expect(stateOf(r.out, sig(9))).toBe('finalized-succeeded');
    expect(r.out).toMatch(/schema-invalid journal records \(line \d+: no valid signature\)/);
    w.done();
  });
  it('a torn final record (interrupted append) prevents COMPLETE and its signature is still recovered', async () => {
    const w = workdir();
    journal(w.evidence, [{ event: 'confirmed', label: 'a', signature: sig(1) }]);
    appendFileSync(
      `${w.evidence}.journal`,
      line({
        event: 'broadcast',
        label: '(before broadcast)',
        signature: sig(2),
        blockhash: hash(2),
      }).slice(0, 240),
    );
    const r = await recover(w.evidence, {
      chain: new Map([
        [sig(1), FINAL_OK],
        [sig(2), FINAL_OK],
      ]),
    });
    expect(r.code).toBe(3);
    expect(r.out).toContain(sig(2));
    w.done();
  });
  it('a second header or a second run-start record is invalid', async () => {
    const w = workdir();
    journal(w.evidence, [{ event: 'confirmed', label: 'a', signature: sig(1) }]);
    appendFileSync(
      `${w.evidence}.journal`,
      line({
        journal: 'solqrypt-signature-journal',
        evidence: 'evidence.json',
        ...HEADER,
      }) + line({ event: 'run-start', finalizedSlot: '11' }),
    );
    const r = await recover(w.evidence, { chain: new Map([[sig(1), FINAL_OK]]) });
    expect(r.code).toBe(3);
    expect(r.out).toMatch(/second header/);
    expect(r.out).toMatch(/second run-start record/);
    w.done();
  });
  it("the test header is the acceptance tool's real placeholder; malformed headers are invalid", async () => {
    const src = readFileSync(join(REG, 'devnet/acceptance-devnet.ts'), 'utf8');
    expect(src).toMatch(
      /reserveEvidence\(\s*out,\s*\{ tool: 'solqrypt-devnet-acceptance', version: 2, mode, programId \},\s*\{ journal: true \},?\s*\)/,
    );
    const base = { journal: 'solqrypt-signature-journal', evidence: 'evidence.json', ...HEADER };
    for (const [header, why] of [
      [{ ...base, version: 1 }, 'version'], // the journal format alone, without the acceptance placeholder
      [{ ...base, programId: 'nope' }, 'programId'],
      [{ ...base, extra: true }, 'extra field'],
      [{ ...base, tool: 'solqrypt-devnet-deploy' }, 'tool'],
      [{ ...base, mode: 'mainnet' }, 'mode'],
    ] as const) {
      const w = workdir();
      writeFileSync(
        `${w.evidence}.journal`,
        line(header) + line({ event: 'confirmed', label: 'a', signature: sig(1) }),
      );
      const r = await recover(w.evidence, {});
      expect(r.code, why).toBe(3);
      expect(r.out, why).toMatch(/journal header missing or invalid/);
      w.done();
    }
  });
  it('validates record schemas and extracts candidate signatures', () => {
    expect(recordSchemaProblem({ event: 'sent', label: 'x', signature: sig(1) })).toBeNull();
    expect(
      recordSchemaProblem({
        event: 'broadcast',
        label: 'x',
        signature: sig(1),
        blockhash: hash(1),
      }),
    ).toBeNull();
    expect(
      recordSchemaProblem({ event: 'confirmed', label: 'x', signature: sig(1), slot: '42' }),
    ).toBeNull();
    expect(recordSchemaProblem({ event: 'stopped', error: 'x' })).toBeNull();
    expect(
      recordSchemaProblem({ event: 'run-start', finalizedSlot: '7', genesisHash: 'g' }),
    ).toBeNull();
    expect(recordSchemaProblem({ event: 'sent', label: 'x', signature: 'bad' })).toBe(
      'no valid signature',
    );
    expect(recordSchemaProblem({ event: 'sent', signature: sig(1) })).toBe('no label');
    expect(
      recordSchemaProblem({ event: 'sent', label: 'x', signature: sig(1), blockhash: 'bad' }),
    ).toBe('invalid blockhash');
    expect(recordSchemaProblem({ event: 'sent', label: 'x', signature: sig(1), slot: '-1' })).toBe(
      'invalid slot',
    );
    expect(recordSchemaProblem({ event: 'run-start' })).toBe('invalid run-start record');
    expect(recordSchemaProblem({ label: 'x' })).toBe('no event');
    expect(candidateSignatures(`garbage "${sig(7)}" more ${hash(1)}`)).toEqual([sig(7)]);
  });
});

// ======================================================= F-R5-02

describe('F-R5-02 expiry is not proof of non-inclusion', () => {
  const records = [
    { event: 'confirmed', label: 'landed', signature: sig(1) },
    { event: 'broadcast', label: '(before broadcast)', signature: sig(2), blockhash: hash(2) },
  ];
  it('reproduces F-R5-02: pruned history (not found) with an expired blockhash stays unresolved without coverage evidence', async () => {
    const w = workdir();
    journal(w.evidence, records, null); // no run-start record: the run's slots are not bounded
    const r = await recover(w.evidence, {
      chain: new Map([[sig(1), FINAL_OK]]),
      firstAvailable: 0,
    });
    expect(stateOf(r.out, sig(2))).toBe('expired-inclusion-unknown');
    expect(r.code).toBe(1);
    expect(r.out).toMatch(/outcome: UNRESOLVED/);
    // Future landing is judged at finalized (@solana/kit omits `finalized`, the RPC default).
    expect(r.commitments.length).toBeGreaterThan(0);
    expect(r.commitments.every((c) => c === 'finalized' || c === 'undefined')).toBe(true);
    w.done();
  });
  it('history pruned after the run started: not proven', async () => {
    const w = workdir();
    journal(w.evidence, records, 10n);
    const r = await recover(w.evidence, {
      chain: new Map([[sig(1), FINAL_OK]]),
      firstAvailable: 11,
    });
    expect(stateOf(r.out, sig(2))).toBe('expired-inclusion-unknown');
    expect(r.code).toBe(1);
    w.done();
  });
  it('history coverage but no signature of the run found through history search: not proven', async () => {
    const w = workdir();
    journal(w.evidence, [records[1] ?? {}], 10n);
    const r = await recover(w.evidence, { firstAvailable: 0 });
    expect(stateOf(r.out, sig(2))).toBe('expired-inclusion-unknown');
    expect(r.code).toBe(1);
    w.done();
  });
  it('coverage from before the run, another signature found, blockhash invalid at finalized: still unresolved (Rev7, F-R6-01)', async () => {
    const w = workdir();
    journal(w.evidence, records, 10n);
    const r = await recover(w.evidence, {
      chain: new Map([[sig(1), FINAL_OK]]),
      firstAvailable: 10,
    });
    // Revision 6 resolved this as not-included; history indicators are diagnostics only now.
    expect(stateOf(r.out, sig(2))).toBe('expired-inclusion-unknown');
    expect(r.code).toBe(1);
    expect(r.out).toMatch(/outcome: UNRESOLVED/);
    expect(r.out).toMatch(/history diagnostics \(not proof of inclusion or non-inclusion\)/);
    w.done();
  });
  it('a blockhash still valid at finalized keeps the signature unresolved (it may still land)', async () => {
    const w = workdir();
    journal(w.evidence, records, 10n);
    const r = await recover(w.evidence, {
      chain: new Map([[sig(1), FINAL_OK]]),
      valid: new Set([hash(2)]),
    });
    expect(stateOf(r.out, sig(2))).toBe('not-found-may-still-land');
    expect(r.code).toBe(1);
    w.done();
  });
  it('recovery never sends, signs or rebroadcasts anything', async () => {
    const w = workdir();
    journal(w.evidence, records, 10n);
    const r = await recover(w.evidence, { chain: new Map([[sig(1), FINAL_OK]]) });
    expect([...new Set(r.methods)].sort()).toEqual([
      'getFirstAvailableBlock',
      'getSignatureStatuses',
      'isBlockhashValid',
    ]);
    w.done();
  });
});

// ======================================================= F-R5-03

describe('F-R5-03 incomplete or malformed RPC answers', () => {
  it('validates cardinality and structure of signature statuses', () => {
    const ok = { confirmationStatus: 'finalized', err: null, slot: 1 };
    expect(validateStatuses([ok, null], 2)).toEqual([
      { confirmationStatus: 'finalized', err: null },
      null,
    ]);
    expect(() => validateStatuses([ok], 2)).toThrow(/1 results for 2 signatures/);
    expect(() => validateStatuses([ok, null, null], 2)).toThrow(RpcResponseInvalid);
    expect(() => validateStatuses({ value: [] }, 0)).toThrow(/not an array/);
    expect(() => validateStatuses([{ confirmationStatus: 'finalized' }], 1)).toThrow(/malformed/);
    expect(() => validateStatuses([{ err: null }], 1)).toThrow(/malformed/);
    expect(() => validateStatuses([{ err: null, confirmationStatus: 'rooted' }], 1)).toThrow(
      /malformed/,
    );
    expect(() => validateStatuses([7], 1)).toThrow(/malformed/);
  });
  it('reproduces F-R5-03: an omitted status is never read as an explicit null', async () => {
    const w = workdir();
    journal(w.evidence, [
      { event: 'broadcast', label: 'a', signature: sig(6), blockhash: hash(6) },
      { event: 'broadcast', label: 'b', signature: sig(7), blockhash: hash(7) },
    ]);
    const r = await recover(w.evidence, {
      statuses: (req) =>
        req.slice(0, 1).map(() => ({
          slot: 900,
          confirmations: null,
          err: null,
          status: { Ok: null },
          confirmationStatus: 'finalized',
        })),
    });
    expect(stateOf(r.out, sig(7))).toBe('rpc-response-invalid');
    expect(stateOf(r.out, sig(6))).toBe('rpc-response-invalid'); // the whole answer is rejected
    expect(r.out).toMatch(/1 results for 2 signatures/);
    expect(r.out).not.toMatch(/^(not-included|expired-inclusion-unknown)\s/m);
    expect(r.code).toBe(1);
    w.done();
  });
  it('a non-boolean blockhash validity is rejected, not taken as expired', async () => {
    const w = workdir();
    journal(w.evidence, [
      { event: 'broadcast', label: 'a', signature: sig(8), blockhash: hash(8) },
    ]);
    const r = await recover(w.evidence, { blockhashValue: () => 'no' });
    expect(stateOf(r.out, sig(8))).toBe('rpc-response-invalid');
    expect(r.code).toBe(1);
    w.done();
  });
  it('an invalid answer is retried and a later valid answer resolves the signature', async () => {
    let calls = 0;
    const rpc: RecoveryRpc = {
      statuses: (s) => {
        calls += 1;
        return Promise.resolve(
          calls === 1 ? [] : s.map(() => ({ confirmationStatus: 'finalized', err: null })),
        );
      },
      blockhashValid: () => Promise.resolve(false),
    };
    const out = await reconcile(
      collectSignatures({ journal: [{ event: 'sent', label: 'x', signature: sig(1) }] }),
      rpc,
      { waitMs: 5_000, intervalMs: 1 },
    );
    expect(out[0]?.state).toBe('finalized-succeeded');
    expect(calls).toBe(2);
  });
});

// ======================================================= F-R5-04

describe('F-R5-04 missing evidence and vacuous completeness', () => {
  it('reproduces F-R5-04: no snapshot and no journal is EVIDENCE_MISSING, without contacting the cluster', async () => {
    const w = workdir();
    const r = await recover(w.evidence, {});
    expect(r.code).toBe(3);
    expect(r.out).toMatch(/outcome: EVIDENCE_MISSING/);
    expect(r.methods).toEqual([]);
    w.done();
  });
  it('reproduces F-R5-04: a valid header-only journal is EMPTY_RUN (exit 4), not COMPLETE', async () => {
    const w = workdir();
    journal(w.evidence, []);
    const r = await recover(w.evidence, {});
    expect(r.code).toBe(4);
    expect(r.out).toMatch(/evidence completeness: VERIFIED/);
    expect(r.out).toMatch(/outcome: EMPTY_RUN/);
    const expected = await recover(w.evidence, {}, ['--expect-confirmed', '1']);
    expect(expected.code).toBe(1);
    w.done();
  });
  it('reproduces F-R5-04: a snapshot without its journal cannot establish completeness', async () => {
    const w = workdir();
    reserveEvidence(w.evidence, HEADER).close();
    const r = await recover(w.evidence, {});
    expect(r.code).toBe(3);
    expect(r.out).toMatch(/NOT ESTABLISHED \(journal missing\)/);
    w.done();
  });
  it('reproduces F-R5-04: an empty journal file is not an empty run', async () => {
    const w = workdir();
    reserveEvidence(w.evidence, HEADER).close();
    writeFileSync(`${w.evidence}.journal`, '');
    const r = await recover(w.evidence, {});
    expect(r.code).toBe(3);
    expect(r.out).toMatch(/journal empty \(no header\)/);
    w.done();
  });
  it('reproduces F-R5-04: snapshot signatures absent from the journal are reconciled but prevent COMPLETE', async () => {
    const w = workdir();
    journal(w.evidence, [{ event: 'confirmed', label: 'a', signature: sig(1) }]);
    writeFileSync(
      w.evidence,
      JSON.stringify({
        ...HEADER,
        incomplete: true,
        journal: [{ event: 'sent', label: 'b', signature: sig(8) }],
      }),
    );
    const r = await recover(w.evidence, {
      chain: new Map([
        [sig(1), FINAL_OK],
        [sig(8), FINAL_OK],
      ]),
    });
    expect(r.code).toBe(3);
    expect(r.out).toMatch(/1 snapshot signatures absent from the journal/);
    expect(r.out).toMatch(new RegExp(`finalized-succeeded\\s+${sig(8)} b \\[snapshot only\\]`));
    w.done();
  });
  it('a journal without a header and no snapshot: the network is unknown, nothing is reconciled', async () => {
    const w = workdir();
    writeFileSync(`${w.evidence}.journal`, line({ event: 'sent', label: 'a', signature: sig(1) }));
    const r = await recover(w.evidence, {});
    expect(r.code).toBe(3);
    expect(r.out).toMatch(/journal header missing or invalid/);
    expect(r.out).toMatch(new RegExp(`not-reconciled\\s+${sig(1)}`));
    expect(r.methods).toEqual([]);
    w.done();
  });
  it('legitimate recovery from a valid journal without the snapshot is still COMPLETE', async () => {
    const w = workdir();
    journal(w.evidence, [{ event: 'confirmed', label: 'a', signature: sig(1) }]);
    rmSync(w.evidence);
    const r = await recover(w.evidence, { chain: new Map([[sig(1), FINAL_OK]]) }, [
      '--expect-confirmed',
      '1',
    ]);
    expect(r.code).toBe(0);
    expect(r.out).toMatch(/snapshot readable: false/);
    expect(r.out).toMatch(/outcome: COMPLETE/);
    w.done();
  });
  it('defines the outcome from evidence completeness first, then reconciliation', () => {
    const verified = { completenessProblems: [], snapshotReadable: true, journalPresent: true };
    const r = (state: Reconciled['state']): Reconciled => ({
      signature: 's',
      label: 'l',
      confirmed: false,
      blockhash: null,
      events: [],
      state,
      err: null,
    });
    expect(
      recoveryOutcome({ ...verified, snapshotReadable: false, journalPresent: false }, [], 0),
    ).toBe('EVIDENCE_MISSING');
    expect(
      recoveryOutcome({ ...verified, completenessProblems: ['x'] }, [r('finalized-succeeded')], 0),
    ).toBe('EVIDENCE_INCOMPLETE');
    expect(recoveryOutcome(verified, [], 0)).toBe('EMPTY_RUN');
    expect(recoveryOutcome(verified, [], 1)).toBe('UNRESOLVED');
    expect(
      recoveryOutcome(verified, [r('finalized-succeeded'), r('expired-inclusion-unknown')], 0),
    ).toBe('UNRESOLVED');
    expect(recoveryOutcome(verified, [r('finalized-succeeded'), r('finalized-failed')], 1)).toBe(
      'COMPLETE',
    );
    expect(recoveryOutcome(verified, [r('finalized-failed')], 1)).toBe('UNRESOLVED');
  });
});

// ======================================================= broadcast paths

describe('every acceptance broadcast path goes through the guard', () => {
  it('the acceptance tool has no unguarded transport and no direct send', () => {
    const src = readFileSync(join(REG, 'devnet/acceptance-devnet.ts'), 'utf8');
    expect(src).not.toMatch(/\.sendTransaction\(/);
    expect(src.match(/createSolanaRpc\(/g)).toHaveLength(1);
    expect(src).toMatch(/broadcastGuard\.guard\(createSolanaRpc\(url\)\)/);
    expect(src.match(/fromKitRpc\(/g)).toHaveLength(1);
    expect(src).toMatch(/broadcastGuard\.guard\(fromKitRpc\(kit\)\)/);
    expect(src).toMatch(/const env = \{ args, kit, rpc, events: \[\] \}/); // the raw sends' transports are the guarded ones
    // The run-start record is durable before the client is created and anything is broadcast.
    expect(src.indexOf("event: 'run-start'")).toBeLessThan(
      src.indexOf('const clientRpc = broadcastGuard.guard('),
    );
    const raw = readFileSync(join(REG, 'integration/raw.ts'), 'utf8');
    expect(raw.match(/\.sendTransaction\(/g)).toHaveLength(1);
    expect(raw).toMatch(/await env\.kit\s+\.sendTransaction\(wire/);
  });
  it('a raw send persists before its first broadcast and its rebroadcast is refused after a failure', async () => {
    const payer = await createKeyPairSignerFromPrivateKeyBytes(new Uint8Array(32).fill(3));
    let failure: string | null = null;
    const order: string[] = [];
    const guard = createBroadcastGuard({
      failure: () => failure,
      beforeBroadcast: (id) => order.push(`persist ${id.signature.slice(0, 6)}`),
    });
    const inner = {
      getLatestBlockhash: () => ({
        send: () => Promise.resolve({ value: { blockhash: hash(1), lastValidBlockHeight: 100n } }),
      }),
      sendTransaction: () => ({
        send: () => {
          order.push('send');
          failure ??= 'signature journal: ENOSPC'; // the next persistence fails right after this broadcast
          return Promise.resolve('sig');
        },
      }),
      getSignatureStatuses: () => ({ send: () => Promise.resolve({ value: [null] }) }),
    };
    const kit = guard.guard(inner);
    const env = { kit, rpc: guard.guard({}) } as unknown as Parameters<typeof sendRaw>[0];
    const ix = {
      programAddress: address('11111111111111111111111111111111'),
      accounts: [],
      data: new Uint8Array([2, 0, 0, 0]),
    };
    await expect(sendRaw(env, payer, [ix], 'raw')).rejects.toBeInstanceOf(BroadcastRefused);
    expect(order).toHaveLength(2);
    expect(order[0]).toMatch(/^persist /);
    expect(order[1]).toBe('send'); // the rebroadcast (and the status read) never reached the network
  }, 10_000);
});
