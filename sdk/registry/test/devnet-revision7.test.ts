// M5.6 P5 Rev7 regression tests (offline, deterministic: loopback JSON-RPC stub, no cluster).
// F-R6-01: a single RPC node can report an invalid blockhash at `finalized`, a null status with
// history search, a first available block before the run start and an indexed status for
// another transaction of the run, while its transaction-status index misses a landed
// transaction. None of this establishes non-inclusion: expiry and history indicators are
// diagnostics only, and only a finalized status resolves a signature. The `reproduces …` test is
// the reproduction that revision 6 fails (tooling/demonstrate/probe-rev6.ts).
import { spawn } from 'node:child_process';
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

import { getBase58Decoder } from '@solana/kit';
import { describe, expect, it } from 'vitest';

import { reserveEvidence } from '../devnet/evidence-io.ts';
import {
  classify,
  collectSignatures,
  historyDiagnostics,
  reconcile,
  RESOLVED_STATES,
  type Reconciled,
  type RecoveryRpc,
} from '../devnet/recover-signatures.ts';

const REG = resolve(import.meta.dirname, '..');
const b58 = getBase58Decoder();
const sig = (n: number) =>
  b58.decode(Uint8Array.from({ length: 64 }, (_, i) => (n * 41 + i * 7 + 1) & 255));
const hash = (n: number) =>
  b58.decode(Uint8Array.from({ length: 32 }, (_, i) => (n * 13 + i * 3 + 5) & 255));
// The acceptance tool's reservation placeholder, exactly as acceptance-devnet.ts passes it.
const HEADER = {
  tool: 'solqrypt-devnet-acceptance',
  version: 2,
  mode: 'rehearsal-localnet',
  programId: '11111111111111111111111111111111',
};
const A = sig(1); // landed, indexed
const B = sig(2); // landed (finalized on chain), absent from the node's incomplete index

interface Node {
  /** Signatures the node's transaction-status index returns (all finalized, no error). */
  indexed: Set<string>;
  /** getFirstAvailableBlock result (a value, or 'error' for a JSON-RPC error). */
  firstAvailable: unknown;
}

/** Runs recover-signatures against a loopback node; returns exit code, output and requests. */
async function recover(
  evidence: string,
  node: Node,
): Promise<{ code: number | null; out: string; methods: string[]; history: boolean[] }> {
  const methods: string[] = [];
  const history: boolean[] = [];
  const server = createServer((req, res) => {
    let body = '';
    req.on('data', (c: Buffer) => (body += c.toString()));
    req.on('end', () => {
      const m = JSON.parse(body) as { id: number; method: string; params: unknown[] };
      methods.push(m.method);
      let reply: Record<string, unknown> = { result: null };
      if (m.method === 'getSignatureStatuses') {
        const opts = m.params[1] as { searchTransactionHistory?: boolean } | undefined;
        history.push(opts?.searchTransactionHistory === true);
        reply = {
          result: {
            context: { slot: 1000 },
            value: (m.params[0] as string[]).map((s) =>
              node.indexed.has(s)
                ? {
                    slot: 900,
                    confirmations: null,
                    err: null,
                    status: { Ok: null },
                    confirmationStatus: 'finalized',
                  }
                : null,
            ),
          },
        };
      } else if (m.method === 'isBlockhashValid') {
        reply = { result: { context: { slot: 1000 }, value: false } };
      } else if (m.method === 'getFirstAvailableBlock') {
        reply =
          node.firstAvailable === 'error'
            ? { error: { code: -32001, message: 'unavailable' } }
            : { result: node.firstAvailable };
      }
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ jsonrpc: '2.0', id: m.id, ...reply }));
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
  return { code, out, methods, history };
}

/** A clean run journal: run-start, A broadcast and confirmed, B broadcast and sent. */
function runEvidence(runStart: bigint | null = 10n): { evidence: string; done: () => void } {
  const dir = mkdtempSync(join(tmpdir(), 'sq-rev7-'));
  const evidence = join(dir, 'evidence.json');
  const r = reserveEvidence(evidence, HEADER, { journal: true });
  if (runStart !== null) r.append({ event: 'run-start', finalizedSlot: runStart });
  r.append({ event: 'broadcast', label: '(before broadcast)', signature: A, blockhash: hash(1) });
  r.append({ event: 'confirmed', label: 'tx A', signature: A, slot: 900n });
  r.append({ event: 'broadcast', label: '(before broadcast)', signature: B, blockhash: hash(2) });
  r.append({ event: 'sent', label: 'tx B', signature: B });
  r.close();
  return {
    evidence,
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

describe('F-R6-01 history indicators are not proof of non-inclusion', () => {
  it('reproduces F-R6-01: a landed transaction missing from an incomplete index stays unresolved although every revision 6 condition holds', async () => {
    const w = runEvidence(10n);
    // Every revision 6 condition: B null with history search, blockhash invalid at finalized,
    // first available block 0 <= run-start 10, A of the same run indexed.
    const r = await recover(w.evidence, { indexed: new Set([A]), firstAvailable: 0 });
    expect(r.history.every((h) => h)).toBe(true);
    expect(stateOf(r.out, A)).toBe('finalized-succeeded');
    expect(stateOf(r.out, B)).toBe('expired-inclusion-unknown');
    expect(r.out).not.toMatch(/not-included/);
    expect(r.code).toBe(1);
    expect(r.out).toMatch(/evidence completeness: VERIFIED/);
    expect(r.out).toMatch(/signature reconciliation: 1 of 2 readable signatures resolved/);
    expect(r.out).toMatch(
      /history diagnostics \(not proof of inclusion or non-inclusion\): first available block 0; run start slot 10; run signatures returned by the node's history search 1 of 2/,
    );
    expect(r.out).toMatch(
      /outcome: UNRESOLVED — 1 recorded signatures unresolved; 1 can no longer land but their historical inclusion cannot be established from this node \(waiting will not resolve them\): maintainer decision required, never re-sign or rebroadcast them$/m,
    );
    expect(r.out).not.toMatch(/outcome: COMPLETE/);
    w.done();
  });
  it('the same run with a complete index is COMPLETE: only a finalized status resolves', async () => {
    const w = runEvidence(10n);
    const r = await recover(w.evidence, { indexed: new Set([A, B]), firstAvailable: 0 });
    expect(stateOf(r.out, B)).toBe('finalized-succeeded');
    expect(r.code).toBe(0);
    expect(r.out).toMatch(/outcome: COMPLETE/);
    // No expired signature: the diagnostic request is not even made.
    expect(r.methods).not.toContain('getFirstAvailableBlock');
    expect(r.out).not.toMatch(/history diagnostics/);
    w.done();
  });
  it('no combination of history indicators changes the state or the outcome', async () => {
    for (const [runStart, firstAvailable, shown] of [
      [10n, 0, '0'],
      [10n, 10, '10'],
      [10n, 11, '11'],
      [null, 0, '0'],
      [10n, 'error', 'unknown'],
      [10n, 'x', 'unknown'],
      [10n, -1, 'unknown'],
    ] as const) {
      const w = runEvidence(runStart);
      const r = await recover(w.evidence, { indexed: new Set([A]), firstAvailable });
      const label = `run-start ${String(runStart)}, first available ${String(firstAvailable)}`;
      expect(stateOf(r.out, B), label).toBe('expired-inclusion-unknown');
      expect(r.code, label).toBe(1);
      expect(r.out, label).toMatch(
        new RegExp(
          `first available block ${shown}; run start slot ${runStart === null ? 'unknown' : '10'};`,
        ),
      );
      w.done();
    }
  }, 30_000);
  it('an index that returns nothing of the run: unresolved, never resolved by expiry', async () => {
    const w = runEvidence(10n);
    const r = await recover(w.evidence, { indexed: new Set(), firstAvailable: 0 });
    expect(stateOf(r.out, A)).toBe('expired-inclusion-unknown');
    expect(stateOf(r.out, B)).toBe('expired-inclusion-unknown');
    expect(r.code).toBe(1);
    expect(r.out).toMatch(/history search 0 of 2/);
    w.done();
  });
  it('recovery only reads: no send, sign or rebroadcast request', async () => {
    const w = runEvidence(10n);
    const r = await recover(w.evidence, { indexed: new Set([A]), firstAvailable: 0 });
    expect([...new Set(r.methods)].sort()).toEqual([
      'getFirstAvailableBlock',
      'getSignatureStatuses',
      'isBlockhashValid',
    ]);
    w.done();
  });
  it('classify has no history input; only finalized states are resolved', () => {
    expect(classify.length).toBe(2);
    expect(classify(null, false)).toBe('expired-inclusion-unknown');
    expect([...RESOLVED_STATES].sort()).toEqual(['finalized-failed', 'finalized-succeeded']);
  });
  it('reconcile never consults the history indicators', async () => {
    let firstCalls = 0;
    const rpc: RecoveryRpc = {
      statuses: (s) => Promise.resolve(s.map(() => null)),
      blockhashValid: () => Promise.resolve(false),
      firstAvailableBlock: () => {
        firstCalls += 1;
        return Promise.resolve(0);
      },
    };
    const out = await reconcile(
      collectSignatures({
        journal: [{ event: 'broadcast', label: 'x', signature: B, blockhash: hash(2) }],
      }),
      rpc,
      { waitMs: 0 },
    );
    expect(out[0]?.state).toBe('expired-inclusion-unknown');
    expect(firstCalls).toBe(0);
  });
  it('formats the diagnostics without drawing conclusions', () => {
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
      historyDiagnostics(5n, 7n, [r('finalized-succeeded'), r('expired-inclusion-unknown')]),
    ).toBe(
      "history diagnostics (not proof of inclusion or non-inclusion): first available block 5; run start slot 7; run signatures returned by the node's history search 1 of 2",
    );
    expect(historyDiagnostics(null, null, [r('expired-inclusion-unknown')])).toMatch(
      /first available block unknown; run start slot unknown; .* 0 of 1$/,
    );
  });
  it('no tool or runbook offers non-inclusion as a resolved state (rehearse-local.sh checks its absence)', () => {
    const dir = join(REG, 'devnet');
    for (const f of readdirSync(dir).filter((n) => /\.(ts|md)$/.test(n))) {
      const text = readFileSync(join(dir, f), 'utf8');
      expect(text, f).not.toMatch(/`not-included`|'not-included'|expired-not-landed/);
    }
  });
});
