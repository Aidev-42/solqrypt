// M5.6 P5 Rev5 regression tests (offline, deterministic: no network, no cluster).
// F-R4-01 descriptor ownership after the rename; F-R4-02 temporary-file cleanup limited to files
// the writer created; F-R4-03 fail closed before the next broadcast (broadcast guard, with the
// real registry client on the in-memory ledger); F-R4-04 reconciliation of every recorded
// signature; F-R4-05 execution status distinct from finalization. Each `reproduces …` test is a
// reproduction that revision 4 fails (see tooling/demonstrate/probe-rev4.ts and the live probe).
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

import {
  address,
  appendTransactionMessageInstruction,
  createKeyPairSignerFromPrivateKeyBytes,
  createTransactionMessage,
  getBase58Decoder,
  getBase64EncodedWireTransaction,
  pipe,
  setTransactionMessageFeePayerSigner,
  setTransactionMessageLifetimeUsingBlockhash,
  signTransactionMessageWithSigners,
  type Blockhash,
} from '@solana/kit';
import { describe, expect, it } from 'vitest';

import { BroadcastRefused, createBroadcastGuard, wireIdentity } from '../devnet/broadcast-guard.ts';
import { kitFetchTx } from '../devnet/chain.ts';
import { checkDeploymentTransactions, LABELS } from '../devnet/deploy-instructions.ts';
import { reserveEvidence } from '../devnet/evidence-io.ts';
import {
  classify,
  collectSignatures,
  reconcile,
  type RecordedSignature,
  type RecoveryRpc,
  type StatusLike,
} from '../devnet/recover-signatures.ts';
import { verifyTransactions } from '../devnet/verify-evidence.ts';
import { decodeTransactionError } from '../src/errors.js';
import type { RegistryEvent } from '../src/transactions.js';
import {
  newClient,
  newLedger,
  syntheticAuthorizer,
  syntheticPublicKey,
  testSigner,
} from './helpers/common.js';

const REG = resolve(import.meta.dirname, '..');
const CHILD = join(REG, 'test/helpers/evidence-fault-child.ts');
type Rec = Record<string, unknown>;

function runFault(scenario: string): Rec {
  const dir = mkdtempSync(join(tmpdir(), `sq-rev5-${scenario}-`));
  const child = spawnSync(process.execPath, [CHILD, scenario, dir], {
    encoding: 'utf8',
    timeout: 60_000,
  });
  expect(child.error).toBeUndefined();
  expect(child.status, child.stderr).toBe(0);
  const path = join(dir, 'result.json');
  const result = existsSync(path) ? (JSON.parse(readFileSync(path, 'utf8')) as Rec) : {};
  rmSync(dir, { recursive: true, force: true });
  return result;
}

// ======================================================= F-R4-01 descriptor ownership

describe('F-R4-01 descriptor ownership after the rename', () => {
  it('F-R4-01: rename retains descriptor ownership (directory flush fault where supported)', () => {
    const r = runFault('directory-fsync-after-rename');
    const windows = process.platform === 'win32';
    expect(r['fdScope']).toBe(windows ? 'writer-tracked' : 'process-wide');
    expect(r['directoryFlushes']).toBe(windows ? 0 : 1);
    expect(r['error']).toBe(windows ? '' : 'EIO');
    expect(r['snapshot']).toEqual({ n: 2 }); // the new snapshot is in place
    expect(r['afterWrite']).toBe(r['beforeWrite']); // the new file's descriptor replaced the old pin
    expect(r['afterNext']).toBe(r['beforeWrite']); // the reservation keeps working
    expect(r['leakedAfterClose']).toBe(0);
  });
});

// ======================================================= F-R4-02 temporary-file cleanup

describe('F-R4-02 temporary files: only the writer’s own file is ever removed', () => {
  it('reproduces F-R4-02: a pre-existing file at the revision 4 temporary name is kept', () => {
    const r = runFault('revision4-temporary-name-taken');
    expect(r['kept']).toBe(true);
    expect(r['snapshot']).toEqual({ n: 1 });
  });
  it('a file created at the chosen temporary path just before the open is kept; another name is used', () => {
    const r = runFault('temporary-path-taken');
    expect(r['sentinels']).toBe(1);
    expect(r['kept']).toBe(1);
    expect(r['snapshot']).toEqual({ n: 1 });
  });
  it('if every attempt collides, the update fails and every foreign file is kept', () => {
    const r = runFault('temporary-path-always-taken');
    expect(r['error']).toBe('EEXIST');
    expect(r['sentinels']).toBe(5);
    expect(r['kept']).toBe(5);
    expect(r['snapshot']).toEqual({ n: 1 }); // the previous snapshot is untouched
  });
  it('temporary names are unpredictable and cleanup is bound to the created file', () => {
    const io = readFileSync(join(REG, 'devnet', 'evidence-io.ts'), 'utf8');
    expect(io).toMatch(
      /\.tmp-\$\{String\(process\.pid\)\}-\$\{String\(temporaryCounter\)\}-\$\{randomBytes\(8\)\.toString\('hex'\)\}/,
    );
    expect(io).toMatch(
      /!renamed && fd !== undefined && createdIno !== undefined && pinnedAt\(fd, temporary\)/,
    );
  });
});

// ======================================================= F-R4-03 fail closed

const b58 = getBase58Decoder();
async function signedWire(
  seed: number,
  blockhashSeed: number,
): Promise<{ wire: string; blockhash: string }> {
  const signer = await createKeyPairSignerFromPrivateKeyBytes(new Uint8Array(32).fill(seed));
  const blockhash = b58.decode(new Uint8Array(32).fill(blockhashSeed));
  const message = pipe(
    createTransactionMessage({ version: 0 }),
    (m) => setTransactionMessageFeePayerSigner(signer, m),
    (m) =>
      setTransactionMessageLifetimeUsingBlockhash(
        { blockhash: blockhash as Blockhash, lastValidBlockHeight: 99n },
        m,
      ),
    (m) =>
      appendTransactionMessageInstruction(
        {
          programAddress: address('11111111111111111111111111111111'),
          accounts: [],
          data: new Uint8Array([2, 0, 0, 0]),
        },
        m,
      ),
  );
  const tx = await signTransactionMessageWithSigners(message);
  return { wire: getBase64EncodedWireTransaction(tx), blockhash };
}

describe('F-R4-03 fail closed before the next broadcast', () => {
  it('decodes the signature and recent blockhash of a signed wire transaction', async () => {
    const { wire, blockhash } = await signedWire(7, 9);
    const id = wireIdentity(wire);
    expect(id.blockhash).toBe(blockhash);
    expect(id.signature).toMatch(/^[1-9A-HJ-NP-Za-km-z]{86,88}$/);
  });
  it('persists before every first broadcast, once per signature, and refuses everything after a failure', async () => {
    const order: string[] = [];
    let failure: string | null = null;
    const guard = createBroadcastGuard({
      failure: () => failure,
      beforeBroadcast: (id) => order.push(`persist ${id.signature.slice(0, 6)}`),
    });
    const inner = {
      sendTransaction: (wire: string) => {
        order.push(`send ${wireIdentity(wire).signature.slice(0, 6)}`);
        return Promise.resolve('ok');
      },
      getBlockHeight: () => Promise.resolve(1n),
    };
    const rpc = guard.guard(inner);
    const a = await signedWire(1, 1);
    const b = await signedWire(2, 1);
    await rpc.sendTransaction(a.wire);
    await rpc.sendTransaction(a.wire); // rebroadcast: persisted once
    await rpc.getBlockHeight();
    const sa = wireIdentity(a.wire).signature.slice(0, 6);
    expect(order).toEqual([`persist ${sa}`, `send ${sa}`, `send ${sa}`]);
    failure = 'journal: ENOSPC';
    expect(() => rpc.sendTransaction(b.wire)).toThrow(BroadcastRefused);
    expect(() => rpc.sendTransaction(a.wire)).toThrow(BroadcastRefused); // no rebroadcast either
    expect(() => rpc.getBlockHeight()).toThrow(BroadcastRefused); // no read either
    expect(order).toHaveLength(3);
    expect(guard.broadcasts()).toBe(2);
  });
  it('a failed persistence of the signature refuses that broadcast; a snapshot failure while persisting too', async () => {
    let failure: string | null = null;
    let sent = 0;
    const send = (wire: string): number => (wire.length > 0 ? (sent += 1) : sent);
    const first = (await signedWire(3, 2)).wire;
    const second = (await signedWire(4, 2)).wire;
    const rpc = createBroadcastGuard({
      failure: () => failure,
      beforeBroadcast: () => {
        throw new Error('ENOSPC');
      },
    }).guard({ sendTransaction: send });
    expect(() => rpc.sendTransaction(first)).toThrow(/could not be persisted: ENOSPC/);
    const rpc2 = createBroadcastGuard({
      failure: () => failure,
      beforeBroadcast: () => {
        failure = 'snapshot: EIO'; // journaled, but the snapshot failed
      },
    }).guard({ sendTransaction: send });
    expect(() => rpc2.sendTransaction(second)).toThrow(/fail closed\): snapshot: EIO/);
    expect(sent).toBe(0);
  });

  // The real registry client over the in-memory ledger, through the guard: a multi-transaction
  // operation (the 11-transaction enrollment) whose persistence fails part-way.
  async function enrollWithFailure(
    failAt: (broadcast: number, events: readonly RegistryEvent[]) => string | null,
    fromEvent = false,
  ): Promise<{ landed: number; receivedAfterFailure: number; error: unknown; persisted: number }> {
    const { ledger } = await newLedger();
    const owner = await testSigner('owner/rev5/fail-closed');
    const payer = await testSigner('payer');
    ledger.fund(owner.address);
    ledger.fund(payer.address);
    let failure: string | null = null;
    let persisted = 0;
    let receivedAtFailure = -1;
    const events: RegistryEvent[] = [];
    const guard = createBroadcastGuard({
      failure: () => failure,
      beforeBroadcast: () => {
        const f = fromEvent ? null : failAt(persisted + 1, events);
        if (f !== null) {
          failure = f;
          receivedAtFailure = ledger.received.length;
          throw new Error(f);
        }
        persisted += 1;
      },
    });
    const client = await newClient(guard.guard(ledger), {
      onEvent: (e) => {
        events.push(e);
        if (fromEvent && failure === null) {
          const f = failAt(persisted, events);
          if (f !== null) {
            failure = f;
            receivedAtFailure = ledger.received.length;
          }
        }
      },
    });
    let error: unknown = null;
    try {
      await client.enroll({
        owner,
        payer,
        authorizer: syntheticAuthorizer(await syntheticPublicKey('rev5')),
      });
    } catch (e) {
      error = e;
    }
    return {
      landed: ledger.landed.size,
      receivedAfterFailure: receivedAtFailure < 0 ? -1 : ledger.received.length - receivedAtFailure,
      error,
      persisted,
    };
  }

  it('reproduces F-R4-03: a journal failure before the third broadcast stops the enrollment with 0 further broadcasts', async () => {
    const r = await enrollWithFailure((n) => (n === 3 ? 'signature journal: ENOSPC' : null));
    expect(r.error).toBeInstanceOf(Error);
    expect(r.landed).toBe(2); // the two persisted transactions only
    expect(r.receivedAfterFailure).toBe(0); // nothing reached the ledger after the failure
    expect(r.persisted).toBe(2);
  });
  it('reproduces F-R4-03: a failure recorded from a client event (after a confirmation) stops before the next broadcast', async () => {
    const r = await enrollWithFailure(
      (_n, events) =>
        events.filter((e) => e.type === 'transaction-confirmed').length === 1
          ? 'evidence snapshot: EIO'
          : null,
      true,
    );
    expect(r.error).toBeInstanceOf(Error);
    expect(r.landed).toBe(1);
    expect(r.receivedAfterFailure).toBe(0);
  });
  it('without a failure the same enrollment completes through the guard (11 transactions, each persisted first)', async () => {
    const r = await enrollWithFailure(() => null);
    expect(r.error).toBeNull();
    expect(r.landed).toBe(11);
    expect(r.persisted).toBe(11);
  });
  it('the acceptance tool sends everything through the guard and journals before broadcast', () => {
    const src = readFileSync(join(REG, 'devnet', 'acceptance-devnet.ts'), 'utf8');
    expect(src).toMatch(/const kit = broadcastGuard\.guard\(createSolanaRpc\(url\)\);/);
    expect(src).toMatch(/const rpc = broadcastGuard\.guard\(fromKitRpc\(kit\)\);/);
    expect(src).toMatch(/const clientRpc = broadcastGuard\.guard\(/);
    expect(src).toMatch(
      /record\(\{ event: 'broadcast', label: '\(before broadcast\)', \.\.\.id \}\);\s+assertPersisted\(\);/,
    );
    expect(src).not.toMatch(/createSolanaRpc\(url\)(?!\))/); // no unguarded transport
  });
});

// ======================================================= F-R4-04 / F-R4-05 recovery

const sig = (n: number) =>
  b58.decode(Uint8Array.from({ length: 64 }, (_, i) => (n * 41 + i * 7 + 1) & 255));
const hash = (n: number) =>
  b58.decode(Uint8Array.from({ length: 32 }, (_, i) => (n * 13 + i * 3 + 5) & 255));
const FAIL = { InstructionError: [0, { Custom: 6 }] };

describe('F-R4-04 / F-R4-05 reconciliation of every recorded signature', () => {
  it('classifies finalization and execution separately', () => {
    expect(classify({ confirmationStatus: 'finalized', err: null }, null)).toBe(
      'finalized-succeeded',
    );
    expect(classify({ confirmationStatus: 'finalized', err: FAIL }, null)).toBe('finalized-failed');
    expect(classify({ confirmationStatus: 'confirmed', err: null }, null)).toBe(
      'pending-not-finalized',
    );
    expect(classify({ confirmationStatus: 'processed', err: FAIL }, null)).toBe(
      'pending-not-finalized',
    );
    // Rev6 (F-R5-02): expiry alone is not proof of non-inclusion.
    expect(classify(null, false)).toBe('expired-inclusion-unknown');
    // Rev7 (F-R6-01): no history argument can turn expiry into non-inclusion any more.
    expect(classify.length).toBe(2);
    expect(classify(null, true)).toBe('not-found-may-still-land');
    expect(classify(null, null)).toBe('unknown-no-blockhash');
  });
  it('reconciles sent-only, pending, unknown, expired and failed signatures, not only confirmed ones', async () => {
    const list: RecordedSignature[] = collectSignatures({
      journal: [
        { event: 'broadcast', label: '(before broadcast)', signature: sig(2), blockhash: hash(1) },
        { event: 'sent', label: 'upload key 1/2', signature: sig(2) },
        { event: 'broadcast', label: '(before broadcast)', signature: sig(3), blockhash: hash(2) },
        { event: 'broadcast', label: '(before broadcast)', signature: sig(4), blockhash: hash(3) },
        { event: 'sent', label: 'pending one', signature: sig(5) },
        { event: 'sent', label: 'failed one', signature: sig(6) },
        { event: 'sent', label: 'never seen, no blockhash', signature: sig(7) },
      ],
    });
    expect(list.find((s) => s.signature === sig(2))?.label).toBe('upload key 1/2');
    const statuses = new Map<string, StatusLike | null>([
      [sig(2), { confirmationStatus: 'finalized', err: null }], // sent only, finalized before the crash
      [sig(3), null], // not found, blockhash expired
      [sig(4), null], // not found, blockhash still valid
      [sig(5), { confirmationStatus: 'confirmed', err: null }],
      [sig(6), { confirmationStatus: 'finalized', err: FAIL }],
      [sig(7), null],
    ]);
    const rpc: RecoveryRpc = {
      statuses: (s) => Promise.resolve(s.map((x) => statuses.get(x) ?? null)),
      blockhashValid: (h) => Promise.resolve(h === hash(3)),
    };
    const out = await reconcile(list, rpc, { waitMs: 0 });
    expect(Object.fromEntries(out.map((r) => [r.label, r.state]))).toEqual({
      'upload key 1/2': 'finalized-succeeded',
      '(before broadcast)': 'not-found-may-still-land', // the last one with this label (sig 4)
      'pending one': 'pending-not-finalized',
      'failed one': 'finalized-failed',
      'never seen, no blockhash': 'unknown-no-blockhash',
    });
    // Rev6 (F-R5-02): no history coverage evidence in this stub, so expiry stays unresolved.
    expect(out.find((r) => r.signature === sig(3))?.state).toBe('expired-inclusion-unknown');
    expect(out.find((r) => r.signature === sig(6))?.err).toEqual(FAIL);
  });
  it('re-reads unresolved signatures until they settle or the wait ends', async () => {
    let reads = 0;
    const rpc: RecoveryRpc = {
      statuses: () => {
        reads += 1;
        return Promise.resolve([
          reads < 3
            ? { confirmationStatus: 'confirmed', err: null }
            : { confirmationStatus: 'finalized', err: null },
        ]);
      },
      blockhashValid: () => Promise.resolve(true),
    };
    const list = collectSignatures({ journal: [{ event: 'sent', label: 'x', signature: sig(1) }] });
    const out = await reconcile(list, rpc, { waitMs: 5_000, intervalMs: 1 });
    expect(out[0]?.state).toBe('finalized-succeeded');
    expect(reads).toBe(3);
  });

  async function recoverCli(
    cases: [number, string[], StatusLike | null, number | null][],
    valid: number[],
    expect_ = 0,
  ): Promise<{ code: number | null; stdout: string }> {
    const statuses = new Map(cases.map(([n, , st]) => [sig(n), st] as const));
    const server = createServer((req, res) => {
      let body = '';
      req.on('data', (c: Buffer) => (body += c.toString()));
      req.on('end', () => {
        const m = JSON.parse(body) as { id: number; method: string; params: unknown[] };
        let result: unknown = null;
        if (m.method === 'getSignatureStatuses') {
          result = {
            context: { slot: 1000 },
            value: (m.params[0] as string[]).map((s) => {
              const st = statuses.get(s) ?? null;
              return st === null
                ? null
                : {
                    slot: 900,
                    confirmations: null,
                    err: st.err,
                    status: st.err === null ? { Ok: null } : { Err: st.err },
                    confirmationStatus: st.confirmationStatus,
                  };
            }),
          };
        } else if (m.method === 'isBlockhashValid') {
          result = { context: { slot: 1000 }, value: valid.some((v) => hash(v) === m.params[0]) };
        } else if (m.method === 'getFirstAvailableBlock') {
          result = 0; // Rev6: the node's history starts at slot 0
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
    const dir = mkdtempSync(join(tmpdir(), 'sq-rev5-recover-'));
    const evidence = join(dir, 'evidence.json');
    const r = reserveEvidence(
      evidence,
      // The acceptance tool's placeholder (Rev6 validates the journal header against it).
      {
        tool: 'solqrypt-devnet-acceptance',
        version: 2,
        mode: 'rehearsal-localnet',
        programId: '11111111111111111111111111111111',
      },
      { journal: true },
    );
    // Rev6: the run-start record (lower bound of the run's slots) lets recovery prove
    // non-inclusion when the node's history covers the run.
    r.append({ event: 'run-start', finalizedSlot: 10n });
    for (const [n, events, , blockhash] of cases) {
      for (const event of events) {
        r.append({
          event,
          label: `case ${String(n)}`,
          signature: sig(n),
          ...(blockhash === null ? {} : { blockhash: hash(blockhash) }),
        });
      }
    }
    r.close();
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
        '--expect-confirmed',
        String(expect_),
      ],
      { stdio: ['ignore', 'pipe', 'pipe'] },
    );
    let stdout = '';
    child.stdout.on('data', (c: Buffer) => (stdout += c.toString()));
    const code = await new Promise<number | null>((res) => {
      child.on('exit', (c) => {
        res(c);
      });
    });
    server.close();
    rmSync(dir, { recursive: true, force: true });
    return { code, stdout };
  }

  it('reproduces F-R4-04 and F-R4-05: the revision 4 case set is INCOMPLETE, with every state and the failure shown', async () => {
    const { code, stdout } = await recoverCli(
      [
        [1, ['sent', 'confirmed'], { confirmationStatus: 'finalized', err: null }, null],
        [2, ['sent'], { confirmationStatus: 'finalized', err: null }, null],
        [3, ['sent'], null, null],
        [4, ['sent'], { confirmationStatus: 'confirmed', err: null }, null],
        [5, ['sent', 'confirmed'], { confirmationStatus: 'finalized', err: FAIL }, null],
        [6, ['sent'], { confirmationStatus: 'finalized', err: FAIL }, null],
      ],
      [],
    );
    expect(code).toBe(1);
    const state = (n: number) =>
      stdout
        .split('\n')
        .find((l) => l.includes(sig(n)))
        ?.split(/\s+/)[0];
    expect([1, 2, 3, 4, 5, 6].map(state)).toEqual([
      'finalized-succeeded',
      'finalized-succeeded', // sent only, reconciled
      'unknown-no-blockhash',
      'pending-not-finalized',
      'finalized-failed', // never counted as success
      'finalized-failed',
    ]);
    expect(stdout).toMatch(/execution error: \{"InstructionError":\["?0"?,\{"Custom":"?6"?\}\]\}/);
    // Rev6: the outcome is named explicitly (UNRESOLVED, exit 1).
    expect(stdout).toMatch(/outcome: UNRESOLVED — 2 recorded signatures unresolved/);
    expect(stdout).not.toMatch(/outcome: COMPLETE/);
  });
  it('is COMPLETE only when every recorded signature is resolved (failed ones included); an expired one stays unresolved', async () => {
    const { code, stdout } = await recoverCli(
      [
        [1, ['broadcast', 'sent', 'confirmed'], { confirmationStatus: 'finalized', err: null }, 1],
        [3, ['broadcast', 'sent'], { confirmationStatus: 'finalized', err: FAIL }, 3],
      ],
      [],
      1,
    );
    expect(code).toBe(0);
    expect(stdout).toMatch(
      /outcome: COMPLETE — evidence complete and every recorded signature resolved/,
    );
    // Rev7 (F-R6-01): an expired signature (can never land) is never resolved as non-included,
    // even when the node's history indicators cover the run.
    const expired = await recoverCli(
      [
        [1, ['broadcast', 'sent', 'confirmed'], { confirmationStatus: 'finalized', err: null }, 1],
        [2, ['broadcast'], null, 2],
        [3, ['broadcast', 'sent'], { confirmationStatus: 'finalized', err: FAIL }, 3],
      ],
      [],
      1,
    );
    expect(expired.code).toBe(1);
    expect(expired.stdout).toMatch(/expired-inclusion-unknown/);
    expect(expired.stdout).toMatch(/outcome: UNRESOLVED — 1 recorded signatures unresolved/);
    expect(expired.stdout).not.toMatch(/outcome: COMPLETE/);
  });
  it('a valid blockhash keeps a missing signature unresolved; too few successes is INCOMPLETE', async () => {
    const a = await recoverCli([[1, ['broadcast'], null, 1]], [1]);
    expect(a.code).toBe(1);
    expect(a.stdout).toMatch(/not-found-may-still-land/);
    const b = await recoverCli(
      [[1, ['sent', 'confirmed'], { confirmationStatus: 'finalized', err: FAIL }, null]],
      [],
      1,
    );
    expect(b.code).toBe(1);
    expect(b.stdout).toMatch(/0 finalized and succeeded, expected at least 1/);
  });
});

// ======================================================= F-R4-05 execution status elsewhere

describe('F-R4-05 finalization is not successful execution', () => {
  async function fetched(meta: unknown) {
    const { wire } = await signedWire(5, 5);
    const stub = {
      getTransaction: () => ({
        send: () => Promise.resolve({ slot: 77n, meta, transaction: [wire, 'base64'] }),
      }),
    };
    return kitFetchTx(stub as never)('x');
  }
  it('reproduces F-R4-05b: a finalized transaction without metadata has an unknown execution status', async () => {
    const tx = await fetched(null);
    expect(tx?.executionKnown).toBe(false);
    const ok = await fetched({ err: null, fee: 5000n, computeUnitsConsumed: 150n });
    expect(ok?.executionKnown).toBe(true);
    expect(ok?.err).toBeNull();
    const failed = await fetched({ err: FAIL, fee: 5000n, computeUnitsConsumed: 150n });
    expect(failed?.err).toEqual(FAIL);
  });
  it('verification separates success, expected failure and unknown status', async () => {
    const recorded = (error: unknown) => ({
      signature: sig(1),
      slot: '77',
      feeLamports: '5000',
      computeUnits: '150',
      bytes: 200,
      error,
    });
    const chain = (err: unknown, executionKnown = true) => ({
      slot: 77n,
      fee: 5000n,
      computeUnits: 150n,
      err,
      executionKnown,
      bytes: 200,
      accountKeys: [],
    });
    const run = (rec: unknown, ch: unknown) =>
      verifyTransactions(() => Promise.resolve(ch as never), [rec as never], false);
    expect(await run(recorded(null), chain(null))).toEqual([]); // success as recorded
    expect(await run(recorded(decodeTransactionError(FAIL)), chain(FAIL))).toEqual([]); // expected negative test stays classified
    expect(
      (await run(recorded(decodeTransactionError(FAIL)), chain(null))).map((m) => m.reason),
    ).toContain('transaction result differs from the recorded result');
    expect((await run(recorded(null), chain(FAIL))).map((m) => m.reason)).toContain(
      'transaction result differs from the recorded result',
    );
    expect((await run(recorded(null), chain(null, false))).map((m) => m.reason)).toContain(
      'execution status unavailable (no transaction metadata at finalized)',
    );
  });
  it('reproduces F-R4-05c: a failed loader Write does not count as written bytes', () => {
    const LOADER = 'BPFLoaderUpgradeab1e11111111111111111111111';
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
    const cat = (...p: Uint8Array[]) => Uint8Array.from(p.flatMap((x) => [...x]));
    const ix = (accounts: string[], data: Uint8Array) => ({ programId: LOADER, accounts, data });
    const write = (o: number, n: number) =>
      ix([BUFFER, AUTH], cat(u32(1), u32(o), u64(BigInt(n)), BIN.subarray(o, o + n)));
    const txs = (failedError: unknown, executionKnown = true) => [
      {
        signature: 'create',
        label: LABELS.create,
        instructions: [ix([BUFFER, AUTH], u32(0))],
        error: null,
      },
      { signature: 'w0', label: LABELS.write, instructions: [write(0, 916)], error: null },
      {
        signature: 'w916',
        label: LABELS.write,
        instructions: [write(916, 916)],
        error: failedError,
        executionKnown,
      },
      { signature: 'w1832', label: LABELS.write, instructions: [write(1832, 168)], error: null },
      {
        signature: 'deploy',
        label: LABELS.deploy,
        instructions: [
          ix(
            ['payer', PDATA, PROGRAM, BUFFER, 'rent', 'clock', 'system', AUTH],
            cat(u32(2), u64(2000n)),
          ),
        ],
        error: null,
      },
    ];
    const expectation = { programId: PROGRAM, buffer: BUFFER, programData: PDATA, binary: BIN };
    expect(checkDeploymentTransactions(txs(null), expectation)).toEqual([]);
    const failed = checkDeploymentTransactions(
      txs({ InstructionError: [0, 'AccountDataTooSmall'] }),
      expectation,
    ).join('; ');
    expect(failed).toMatch(/execution failed; its instructions do not count/);
    expect(failed).toMatch(/916 of 2000 bytes of the binary unwritten/);
    const unknown = checkDeploymentTransactions(txs(null, false), expectation).join('; ');
    expect(unknown).toMatch(/execution status unknown; its instructions do not count/);
  });
});
