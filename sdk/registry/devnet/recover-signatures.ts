/**
 * Recovery of an interrupted acceptance run: reconciles every signature the run recorded, read
 * from its signature journal (`<evidence>.journal`, append-only, checksummed records) and its
 * evidence snapshot, against the cluster, and says separately whether the evidence itself is
 * complete. Read-only (getSignatureStatuses, isBlockhashValid, getFirstAvailableBlock); nothing
 * is signed, re-signed or sent, and nothing is ever rebroadcast.
 *
 * Two separate questions (F-R5-01, F-R5-04):
 *  1. Evidence completeness: is the journal present, with a valid header consistent with the
 *     snapshot and this file, every record intact and schema-valid, and every signature of the
 *     snapshot also in the journal? Only then can "every recorded signature" be known.
 *  2. Signature reconciliation: what happened to each signature that could be read (from valid
 *     records, the snapshot, and, unverified, from the text of damaged records)?
 *
 * States of a signature (finalization is never taken as success; expiry and RPC history
 * indicators are never taken as proof of non-inclusion, F-R5-02, F-R6-01):
 *   finalized-succeeded        finalized, executed without error                      resolved
 *   finalized-failed           finalized, execution FAILED (error shown)              resolved
 *   expired-inclusion-unknown  not found and can no longer land (its blockhash is invalid at
 *                              `finalized`), but whether it landed earlier cannot be
 *                              established: a node's transaction-status index can be
 *                              incomplete even when it covers the run           unresolved
 *   pending-not-finalized      seen, not finalized yet                                unresolved
 *   not-found-may-still-land   not found, blockhash still valid at `finalized`        unresolved
 *   unknown-no-blockhash       not found, no blockhash recorded                       unresolved
 *   rpc-response-invalid       the node's answer was missing, short or malformed      unresolved
 * Unresolved signatures are re-read for up to --wait-seconds (default 60). Non-inclusion is
 * never a resolved state: a signature is resolved only by a finalized status. History
 * indicators (the node's first available block, the run-start slot, how many of the run's
 * signatures the node's index returned) are printed as diagnostics only.
 *
 * Outcomes and exit status:
 *   0 COMPLETE             evidence complete, every recorded signature resolved, at least one
 *                          recorded, and at least N finalized-succeeded (--expect-confirmed N)
 *   1 UNRESOLVED           evidence complete, but a signature is unresolved or fewer than N
 *                          succeeded. Signatures left only in expired-inclusion-unknown can
 *                          no longer land; waiting will not resolve them, a maintainer
 *                          decides (never re-sign or rebroadcast them)
 *   2 REFUSED              invalid arguments or endpoint (Mainnet is refused), or not
 *                          acceptance evidence
 *   3 EVIDENCE_INCOMPLETE  evidence completeness cannot be established (missing or empty
 *     EVIDENCE_MISSING     journal, missing or inconsistent header, damaged or invalid records,
 *                          signatures only in the snapshot, or no evidence at all); every
 *                          readable signature is still reconciled and shown
 *   4 EMPTY_RUN            evidence complete and no transaction was recorded: the run
 *                          broadcast nothing (every broadcast is journaled before it is sent)
 *
 *   node sdk/registry/devnet/recover-signatures.ts --evidence FILE [--url URL]
 *        [--expect-confirmed N] [--wait-seconds S]
 *
 * Without --url, the endpoint of the evidence's mode is used (Devnet:
 * https://api.devnet.solana.com; rehearsals: --url is required, loopback only).
 */
import { existsSync, readFileSync } from 'node:fs';
import { basename } from 'node:path';
import { pathToFileURL } from 'node:url';

import {
  address as toAddress,
  blockhash as toBlockhash,
  createSolanaRpc,
  signature as toSignature,
} from '@solana/kit';
import { RegistryError } from '@solqrypt/registry';

import { assertProfileEndpoint, profileFor, type RunMode } from './common.ts';
import { journalPathOf, readJournal } from './evidence-io.ts';

interface JournalEntry {
  readonly event: string;
  readonly label: string;
  readonly signature: string;
  readonly blockhash?: string | null;
}

interface IncompleteEvidence {
  readonly tool?: string | undefined;
  readonly mode?: string | undefined;
  readonly programId?: string | undefined;
  readonly incomplete?: boolean;
  readonly journal?: readonly JournalEntry[];
  readonly transactions?: readonly { readonly signature: string; readonly label: string }[];
}

function arg(argv: readonly string[], name: string): string | undefined {
  const i = argv.indexOf(`--${name}`);
  return i >= 0 ? argv[i + 1] : undefined;
}

const MODES: readonly RunMode[] = ['devnet', 'rehearsal-devnet-elf', 'rehearsal-localnet'];
const ACCEPTANCE_TOOL = 'solqrypt-devnet-acceptance';
/**
 * The acceptance evidence format version. The journal header is the journal tag and evidence
 * name followed by the acceptance tool's placeholder (`{tool, version, mode, programId}`), whose
 * `version` (the evidence format, 2) takes the header's `version` field.
 */
const ACCEPTANCE_EVIDENCE_VERSION = 2;
const HEADER_KEYS = new Set(['journal', 'version', 'evidence', 'tool', 'mode', 'programId']);

export interface RecordedSignature {
  readonly signature: string;
  readonly label: string;
  /** A confirmation was recorded (journal event or recorded transaction). */
  readonly confirmed: boolean;
  /** Recent blockhash recorded before broadcast, if any. */
  readonly blockhash: string | null;
  /** Journal events recorded for it. */
  readonly events: readonly string[];
}

const PRE_BROADCAST_LABEL = '(before broadcast)';

/** Every signature of an evidence file, whatever was recorded for it, in first-seen order. */
export function collectSignatures(evidence: IncompleteEvidence): RecordedSignature[] {
  const out = new Map<string, RecordedSignature>();
  const add = (sig: string, label: string, event: string, blockhash: string | null) => {
    const prev = out.get(sig);
    out.set(sig, {
      signature: sig,
      label: prev === undefined || prev.label === PRE_BROADCAST_LABEL ? label : prev.label,
      confirmed: (prev?.confirmed ?? false) || event === 'confirmed',
      blockhash: prev?.blockhash ?? blockhash,
      events: [...(prev?.events ?? []), event],
    });
  };
  for (const j of evidence.journal ?? []) {
    add(j.signature, j.label, j.event, typeof j.blockhash === 'string' ? j.blockhash : null);
  }
  for (const t of evidence.transactions ?? []) {
    add(t.signature, t.label, 'confirmed', null);
  }
  return [...out.values()];
}

// ---------------------------------------------------------------- journal schema (F-R5-01)

const SIGNATURE_EVENTS = new Set(['broadcast', 'sent', 'confirmed', 'failed']);

function isSignatureText(v: unknown): v is string {
  if (typeof v !== 'string') {
    return false;
  }
  try {
    toSignature(v);
    return true;
  } catch {
    return false;
  }
}

function isAddressText(v: unknown): v is string {
  if (typeof v !== 'string') {
    return false;
  }
  try {
    toAddress(v);
    return true;
  } catch {
    return false;
  }
}

function isBlockhashText(v: unknown): v is string {
  if (typeof v !== 'string') {
    return false;
  }
  try {
    toBlockhash(v);
    return true;
  } catch {
    return false;
  }
}

const isSlotText = (v: unknown) =>
  (typeof v === 'string' && /^\d{1,20}$/.test(v)) ||
  (typeof v === 'number' && Number.isSafeInteger(v) && v >= 0);

function onlyKeys(r: Record<string, unknown>, allowed: readonly string[]): boolean {
  return Object.keys(r).every((k) => allowed.includes(k));
}

/** Why a checksum-valid journal record is not schema-valid, or null if it is. */
export function recordSchemaProblem(r: Record<string, unknown>): string | null {
  const event = r['event'];
  if (typeof event !== 'string') {
    return 'no event';
  }
  if (SIGNATURE_EVENTS.has(event)) {
    if (!onlyKeys(r, ['event', 'label', 'signature', 'slot', 'blockhash'])) {
      return 'unexpected fields';
    }
    if (typeof r['label'] !== 'string') {
      return 'no label';
    }
    if (!isSignatureText(r['signature'])) {
      return 'no valid signature';
    }
    if (r['slot'] !== undefined && !isSlotText(r['slot'])) {
      return 'invalid slot';
    }
    if (
      r['blockhash'] !== undefined &&
      r['blockhash'] !== null &&
      !isBlockhashText(r['blockhash'])
    ) {
      return 'invalid blockhash';
    }
    return null;
  }
  if (event === 'stopped') {
    return onlyKeys(r, ['event', 'error']) && typeof r['error'] === 'string'
      ? null
      : 'invalid stop record';
  }
  if (event === 'run-start') {
    return onlyKeys(r, ['event', 'finalizedSlot', 'genesisHash']) &&
      isSlotText(r['finalizedSlot']) &&
      (r['genesisHash'] === undefined || typeof r['genesisHash'] === 'string')
      ? null
      : 'invalid run-start record';
  }
  return `unknown event "${event}"`;
}

/** Signature-shaped strings in a damaged record's text (unverified candidates). */
export function candidateSignatures(text: string): string[] {
  return [...new Set(text.match(/[1-9A-HJ-NP-Za-km-z]{64,88}/g) ?? [])].filter(isSignatureText);
}

export interface EvidenceAssessment {
  readonly snapshotReadable: boolean;
  readonly snapshot: IncompleteEvidence | null;
  readonly journalPresent: boolean;
  readonly header: Record<string, unknown> | null;
  /** Schema-valid signature records of the journal. */
  readonly journalEntries: readonly JournalEntry[];
  readonly runStartSlot: bigint | null;
  readonly damagedLines: readonly number[];
  readonly invalidRecords: readonly { readonly line: number; readonly reason: string }[];
  /** Signatures read from damaged or invalid records (unverified). */
  readonly candidates: readonly string[];
  /** Signatures found only in the snapshot, not in the journal. */
  readonly snapshotOnly: readonly string[];
  /** Why completeness cannot be established (empty = verified). */
  readonly completenessProblems: readonly string[];
  readonly tool: string | undefined;
  readonly mode: string | undefined;
}

/** Reads and checks the snapshot and the journal of `evidencePath` (no network). */
export function assessEvidenceFiles(evidencePath: string): EvidenceAssessment {
  const problems: string[] = [];
  let snapshot: IncompleteEvidence | null = null;
  if (existsSync(evidencePath)) {
    try {
      const v = JSON.parse(readFileSync(evidencePath, 'utf8')) as unknown;
      if (typeof v === 'object' && v !== null && !Array.isArray(v)) {
        snapshot = v;
      }
    } catch {
      snapshot = null;
    }
  }
  const journalPath = journalPathOf(evidencePath);
  const journalPresent = existsSync(journalPath);
  let header: Record<string, unknown> | null = null;
  const journalEntries: JournalEntry[] = [];
  const damagedLines: number[] = [];
  const invalidRecords: { line: number; reason: string }[] = [];
  const candidates = new Set<string>();
  let runStartSlot: bigint | null = null;
  if (!journalPresent) {
    problems.push(
      snapshot === null ? 'no evidence: neither snapshot nor journal' : 'journal missing',
    );
  } else {
    const read = readJournal(journalPath);
    for (const d of read.invalid) {
      damagedLines.push(d.line);
      candidateSignatures(d.text).forEach((c) => candidates.add(c));
    }
    if (!read.startsWithSeparator && read.entries.length + read.invalid.length > 0) {
      problems.push('journal does not start with a record separator');
    }
    const [first, ...rest] = read.entries;
    const firstLine = Math.min(...[...read.entries, ...read.invalid].map((e) => e.line));
    const h = first?.record;
    const headerOk =
      h !== undefined &&
      first?.line === firstLine &&
      h['journal'] === 'solqrypt-signature-journal' &&
      h['version'] === ACCEPTANCE_EVIDENCE_VERSION &&
      h['tool'] === ACCEPTANCE_TOOL &&
      isAddressText(h['programId']) &&
      Object.keys(h).every((k) => HEADER_KEYS.has(k)) &&
      typeof h['mode'] === 'string' &&
      (MODES as readonly string[]).includes(h['mode']);
    if (read.entries.length + read.invalid.length === 0) {
      problems.push('journal empty (no header)');
    } else if (!headerOk) {
      problems.push('journal header missing or invalid');
    } else {
      header = h;
      if (h['evidence'] !== basename(evidencePath)) {
        problems.push(`journal header names another evidence file ("${String(h['evidence'])}")`);
      }
    }
    for (const e of headerOk ? rest : read.entries) {
      const reason =
        e.record['journal'] !== undefined ? 'second header' : recordSchemaProblem(e.record);
      if (reason !== null) {
        invalidRecords.push({ line: e.line, reason });
        candidateSignatures(JSON.stringify(e.record)).forEach((c) => candidates.add(c));
        continue;
      }
      const event = e.record['event'] as string;
      if (SIGNATURE_EVENTS.has(event)) {
        journalEntries.push(e.record as unknown as JournalEntry);
      } else if (event === 'run-start') {
        if (runStartSlot !== null) {
          invalidRecords.push({ line: e.line, reason: 'second run-start record' });
        } else {
          runStartSlot = BigInt(e.record['finalizedSlot'] as string | number);
        }
      }
    }
    if (damagedLines.length > 0) {
      problems.push(
        `${String(damagedLines.length)} damaged journal records (lines ${damagedLines.join(', ')})`,
      );
    }
    if (invalidRecords.length > 0) {
      problems.push(
        `${String(invalidRecords.length)} schema-invalid journal records (${invalidRecords.map((r) => `line ${String(r.line)}: ${r.reason}`).join('; ')})`,
      );
    }
  }
  // Snapshot consistency.
  if (snapshot !== null) {
    if (snapshot.tool !== ACCEPTANCE_TOOL) {
      problems.push('snapshot is not acceptance evidence');
    }
    if (header !== null) {
      for (const k of ['tool', 'mode', 'programId'] as const) {
        const hv = header[k];
        const sv = snapshot[k];
        if (hv !== undefined && sv !== undefined && hv !== sv) {
          problems.push(`snapshot and journal header disagree on ${k}`);
        }
      }
    }
  }
  const journaled = new Set(journalEntries.map((e) => e.signature));
  const snapshotSigs = snapshot === null ? [] : collectSignatures(snapshot).map((s) => s.signature);
  const snapshotOnly = snapshotSigs.filter((s) => !journaled.has(s) && isSignatureText(s));
  if (journalPresent && snapshotOnly.length > 0) {
    problems.push(`${String(snapshotOnly.length)} snapshot signatures absent from the journal`);
  }
  for (const s of snapshotSigs) {
    if (!isSignatureText(s)) {
      problems.push('snapshot holds an invalid signature');
      break;
    }
  }
  journaled.forEach((s) => candidates.delete(s));
  return {
    snapshotReadable: snapshot !== null,
    snapshot,
    journalPresent,
    header,
    journalEntries,
    runStartSlot,
    damagedLines,
    invalidRecords,
    candidates: [...candidates],
    snapshotOnly,
    completenessProblems: problems,
    tool: (header?.['tool'] as string | undefined) ?? snapshot?.tool,
    mode: (header?.['mode'] as string | undefined) ?? snapshot?.mode,
  };
}

/**
 * The evidence to recover from: the snapshot (if readable) merged with the journal (if present);
 * journal records come first, then snapshot entries not already journaled. (Kept for callers of
 * revision 4; the recovery itself uses assessEvidenceFiles.)
 */
export function loadRecoverable(evidencePath: string): {
  evidence: IncompleteEvidence;
  journalRecords: number;
  invalidJournalLines: readonly number[];
  snapshotReadable: boolean;
} {
  let snapshot: IncompleteEvidence = {};
  let snapshotReadable = false;
  try {
    snapshot = JSON.parse(readFileSync(evidencePath, 'utf8')) as IncompleteEvidence;
    snapshotReadable = true;
  } catch {
    // a damaged or missing snapshot: the journal alone is used
  }
  const journalPath = journalPathOf(evidencePath);
  if (!existsSync(journalPath)) {
    return { evidence: snapshot, journalRecords: 0, invalidJournalLines: [], snapshotReadable };
  }
  const { records, invalidLines } = readJournal(journalPath);
  const header = records[0] ?? {};
  const entries = records.filter(
    (r): r is Record<string, unknown> & JournalEntry =>
      typeof r['signature'] === 'string' && typeof r['event'] === 'string',
  );
  return {
    evidence: {
      tool: snapshot.tool ?? (header['tool'] as string | undefined),
      mode: snapshot.mode ?? (header['mode'] as string | undefined),
      incomplete: snapshot.incomplete ?? true,
      journal: [...entries, ...(snapshot.journal ?? [])],
      transactions: snapshot.transactions ?? [],
    },
    journalRecords: entries.length,
    invalidJournalLines: invalidLines,
    snapshotReadable,
  };
}

// ---------------------------------------------------------------- reconciliation

export type RecoveryState =
  | 'finalized-succeeded'
  | 'finalized-failed'
  | 'expired-inclusion-unknown'
  | 'pending-not-finalized'
  | 'not-found-may-still-land'
  | 'unknown-no-blockhash'
  | 'rpc-response-invalid';

export const RESOLVED_STATES: ReadonlySet<RecoveryState> = new Set([
  'finalized-succeeded',
  'finalized-failed',
]);

export interface StatusLike {
  readonly confirmationStatus?: string | null;
  readonly err: unknown;
}

/**
 * State of one signature from its status (null = explicitly not found) and whether its recent
 * blockhash is still valid at `finalized` (null = no blockhash recorded). Finalization alone is
 * never success (the execution error decides). Expiry is never non-inclusion, whatever the
 * node's history indicators say (F-R5-02, F-R6-01): only a finalized status resolves.
 */
export function classify(status: StatusLike | null, blockhashValid: boolean | null): RecoveryState {
  if (status !== null) {
    if (status.confirmationStatus === 'finalized') {
      return status.err === null ? 'finalized-succeeded' : 'finalized-failed';
    }
    return 'pending-not-finalized';
  }
  if (blockhashValid === null) {
    return 'unknown-no-blockhash';
  }
  if (blockhashValid) {
    return 'not-found-may-still-land';
  }
  return 'expired-inclusion-unknown';
}

export interface RecoveryRpc {
  /** Statuses with transaction-history search, one entry per signature, in order. */
  statuses(signatures: readonly string[]): Promise<unknown>;
  /** Whether the blockhash is still valid at the `finalized` commitment. */
  blockhashValid(blockhash: string): Promise<unknown>;
  /** Lowest slot of the node's available history: a diagnostic, never proof (F-R6-01). */
  firstAvailableBlock?(): Promise<unknown>;
}

/** A missing, short, extra or malformed RPC answer (never read as an explicit null, F-R5-03). */
export class RpcResponseInvalid extends Error {
  override readonly name = 'RpcResponseInvalid';
}

const CONFIRMATION_STATUSES = new Set(['processed', 'confirmed', 'finalized']);

/** Validates a getSignatureStatuses value for `count` requested signatures. */
export function validateStatuses(value: unknown, count: number): (StatusLike | null)[] {
  if (!Array.isArray(value)) {
    throw new RpcResponseInvalid('signature statuses: not an array');
  }
  if (value.length !== count) {
    throw new RpcResponseInvalid(
      `signature statuses: ${String(value.length)} results for ${String(count)} signatures`,
    );
  }
  return value.map((v: unknown, i): StatusLike | null => {
    if (v === null) {
      return null;
    }
    if (
      typeof v !== 'object' ||
      !('err' in v) ||
      !('confirmationStatus' in v) ||
      typeof v.confirmationStatus !== 'string' ||
      !CONFIRMATION_STATUSES.has(v.confirmationStatus)
    ) {
      throw new RpcResponseInvalid(`signature statuses: result ${String(i)} is malformed`);
    }
    return { confirmationStatus: v.confirmationStatus, err: v.err };
  });
}

export interface Reconciled extends RecordedSignature {
  readonly state: RecoveryState;
  readonly err: unknown;
  /** Why the state is rpc-response-invalid, if it is. */
  readonly rpcProblem?: string;
}

/** Reconciles every listed signature; unresolved ones are re-read until `waitMs` elapses. */
export async function reconcile(
  list: readonly RecordedSignature[],
  rpc: RecoveryRpc,
  options: { waitMs: number; intervalMs?: number } = { waitMs: 0 },
): Promise<Reconciled[]> {
  const result = new Map<string, Reconciled>();
  const deadline = Date.now() + options.waitMs;
  const unresolved = () =>
    list.filter((s) => {
      const r = result.get(s.signature);
      return r === undefined || !RESOLVED_STATES.has(r.state);
    });
  for (;;) {
    const open = unresolved();
    for (let i = 0; i < open.length; i += 200) {
      const batch = open.slice(i, i + 200);
      let statuses: (StatusLike | null)[];
      try {
        statuses = validateStatuses(
          await rpc.statuses(batch.map((s) => s.signature)),
          batch.length,
        );
      } catch (error) {
        const why = error instanceof Error ? error.message : String(error);
        for (const s of batch) {
          result.set(s.signature, {
            ...s,
            state: 'rpc-response-invalid',
            err: null,
            rpcProblem: why,
          });
        }
        continue;
      }
      for (const [n, s] of batch.entries()) {
        const status = statuses[n] ?? null; // validated: index n exists
        let valid: boolean | null = null;
        let problem: string | undefined;
        if (status === null && s.blockhash !== null) {
          try {
            const v = await rpc.blockhashValid(s.blockhash);
            if (typeof v !== 'boolean') {
              throw new RpcResponseInvalid('blockhash validity: not a boolean');
            }
            valid = v;
          } catch (error) {
            problem = error instanceof Error ? error.message : String(error);
          }
        }
        result.set(
          s.signature,
          problem === undefined
            ? { ...s, state: classify(status, valid), err: status?.err ?? null }
            : { ...s, state: 'rpc-response-invalid', err: null, rpcProblem: problem },
        );
      }
    }
    if (unresolved().length === 0 || Date.now() >= deadline) {
      break;
    }
    await new Promise((r) => setTimeout(r, options.intervalMs ?? 1000));
  }
  return list.map(
    (s) => result.get(s.signature) ?? { ...s, state: 'rpc-response-invalid', err: null },
  );
}

// ---------------------------------------------------------------- history diagnostics (F-R6-01)

/**
 * The node's history indicators, as one line of diagnostics. They describe the node, not the
 * run: a node can report a first available block before the run and index other signatures of
 * the run while its transaction-status index misses a landed transaction. They never change a
 * state or an outcome.
 */
export function historyDiagnostics(
  firstAvailableBlock: unknown,
  runStartSlot: bigint | null,
  reconciled: readonly Reconciled[],
): string {
  const first =
    (typeof firstAvailableBlock === 'bigint' || typeof firstAvailableBlock === 'number') &&
    BigInt(firstAvailableBlock) >= 0n
      ? String(firstAvailableBlock)
      : 'unknown';
  const indexed = reconciled.filter(
    (r) =>
      r.state === 'finalized-succeeded' ||
      r.state === 'finalized-failed' ||
      r.state === 'pending-not-finalized',
  ).length;
  return `history diagnostics (not proof of inclusion or non-inclusion): first available block ${first}; run start slot ${runStartSlot === null ? 'unknown' : String(runStartSlot)}; run signatures returned by the node's history search ${String(indexed)} of ${String(reconciled.length)}`;
}

// ---------------------------------------------------------------- outcome (F-R5-04)

export type RecoveryOutcome =
  'COMPLETE' | 'UNRESOLVED' | 'EVIDENCE_INCOMPLETE' | 'EVIDENCE_MISSING' | 'EMPTY_RUN';

export const EXIT_CODES: Readonly<Record<RecoveryOutcome, number>> = {
  COMPLETE: 0,
  UNRESOLVED: 1,
  EVIDENCE_INCOMPLETE: 3,
  EVIDENCE_MISSING: 3,
  EMPTY_RUN: 4,
};

/** The recovery outcome from the evidence assessment and the reconciliation. */
export function recoveryOutcome(
  assessment: Pick<
    EvidenceAssessment,
    'completenessProblems' | 'snapshotReadable' | 'journalPresent'
  >,
  reconciled: readonly Reconciled[],
  expectedSucceeded: number,
): RecoveryOutcome {
  if (!assessment.snapshotReadable && !assessment.journalPresent) {
    return 'EVIDENCE_MISSING';
  }
  if (assessment.completenessProblems.length > 0) {
    return 'EVIDENCE_INCOMPLETE';
  }
  const succeeded = reconciled.filter((r) => r.state === 'finalized-succeeded').length;
  if (reconciled.length === 0) {
    return expectedSucceeded > 0 ? 'UNRESOLVED' : 'EMPTY_RUN';
  }
  const open = reconciled.some((r) => !RESOLVED_STATES.has(r.state));
  return open || succeeded < expectedSucceeded ? 'UNRESOLVED' : 'COMPLETE';
}

const jsonText = (v: unknown) =>
  JSON.stringify(v, (_k, x: unknown) => (typeof x === 'bigint' ? x.toString() : x));

async function main(argv: readonly string[]): Promise<number> {
  const evidencePath = arg(argv, 'evidence');
  if (evidencePath === undefined) {
    throw new RegistryError('INVALID_ARGUMENT', 'missing --evidence');
  }
  const expectArg = arg(argv, 'expect-confirmed');
  const expected = expectArg === undefined ? 0 : Number(expectArg);
  if (!Number.isSafeInteger(expected) || expected < 0) {
    throw new RegistryError('INVALID_ARGUMENT', '--expect-confirmed must be a count');
  }
  const waitArg = arg(argv, 'wait-seconds');
  const waitSeconds = waitArg === undefined ? 60 : Number(waitArg);
  if (!Number.isSafeInteger(waitSeconds) || waitSeconds < 0) {
    throw new RegistryError('INVALID_ARGUMENT', '--wait-seconds must be a count');
  }
  const a = assessEvidenceFiles(evidencePath);
  console.log(
    `snapshot readable: ${String(a.snapshotReadable)}; journal present: ${String(a.journalPresent)}; journal header valid: ${String(a.header !== null)}; journal signature records: ${String(a.journalEntries.length)}; damaged journal records: ${String(a.damagedLines.length)}; schema-invalid journal records: ${String(a.invalidRecords.length)}; snapshot-only signatures: ${String(a.snapshotOnly.length)}; unverified signatures from damaged records: ${String(a.candidates.length)}`,
  );
  console.log(
    a.completenessProblems.length === 0
      ? 'evidence completeness: VERIFIED'
      : `evidence completeness: NOT ESTABLISHED (${a.completenessProblems.join('; ')})`,
  );
  if (!a.snapshotReadable && !a.journalPresent) {
    console.log('outcome: EVIDENCE_MISSING — nothing to reconcile');
    return EXIT_CODES.EVIDENCE_MISSING;
  }
  if (a.snapshot?.tool !== undefined && a.snapshot.tool !== ACCEPTANCE_TOOL && a.header === null) {
    throw new RegistryError('INVALID_ARGUMENT', 'not an acceptance evidence file');
  }
  const mode = MODES.find((m) => m === a.mode);
  const modeConflict =
    a.header !== null && a.snapshot?.mode !== undefined && a.header['mode'] !== a.snapshot.mode;
  if (a.tool !== ACCEPTANCE_TOOL || mode === undefined || modeConflict) {
    // Neither a valid header nor a readable acceptance snapshot says which cluster to ask: the
    // readable signatures are listed, not reconciled.
    const readable = [
      ...a.journalEntries.map((e) => e.signature),
      ...a.snapshotOnly,
      ...a.candidates,
    ];
    for (const s of new Set(readable)) {
      console.log(`${'not-reconciled'.padEnd(26)} ${s} (network unknown)`);
    }
    console.log(
      `outcome: EVIDENCE_INCOMPLETE — the network of the run cannot be established${modeConflict ? ' (the snapshot and the journal header name different modes)' : ''}; nothing was reconciled`,
    );
    return EXIT_CODES.EVIDENCE_INCOMPLETE;
  }
  const profile = profileFor(mode);
  const url = arg(argv, 'url') ?? (profile.rehearsal ? '' : 'https://api.devnet.solana.com');
  assertProfileEndpoint(url, profile);
  const kit = createSolanaRpc(url);
  const rpc: RecoveryRpc = {
    statuses: async (sigs) =>
      (
        await kit
          .getSignatureStatuses(
            sigs.map((x) => toSignature(x)),
            { searchTransactionHistory: true },
          )
          .send()
      ).value,
    blockhashValid: async (hash) =>
      (await kit.isBlockhashValid(toBlockhash(hash), { commitment: 'finalized' }).send()).value,
    firstAvailableBlock: async () => kit.getFirstAvailableBlock().send(),
  };
  // Every readable signature: valid journal records, the snapshot, then unverified candidates.
  const journaled = collectSignatures({ journal: a.journalEntries });
  const fromSnapshot = a.snapshot === null ? [] : collectSignatures(a.snapshot);
  const known = new Set(journaled.map((s) => s.signature));
  const snapshotOnly = fromSnapshot.filter(
    (s) => !known.has(s.signature) && isSignatureText(s.signature),
  );
  const unverified: RecordedSignature[] = a.candidates.map((c) => ({
    signature: c,
    label: '(from a damaged record)',
    confirmed: false,
    blockhash: null,
    events: [],
  }));
  const list = [...journaled, ...snapshotOnly, ...unverified];
  const reconciled = await reconcile(list, rpc, { waitMs: waitSeconds * 1000 });
  const source = (s: string) =>
    known.has(s)
      ? ''
      : a.candidates.includes(s)
        ? ' [unverified: from a damaged record]'
        : ' [snapshot only]';
  for (const r of reconciled) {
    const err = r.state === 'finalized-failed' ? ` execution error: ${jsonText(r.err)}` : '';
    const rpcProblem = r.rpcProblem === undefined ? '' : ` (${r.rpcProblem})`;
    console.log(
      `${r.state.padEnd(26)} ${r.signature} ${r.label}${source(r.signature)}${err}${rpcProblem}`,
    );
  }
  const count = (state: RecoveryState) => reconciled.filter((r) => r.state === state).length;
  const open = reconciled.filter((r) => !RESOLVED_STATES.has(r.state)).length;
  console.log(
    `signature reconciliation: ${String(reconciled.length - open)} of ${String(reconciled.length)} readable signatures resolved (finalized-succeeded ${String(count('finalized-succeeded'))}, finalized-failed ${String(count('finalized-failed'))}); unresolved ${String(open)} (expired-inclusion-unknown ${String(count('expired-inclusion-unknown'))}, pending-not-finalized ${String(count('pending-not-finalized'))}, not-found-may-still-land ${String(count('not-found-may-still-land'))}, unknown-no-blockhash ${String(count('unknown-no-blockhash'))}, rpc-response-invalid ${String(count('rpc-response-invalid'))}); run start slot ${a.runStartSlot === null ? 'unknown' : String(a.runStartSlot)}`,
  );
  const expiredUnknown = count('expired-inclusion-unknown');
  if (expiredUnknown > 0) {
    // Diagnostics only: the request is made only when it can inform the maintainer.
    const first = await (rpc.firstAvailableBlock?.() ?? Promise.resolve(null)).catch(() => null);
    console.log(historyDiagnostics(first, a.runStartSlot, reconciled));
  }
  const outcome = recoveryOutcome(a, reconciled, expected);
  const succeeded = count('finalized-succeeded');
  const unknownNote =
    expiredUnknown > 0
      ? `; ${String(expiredUnknown)} can no longer land but their historical inclusion cannot be established from this node (waiting will not resolve them): maintainer decision required, never re-sign or rebroadcast them`
      : '';
  const why: Record<RecoveryOutcome, string> = {
    COMPLETE: 'evidence complete and every recorded signature resolved',
    UNRESOLVED: `${String(open)} recorded signatures unresolved${succeeded < expected ? `; ${String(succeeded)} finalized and succeeded, expected at least ${String(expected)}` : ''}${unknownNote}${open > expiredUnknown ? '; run again later before deciding anything' : ''}`,
    EVIDENCE_INCOMPLETE: `evidence completeness cannot be established; the readable signatures above are reconciled, but other signatures may exist${unknownNote}`,
    EVIDENCE_MISSING: 'no evidence',
    EMPTY_RUN: 'evidence complete and no transaction was recorded (nothing was broadcast)',
  };
  console.log(`outcome: ${outcome} — ${why[outcome]}`);
  return EXIT_CODES[outcome];
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    process.exit(await main(process.argv));
  } catch (error) {
    const code = error instanceof RegistryError ? `${error.code}: ` : '';
    console.error(`REFUSED ${code}${error instanceof Error ? error.message : String(error)}`);
    process.exit(2);
  }
}
