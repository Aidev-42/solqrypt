/**
 * Deployment transaction rules (F15) — pure, no network.
 *
 * Decodes the loader-v3 instructions of each deployment transaction and checks, against the
 * pinned binary and the deployment's own addresses, that the transactions really are one complete
 * deployment: one buffer initialisation of the buffer first; Write instructions to that buffer
 * only, each carrying exactly the bytes of the pinned binary at its offset and together covering
 * every byte; one DeployWithMaxDataLen last, naming the program and the buffer, with a maximum
 * length equal to the binary size; the same buffer authority throughout; and a recorded label per
 * transaction that matches what the transaction does. Nothing is taken from self-declared counts.
 */
import { LOADER_V3 } from './common.ts';

export interface DecodedInstruction {
  readonly programId: string;
  readonly accounts: readonly string[];
  readonly data: Uint8Array;
}

export type LoaderOp =
  | { readonly kind: 'initialize-buffer'; readonly buffer: string; readonly authority: string }
  | {
      readonly kind: 'write';
      readonly buffer: string;
      readonly authority: string;
      readonly offset: number;
      readonly bytes: Uint8Array;
    }
  | {
      readonly kind: 'deploy';
      readonly programData: string;
      readonly program: string;
      readonly buffer: string;
      readonly authority: string;
      readonly maxDataLen: bigint;
    }
  | { readonly kind: 'other'; readonly tag: number };

/** Decodes a loader-v3 instruction (bincode, u32 tag); `null` for other programs. */
export function decodeLoaderInstruction(ix: DecodedInstruction): LoaderOp | null {
  if (ix.programId !== LOADER_V3) {
    return null;
  }
  const d = ix.data;
  if (d.length < 4) {
    return { kind: 'other', tag: -1 };
  }
  const view = new DataView(d.buffer, d.byteOffset, d.byteLength);
  const tag = view.getUint32(0, true);
  const a = ix.accounts;
  if (tag === 0 && a.length >= 2 && d.length === 4) {
    return { kind: 'initialize-buffer', buffer: a[0] ?? '', authority: a[1] ?? '' };
  }
  if (tag === 1 && a.length >= 2 && d.length >= 16) {
    const offset = view.getUint32(4, true);
    const len = view.getBigUint64(8, true);
    if (len === BigInt(d.length - 16)) {
      return {
        kind: 'write',
        buffer: a[0] ?? '',
        authority: a[1] ?? '',
        offset,
        bytes: d.subarray(16),
      };
    }
  }
  if (tag === 2 && a.length >= 8 && d.length === 12) {
    return {
      kind: 'deploy',
      programData: a[1] ?? '',
      program: a[2] ?? '',
      buffer: a[3] ?? '',
      authority: a[7] ?? '',
      maxDataLen: view.getBigUint64(4, true),
    };
  }
  return { kind: 'other', tag };
}

export interface DeploymentTx {
  readonly signature: string;
  readonly label: string;
  readonly instructions: readonly DecodedInstruction[];
  /**
   * Execution error from the finalized transaction (null or absent = succeeded). A failed
   * transaction changed nothing: it is reported and none of its instructions counts (F-R4-05).
   */
  readonly error?: unknown;
  /** False if the execution status is unknown (no metadata): reported, nothing counts. */
  readonly executionKnown?: boolean;
}

export interface DeploymentExpectation {
  readonly programId: string;
  readonly buffer: string;
  /** The pinned binary (its bytes are what the writes must carry). */
  readonly binary: Uint8Array;
  /** ProgramData address recorded for the deployment, if any. */
  readonly programData?: string;
}

export const LABELS = {
  create: 'create buffer',
  write: 'buffer write',
  deploy: 'deploy (loader-v3 DeployWithMaxDataLen)',
} as const;

/** The label a deployment transaction must carry, from what it does. */
export function labelFor(ops: readonly LoaderOp[]): string | null {
  const kinds = ops.map((o) => o.kind);
  if (kinds.length === 1 && kinds[0] === 'initialize-buffer') {
    return LABELS.create;
  }
  if (kinds.length === 1 && kinds[0] === 'deploy') {
    return LABELS.deploy;
  }
  if (kinds.length >= 1 && kinds.every((k) => k === 'write')) {
    return LABELS.write;
  }
  return null;
}

/** Problems with a deployment's transactions, in recorded (oldest-first) order. */
export function checkDeploymentTransactions(
  txs: readonly DeploymentTx[],
  expect: DeploymentExpectation,
): string[] {
  const problems: string[] = [];
  const n = expect.binary.length;
  const covered = new Uint8Array(n);
  let authority: string | null = null;
  let creates = 0;
  let deploys = 0;
  if (txs.length === 0) {
    return ['no deployment transactions'];
  }
  txs.forEach((tx, i) => {
    const at = `deployment transaction ${String(i)} (${tx.signature.slice(0, 12)}…)`;
    const ops = tx.instructions
      .map(decodeLoaderInstruction)
      .filter((o): o is LoaderOp => o !== null);
    const label = labelFor(ops);
    if (label === null) {
      problems.push(`${at}: not a buffer creation, Write or deploy transaction`);
      return;
    }
    if (tx.label !== label) {
      problems.push(`${at}: recorded as "${tx.label}" but is "${label}"`);
    }
    if (tx.executionKnown === false) {
      problems.push(`${at}: execution status unknown; its instructions do not count`);
      return;
    }
    if (tx.error !== undefined && tx.error !== null) {
      problems.push(`${at}: execution failed; its instructions do not count`);
      return;
    }
    for (const op of ops) {
      if (op.kind === 'initialize-buffer') {
        creates += 1;
        if (i !== 0) {
          problems.push(`${at}: buffer creation is not the first transaction`);
        }
        if (op.buffer !== expect.buffer) {
          problems.push(`${at}: initialises another buffer`);
        }
        authority = op.authority;
      } else if (op.kind === 'write') {
        if (op.buffer !== expect.buffer) {
          problems.push(`${at}: writes to another buffer`);
        }
        if (authority !== null && op.authority !== authority) {
          problems.push(`${at}: Write signed by another buffer authority`);
        }
        const end = op.offset + op.bytes.length;
        if (end > n) {
          problems.push(`${at}: Write beyond the binary`);
        } else if (!op.bytes.every((b, j) => b === expect.binary[op.offset + j])) {
          problems.push(`${at}: Write bytes differ from the pinned binary at ${String(op.offset)}`);
        } else {
          covered.fill(1, op.offset, end);
        }
      } else if (op.kind === 'deploy') {
        deploys += 1;
        if (i !== txs.length - 1) {
          problems.push(`${at}: deploy is not the last transaction`);
        }
        if (op.program !== expect.programId) {
          problems.push(`${at}: deploys another program`);
        }
        if (op.buffer !== expect.buffer) {
          problems.push(`${at}: deploys from another buffer`);
        }
        if (expect.programData !== undefined && op.programData !== expect.programData) {
          problems.push(`${at}: names another ProgramData account`);
        }
        if (op.maxDataLen !== BigInt(n)) {
          problems.push(`${at}: maximum data length ${String(op.maxDataLen)} ≠ ${String(n)}`);
        }
      }
    }
  });
  if (creates !== 1) {
    problems.push(`${String(creates)} buffer creations, expected 1`);
  }
  if (deploys !== 1) {
    problems.push(`${String(deploys)} deploy instructions, expected 1`);
  }
  const missing = covered.reduce((m, c) => m + (c === 0 ? 1 : 0), 0);
  if (missing > 0) {
    problems.push(
      `the writes leave ${String(missing)} of ${String(n)} bytes of the binary unwritten`,
    );
  }
  return problems;
}
