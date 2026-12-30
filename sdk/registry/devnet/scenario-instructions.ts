/**
 * Transaction-to-step correspondence of the acceptance scenario, checked against the registry
 * instructions actually executed on chain (decoded from the finalized transactions) and their
 * authoritative order, never against the self-declared step labels or the order of the evidence.
 *
 * Order: every transaction has a position (finalized slot, index in its finalized block). The
 * block index comes from `getBlock` for every slot that holds more than one scenario transaction
 * and for every step's first and last slot; a comparison inside one slot without a block index
 * is a problem (fail closed).
 *
 * Kinds: the first data byte of a registry instruction is its `InstructionTag`; signature
 * fragments start with 0 or 1 instead. Each step has the kinds it may contain and the decisive
 * instructions it must contain, and the steps follow the scenario order.
 *
 * Relationships (registry protocol, scenario-specific), from instruction accounts and data:
 *  - identity: every owner-A step references owner A's identity (the identity of the D3 Begin),
 *    the owner-B steps owner B's, and the two differ;
 *  - fragment groups: the fragments of one authorization (same stage, nonce and expiry) are
 *    exactly the four offsets, the last one flagged final, sent by one payer;
 *  - consumers: each D3 Activate, D4 Increment and D6 Revoke consumes exactly one group of its own
 *    step, on its own stage, sent by its own signer, staged after the previous consumer of that
 *    stage and before it;
 *  - nonces: D3 uses N, the D4 increments N+1, N+2, N+3 in order, D6 N+4; the D5 replay is one
 *    group on the D4 stage carrying nonce N+3 and the very same signature bytes as the D4 group
 *    with nonce N+3, staged after the last D4 increment;
 *  - D5 landed failures replay on the D4 stage and revoke on the owner stage; rent recovery
 *    closes owner A's key material and the D3/D4 stages; owner B cancels its own enrollment
 *    and closes its own stage.
 * Swapping step labels of transactions therefore fails even when every per-step count matches
 * and the transactions share a slot.
 */
import { createHash } from 'node:crypto';

import { FRAGMENT_HEADER_BYTES, FRAGMENT_OFFSETS, InstructionTag } from '@solqrypt/registry';

import type { DecodedInstruction } from './deploy-instructions.ts';

export type RegistryKind = keyof typeof InstructionTag | 'Fragment';

const BY_TAG = new Map<number, RegistryKind>(
  Object.entries(InstructionTag).map(([name, tag]) => [tag, name as RegistryKind]),
);

/** Kind of one registry instruction from its first data byte, or null if unknown. */
export function registryKind(data: ArrayLike<number>): RegistryKind | null {
  const tag = data[0];
  if (tag === undefined) {
    return null;
  }
  if (tag === 0 || tag === 1) {
    return 'Fragment';
  }
  return BY_TAG.get(tag) ?? null;
}

/** Account index of the identity, per kind (from the instruction builders' account lists). */
export const IDENTITY_INDEX: Partial<Record<RegistryKind, number>> = {
  Begin: 2,
  UploadKey: 1,
  PrecomputeInit: 2,
  PrecomputeGrow: 1,
  PrecomputeDerive: 1,
  PrecomputeFinalize: 1,
  CreateStage: 1,
  Fragment: 2,
  Activate: 1,
  Increment: 1,
  Revoke: 1,
  CreateCounter: 1,
  Cancel: 1,
  CloseRevoked: 1,
};

/** Account index of the stage, per kind. */
export const STAGE_INDEX: Partial<Record<RegistryKind, number>> = {
  CreateStage: 2,
  Fragment: 1,
  Activate: 4,
  Increment: 4,
  Revoke: 4,
  CloseStage: 1,
};

interface StepRule {
  /** Kinds a transaction of this step may execute. */
  readonly allowed: readonly RegistryKind[];
  /** Exact number of transactions executing each decisive kind, over the whole step. */
  readonly required: Partial<Record<RegistryKind, number>>;
  readonly owner: 'A' | 'B';
}

const PRECOMPUTE: readonly RegistryKind[] = [
  'PrecomputeInit',
  'PrecomputeGrow',
  'PrecomputeDerive',
  'PrecomputeFinalize',
];

/** Scenario steps in execution order, with their instruction rules. */
export const STEP_RULES: readonly (readonly [string, StepRule])[] = [
  [
    'D3 enrollment',
    {
      allowed: ['Begin', 'CreateStage', 'UploadKey', ...PRECOMPUTE, 'Fragment', 'Activate'],
      required: { Begin: 1, PrecomputeFinalize: 1, Activate: 1 },
      owner: 'A',
    },
  ],
  ['D4 counter', { allowed: ['CreateCounter'], required: { CreateCounter: 1 }, owner: 'A' }],
  [
    'D4 increments',
    { allowed: ['CreateStage', 'Fragment', 'Increment'], required: { Increment: 3 }, owner: 'A' },
  ],
  ['D5 replay staging', { allowed: ['Fragment'], required: { Fragment: 4 }, owner: 'A' }],
  [
    'D5 landed failures',
    { allowed: ['Increment', 'Revoke'], required: { Increment: 1, Revoke: 1 }, owner: 'A' },
  ],
  ['D6 revocation', { allowed: ['Fragment', 'Revoke'], required: { Revoke: 1 }, owner: 'A' }],
  [
    'D6 rent recovery',
    { allowed: ['CloseRevoked', 'CloseStage'], required: { CloseRevoked: 1 }, owner: 'A' },
  ],
  [
    'owner B partial enrollment',
    { allowed: ['Begin', 'CreateStage', 'UploadKey'], required: { Begin: 1 }, owner: 'B' },
  ],
  [
    'owner B cancellation',
    { allowed: ['Cancel', 'CloseStage'], required: { Cancel: 1 }, owner: 'B' },
  ],
];

export interface ScenarioTx {
  readonly signature: string;
  readonly step: string;
  /** Finalized slot from the chain (null if the transaction could not be fetched). */
  readonly slot: bigint | null;
  /** Index of the transaction in its finalized block, when the block was read. */
  readonly blockIndex?: number | null;
  /** Instructions of the finalized transaction (undefined if it could not be fetched). */
  readonly instructions: readonly DecodedInstruction[] | undefined;
}

/** Slots whose block order is needed: shared slots and every step's first and last slot. */
export function slotsNeedingBlockOrder(
  txs: readonly { step: string; slot: bigint | null }[],
): bigint[] {
  const perSlot = new Map<bigint, number>();
  const range = new Map<string, { min: bigint; max: bigint }>();
  for (const t of txs) {
    if (t.slot === null) {
      continue;
    }
    perSlot.set(t.slot, (perSlot.get(t.slot) ?? 0) + 1);
    const r = range.get(t.step);
    range.set(t.step, {
      min: r === undefined || t.slot < r.min ? t.slot : r.min,
      max: r === undefined || t.slot > r.max ? t.slot : r.max,
    });
  }
  const out = new Set<bigint>();
  for (const [slot, n] of perSlot) {
    if (n > 1) {
      out.add(slot);
    }
  }
  for (const r of range.values()) {
    out.add(r.min);
    out.add(r.max);
  }
  return [...out].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

interface Op {
  readonly tx: number; // index into the input
  readonly kind: RegistryKind;
  readonly signer: string | undefined;
  readonly identity: string | undefined;
  readonly stage: string | undefined;
  readonly fragment?: {
    readonly final: boolean;
    readonly offset: number;
    readonly nonce: bigint;
    readonly expiry: bigint;
    readonly bytesSha256: string;
  };
}

function u16(d: Uint8Array, at: number): number {
  return (d[at] ?? 0) | ((d[at + 1] ?? 0) << 8);
}

function u64(d: Uint8Array, at: number): bigint {
  let v = 0n;
  for (let i = 7; i >= 0; i -= 1) {
    v = (v << 8n) | BigInt(d[at + i] ?? 0);
  }
  return v;
}

function decodeOp(tx: number, ix: DecodedInstruction, kind: RegistryKind): Op {
  const at = (i: number | undefined) => (i === undefined ? undefined : ix.accounts[i]);
  const op: Op = {
    tx,
    kind,
    signer: ix.accounts[0],
    identity: at(IDENTITY_INDEX[kind]),
    stage: at(STAGE_INDEX[kind]),
  };
  if (kind !== 'Fragment' || ix.data.length <= FRAGMENT_HEADER_BYTES) {
    return op;
  }
  return {
    ...op,
    fragment: {
      final: ix.data[0] === 1,
      offset: u16(ix.data, 1),
      nonce: u64(ix.data, 3),
      expiry: u64(ix.data, 11),
      bytesSha256: createHash('sha256')
        .update(ix.data.subarray(FRAGMENT_HEADER_BYTES))
        .digest('hex'),
    },
  };
}

type Position = readonly [bigint, number | null];

/**
 * Problems in the correspondence between recorded steps and executed registry instructions
 * (empty = every transaction belongs to its recorded step, every relationship holds and the
 * steps are in order).
 */
export function checkScenarioSteps(txs: readonly ScenarioTx[], programId: string): string[] {
  const problems: string[] = [];
  const rules = new Map(STEP_RULES);
  const counts = new Map<string, Map<RegistryKind, number>>();
  const ops: Op[] = [];
  const short = (i: number) => `${(txs[i]?.signature ?? '?').slice(0, 12)}…`;
  txs.forEach((tx, i) => {
    const rule = rules.get(tx.step);
    if (rule === undefined) {
      problems.push(`${short(i)}: unknown scenario step "${tx.step}"`);
      return;
    }
    if (tx.instructions === undefined) {
      problems.push(`${short(i)}: instructions not available for step "${tx.step}"`);
      return;
    }
    const kinds = new Set<RegistryKind>();
    for (const ix of tx.instructions) {
      if (ix.programId !== programId) {
        continue;
      }
      const kind = registryKind(ix.data);
      if (kind === null) {
        problems.push(`${short(i)}: unknown registry instruction in step "${tx.step}"`);
        continue;
      }
      if (!rule.allowed.includes(kind)) {
        problems.push(`${short(i)}: executes ${kind}, which does not belong to step "${tx.step}"`);
      }
      kinds.add(kind);
      ops.push(decodeOp(i, ix, kind));
    }
    if (kinds.size === 0) {
      problems.push(`${short(i)}: executes no registry instruction (step "${tx.step}")`);
    }
    const perStep = counts.get(tx.step) ?? new Map<RegistryKind, number>();
    for (const kind of kinds) {
      perStep.set(kind, (perStep.get(kind) ?? 0) + 1);
    }
    counts.set(tx.step, perStep);
  });
  for (const [step, rule] of STEP_RULES) {
    const perStep = counts.get(step);
    if (perStep === undefined) {
      continue; // presence and counts of steps are checked by assessEvidence
    }
    for (const [kind, n] of Object.entries(rule.required) as [RegistryKind, number][]) {
      const got = perStep.get(kind) ?? 0;
      if (got !== n) {
        problems.push(
          `step "${step}" has ${String(got)} transactions executing ${kind}; expected ${String(n)}`,
        );
      }
    }
  }

  // ---- authoritative order: (finalized slot, index in finalized block)
  const position = (i: number): Position | null => {
    const t = txs[i];
    return t?.slot === null || t === undefined ? null : [t.slot, t.blockIndex ?? null];
  };
  const unresolved = new Set<string>();
  /** a before b? null if unknown (reported once per slot). */
  const before = (a: number, b: number): boolean | null => {
    if (a === b) {
      return false;
    }
    const pa = position(a);
    const pb = position(b);
    if (pa === null || pb === null) {
      return null;
    }
    if (pa[0] !== pb[0]) {
      return pa[0] < pb[0];
    }
    if (pa[1] === null || pb[1] === null) {
      const key = String(pa[0]);
      if (!unresolved.has(key)) {
        unresolved.add(key);
        problems.push(`order inside slot ${key} is unresolved (no finalized block index)`);
      }
      return null;
    }
    return pa[1] < pb[1];
  };
  const stepTxs = (step: string) =>
    txs.map((t, i) => (t.step === step ? i : -1)).filter((i) => i >= 0);
  const firstOf = (list: number[]) =>
    list.reduce<number | null>((m, i) => (m === null || before(i, m) === true ? i : m), null);
  const lastOf = (list: number[]) =>
    list.reduce<number | null>((m, i) => (m === null || before(m, i) === true ? i : m), null);
  let previous: { step: string; last: number } | null = null;
  for (const [step] of STEP_RULES) {
    const list = stepTxs(step).filter((i) => position(i) !== null);
    if (list.length === 0) {
      continue;
    }
    const first = firstOf(list);
    const last = lastOf(list);
    if (previous !== null && first !== null && before(first, previous.last) === true) {
      problems.push(`step "${step}" has transactions before the end of step "${previous.step}"`);
    }
    if (last !== null) {
      previous = { step, last };
    }
  }

  // ---- identity relationships
  const stepOf = (op: Op) => txs[op.tx]?.step ?? '';
  const ownerOf = (op: Op) => rules.get(stepOf(op))?.owner;
  const begins = (step: string) =>
    new Set(ops.filter((o) => o.kind === 'Begin' && stepOf(o) === step).map((o) => o.identity));
  const identityA = [...begins('D3 enrollment')];
  const identityB = [...begins('owner B partial enrollment')];
  const idA = identityA.length === 1 ? identityA[0] : undefined;
  const idB = identityB.length === 1 ? identityB[0] : undefined;
  if (idA !== undefined && idB !== undefined && idA === idB) {
    problems.push('owner A and owner B steps use the same identity');
  }
  for (const op of ops) {
    const expected = ownerOf(op) === 'A' ? idA : idB;
    if (op.identity !== undefined && expected !== undefined && op.identity !== expected) {
      problems.push(
        `${short(op.tx)}: ${op.kind} in step "${stepOf(op)}" references the identity of another owner`,
      );
    }
  }

  // ---- fragment groups
  interface Group {
    readonly step: string;
    readonly stage: string | undefined;
    readonly nonce: bigint;
    readonly expiry: bigint;
    readonly frags: Op[];
  }
  const groups: Group[] = [];
  for (const op of ops) {
    if (op.fragment === undefined) {
      if (op.kind === 'Fragment') {
        problems.push(`${short(op.tx)}: malformed signature fragment`);
      }
      continue;
    }
    const step = stepOf(op);
    let g = groups.find(
      (x) =>
        x.step === step &&
        x.stage === op.stage &&
        x.nonce === op.fragment?.nonce &&
        x.expiry === op.fragment.expiry,
    );
    if (g === undefined) {
      g = {
        step,
        stage: op.stage,
        nonce: op.fragment.nonce,
        expiry: op.fragment.expiry,
        frags: [],
      };
      groups.push(g);
    }
    g.frags.push(op);
  }
  const describe = (g: Group) => `fragment group (nonce ${String(g.nonce)}) in step "${g.step}"`;
  for (const g of groups) {
    const offsets = g.frags.map((f) => f.fragment?.offset ?? -1).sort((a, b) => a - b);
    const finals = g.frags.filter((f) => f.fragment?.final === true).map((f) => f.fragment?.offset);
    const payers = new Set(g.frags.map((f) => f.signer));
    if (
      offsets.join(',') !== FRAGMENT_OFFSETS.join(',') ||
      finals.length !== 1 ||
      finals[0] !== FRAGMENT_OFFSETS[FRAGMENT_OFFSETS.length - 1] ||
      payers.size !== 1
    ) {
      problems.push(`${describe(g)} is not one complete signature from one payer`);
    }
  }

  // ---- consumers
  const CONSUMERS: readonly (readonly [string, RegistryKind])[] = [
    ['D3 enrollment', 'Activate'],
    ['D4 increments', 'Increment'],
    ['D6 revocation', 'Revoke'],
  ];
  const consumers = ops
    .filter((o) => CONSUMERS.some(([s, k]) => stepOf(o) === s && o.kind === k))
    .sort((a, b) => (before(a.tx, b.tx) === true ? -1 : before(b.tx, a.tx) === true ? 1 : 0));
  const allOnStage = (stage: string | undefined) =>
    ops.filter((o) => ['Activate', 'Increment', 'Revoke'].includes(o.kind) && o.stage === stage);
  const consumedBy = new Map<Group, Op>();
  for (const c of consumers) {
    const priorOnStage = allOnStage(c.stage).filter((o) => before(o.tx, c.tx) === true);
    const prior = lastOf(priorOnStage.map((o) => o.tx));
    const candidates = groups.filter(
      (g) =>
        g.step === stepOf(c) &&
        g.stage === c.stage &&
        g.frags.every(
          (f) =>
            f.signer === c.signer &&
            before(f.tx, c.tx) === true &&
            (prior === null || before(prior, f.tx) === true),
        ),
    );
    if (candidates.length !== 1 || candidates[0] === undefined) {
      problems.push(
        `${short(c.tx)}: ${c.kind} in step "${stepOf(c)}" does not consume exactly one fragment group of its step, stage and signer`,
      );
      continue;
    }
    consumedBy.set(candidates[0], c);
  }
  for (const g of groups) {
    if (g.step !== 'D5 replay staging' && !consumedBy.has(g)) {
      problems.push(`${describe(g)} is not consumed by an operation of its step`);
    }
  }

  // ---- nonces and the replay
  const groupsOf = (step: string) =>
    groups
      .filter((g) => g.step === step)
      .map((g) => ({ g, c: consumedBy.get(g) }))
      .sort((a, b) =>
        a.c !== undefined && b.c !== undefined ? (before(a.c.tx, b.c.tx) === true ? -1 : 1) : 0,
      );
  const d3 = groupsOf('D3 enrollment');
  const d4 = groupsOf('D4 increments');
  const d6 = groupsOf('D6 revocation');
  const replay = groupsOf('D5 replay staging');
  const base = d3.length === 1 ? d3[0]?.g.nonce : undefined;
  if (base !== undefined) {
    if (d4.length !== 3 || d4.some((x, k) => x.g.nonce !== base + BigInt(k + 1))) {
      problems.push('the D4 increments do not use the nonces following the D3 activation in order');
    }
    if (d6.length !== 1 || d6[0]?.g.nonce !== base + 4n) {
      problems.push('the D6 revocation does not use the nonce following the D4 increments');
    }
  } else if (d3.length !== 1) {
    problems.push('step "D3 enrollment" does not hold exactly one fragment group');
  }
  const d4Stages = new Set(
    ops.filter((o) => o.kind === 'Increment' && stepOf(o) === 'D4 increments').map((o) => o.stage),
  );
  const d4Signers = new Set(
    ops.filter((o) => o.kind === 'Increment' && stepOf(o) === 'D4 increments').map((o) => o.signer),
  );
  const d4Stage = d4Stages.size === 1 ? [...d4Stages][0] : undefined;
  const d4Signer = d4Signers.size === 1 ? [...d4Signers][0] : undefined;
  const ownerStage = ops.find((o) => o.kind === 'Activate' && stepOf(o) === 'D3 enrollment')?.stage;
  if (stepTxs('D5 replay staging').length > 0 || replay.length > 0) {
    const r = replay.length === 1 ? replay[0]?.g : undefined;
    const original = base === undefined ? undefined : d4.find((x) => x.g.nonce === base + 3n)?.g;
    const bytes = (g: Group) =>
      g.frags
        .map((f) => `${String(f.fragment?.offset)}:${String(f.fragment?.bytesSha256)}`)
        .sort()
        .join(',');
    const lastIncrement = lastOf(
      ops.filter((o) => o.kind === 'Increment' && stepOf(o) === 'D4 increments').map((o) => o.tx),
    );
    const replayHolds =
      r !== undefined &&
      original !== undefined &&
      lastIncrement !== null &&
      r.stage === d4Stage &&
      r.frags.every((f) => f.signer === d4Signer && before(lastIncrement, f.tx) === true) &&
      r.nonce === original.nonce &&
      r.expiry === original.expiry &&
      bytes(r) === bytes(original);
    if (!replayHolds) {
      problems.push(
        'step "D5 replay staging" is not a replay of the third D4 authorization (stage, payer, nonce, signature bytes, order)',
      );
    }
  }
  for (const op of ops.filter((o) => stepOf(o) === 'D5 landed failures')) {
    if (
      (op.kind === 'Increment' && (op.stage !== d4Stage || op.signer !== d4Signer)) ||
      (op.kind === 'Revoke' && op.stage !== ownerStage)
    ) {
      problems.push(
        `${short(op.tx)}: ${op.kind} in step "D5 landed failures" targets another stage`,
      );
    }
  }
  for (const op of ops.filter((o) => o.kind === 'CloseStage')) {
    const step = stepOf(op);
    const allowed =
      step === 'D6 rent recovery'
        ? [ownerStage, d4Stage]
        : ops
            .filter((o) => o.kind === 'CreateStage' && stepOf(o) === 'owner B partial enrollment')
            .map((o) => o.stage);
    if (!allowed.includes(op.stage)) {
      problems.push(`${short(op.tx)}: CloseStage in step "${step}" closes a stage of another step`);
    }
  }
  return problems;
}
