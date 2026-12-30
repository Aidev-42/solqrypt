/**
 * Offline completeness and identity rules for Devnet evidence (F14) — pure, no network.
 *
 * A scenario evidence file (acceptance-devnet.ts) is acceptable only if it is complete: every
 * expected step with its exact number of transactions, every gate present and passed, every
 * expected refusal simulated with its expected error; every transaction with a unique signature,
 * slot, fee, compute units (≤ 1.4M) and a measured wire size (1–1,232 bytes); the only failed
 * transactions are the approved landed refusals with their expected errors; network, network id,
 * binary and genesis match the run mode. Deployment evidence (deploy-record.ts) must be complete
 * too and, for real Devnet evidence and the Devnet-ELF rehearsal, name the same program, genesis
 * and build as the scenario (single-program topology). Only a `rehearsal-localnet` scenario may
 * be paired with a deployment of another program, and the result says so explicitly
 * (`two-program-rehearsal`).
 */
import { DEVNET_GENESIS_HASH, MAINNET_GENESIS_HASH } from '@solqrypt/registry';

import {
  DEVNET_BINARY_BYTES,
  explorerAddress,
  explorerTx,
  profileFor,
  type RunMode,
} from './common.ts';
import { LABELS } from './deploy-instructions.ts';
import { WRITE_CHUNK_BYTES } from './estimate.ts';
import { signatureSetSha256 } from './evidence-io.ts';

/** Derived from the pinned binary: buffer creation + ⌈95,280 / 916⌉ Writes + deploy = 107. */
export const MIN_WRITE_TRANSACTIONS = Math.ceil(DEVNET_BINARY_BYTES / WRITE_CHUNK_BYTES);
export const MIN_DEPLOYMENT_TRANSACTIONS = MIN_WRITE_TRANSACTIONS + 2;

export const TESTNET_GENESIS_HASH = '4uhcVJyU9pJkvQyS88uRDiswHXSCkY3zQawwpjk2NsNY';
export const MAX_TRANSACTION_BYTES = 1232;
export const MAX_COMPUTE_UNITS = 1_400_000n;

export const EXPECTED_GATES = [
  'D1 cluster',
  'D2 program hash',
  'D3 enrollment',
  'D4 increments',
  'D5 refusals',
  'D6 revocation and rent recovery',
  'D7 limits and costs',
  'owner B interrupted and cancelled',
] as const;

/** Exact transaction count of every scenario step. */
export function expectedSteps(landedFailures: boolean): Record<string, number> {
  return {
    'D3 enrollment': 11,
    'D4 counter': 1,
    'D4 increments': 16,
    'D5 replay staging': 4,
    'D5 landed failures': landedFailures ? 2 : 0,
    'D6 revocation': 5,
    'D6 rent recovery': 3,
    'owner B partial enrollment': 3,
    'owner B cancellation': 2,
  };
}

export const EXPECTED_SIMULATIONS: readonly { step: string; code: string; program: number }[] = [
  { step: 'D5 replay', code: 'NONCE_MISMATCH', program: 103 },
  { step: 'D5 classical-only revoke', code: 'STAGE_INCOMPLETE', program: 105 },
  { step: 'D6 post-revocation', code: 'INVALID_STATE', program: 101 },
];

/** The landed D5 refusals, in order. */
export const EXPECTED_LANDED: readonly { code: string; program: number }[] = [
  { code: 'NONCE_MISMATCH', program: 103 },
  { code: 'STAGE_INCOMPLETE', program: 105 },
];

type Json = Record<string, unknown>;
const obj = (v: unknown): Json => (typeof v === 'object' && v !== null ? (v as Json) : {});
const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const isNum = (v: unknown): boolean =>
  (typeof v === 'string' && /^\d+$/.test(v)) || (typeof v === 'number' && Number.isInteger(v));
const BASE58 = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
const SIGNATURE = /^[1-9A-HJ-NP-Za-km-z]{64,90}$/;

function errorIs(error: unknown, code: string, program: number): boolean {
  const e = obj(error);
  return e['code'] === code && e['programErrorCode'] === program;
}

/** Per-transaction measurement rules shared by scenario and deployment evidence. */
function checkTransaction(t: Json, where: string, explorer: boolean, problems: string[]): void {
  const sig = String(t['signature']);
  const at = `${where} ${sig.slice(0, 12)}…`;
  if (!SIGNATURE.test(sig)) {
    problems.push(`${where}: malformed signature`);
  }
  if (!isNum(t['slot'])) {
    problems.push(`${at}: slot not recorded`);
  }
  if (!isNum(t['feeLamports'])) {
    problems.push(`${at}: fee not recorded`);
  }
  if (!isNum(t['computeUnits'])) {
    problems.push(`${at}: compute units not recorded`);
  } else if (BigInt(t['computeUnits'] as string) > MAX_COMPUTE_UNITS) {
    problems.push(`${at}: compute units above 1.4M`);
  }
  const bytes = t['bytes'];
  if (typeof bytes !== 'number' || !Number.isInteger(bytes) || bytes <= 0) {
    problems.push(`${at}: transaction size not measured`);
  } else if (bytes > MAX_TRANSACTION_BYTES) {
    problems.push(`${at}: transaction size above 1,232 bytes`);
  }
  if (explorer ? t['explorer'] !== explorerTx(sig) : t['explorer'] !== null) {
    problems.push(
      `${at}: Explorer link ${explorer ? 'missing or not canonical' : 'on a rehearsal'}`,
    );
  }
}

export type Topology = 'single-program' | 'two-program-rehearsal' | 'scenario-only-rehearsal';

export interface EvidenceAssessment {
  readonly problems: readonly string[];
  readonly topology: Topology | null;
  readonly mode: RunMode | null;
}

/** Applies every offline rule to a scenario evidence file and its deployment evidence. */
export function assessEvidence(evidence: unknown, deploy?: unknown): EvidenceAssessment {
  const problems: string[] = [];
  const e = obj(evidence);
  if (e['tool'] !== 'solqrypt-devnet-acceptance' || e['version'] !== 2) {
    return { problems: ['not a version 2 acceptance evidence file'], topology: null, mode: null };
  }
  const mode = e['mode'];
  if (mode !== 'devnet' && mode !== 'rehearsal-devnet-elf' && mode !== 'rehearsal-localnet') {
    return { problems: ['unknown mode'], topology: null, mode: null };
  }
  const profile = profileFor(mode);
  if (e['incomplete'] !== undefined || e['refused'] !== undefined) {
    problems.push('the run did not complete (incomplete or refused evidence)');
  }
  if (e['cluster'] !== mode) {
    problems.push('cluster label differs from the mode');
  }
  // Network and binary identity.
  if (e['network'] !== profile.network || e['networkIdHex'] !== profile.networkIdHex) {
    problems.push(`network identity differs from the ${mode} profile`);
  }
  if (e['programSha256'] !== profile.binarySha256) {
    problems.push('binary identity differs from the mode');
  }
  const genesis = e['genesisHash'];
  if (profile.genesis === 'devnet') {
    if (genesis !== DEVNET_GENESIS_HASH) {
      problems.push('genesis is not Devnet');
    }
  } else if (
    typeof genesis !== 'string' ||
    !BASE58.test(genesis) ||
    [DEVNET_GENESIS_HASH, MAINNET_GENESIS_HASH, TESTNET_GENESIS_HASH].includes(genesis)
  ) {
    problems.push('a rehearsal must record the genesis of a local validator');
  }
  const programId = e['programId'];
  if (typeof programId !== 'string' || !BASE58.test(programId)) {
    problems.push('program ID missing or malformed');
  } else if (
    profile.explorer
      ? e['programExplorer'] !== explorerAddress(programId)
      : e['programExplorer'] !== null
  ) {
    problems.push('program Explorer link wrong for the mode');
  }

  // Scenario completeness and outcomes.
  const landed = e['allowLandedFailures'] === true;
  const txs = arr(e['transactions']).map(obj);
  if (txs.length === 0) {
    problems.push('no transactions recorded');
  }
  const signatures = new Set<string>();
  for (const t of txs) {
    const s = String(t['signature']);
    if (signatures.has(s)) {
      problems.push(`duplicate receipt ${s.slice(0, 12)}…`);
    }
    signatures.add(s);
    checkTransaction(t, String(t['step']), profile.explorer, problems);
  }
  const want = expectedSteps(landed);
  const counts: Record<string, number> = {};
  for (const t of txs) {
    const step = String(t['step']);
    counts[step] = (counts[step] ?? 0) + 1;
  }
  for (const [step, n] of Object.entries(counts)) {
    if (!(step in want)) {
      problems.push(`unexpected step "${step}"`);
    } else if (want[step] !== n) {
      problems.push(`step "${step}": ${String(n)} transactions, expected ${String(want[step])}`);
    }
  }
  for (const [step, n] of Object.entries(want)) {
    if (n > 0 && counts[step] === undefined) {
      problems.push(`step "${step}" missing`);
    }
  }
  const landedTxs = txs.filter((t) => t['step'] === 'D5 landed failures');
  EXPECTED_LANDED.forEach((x, i) => {
    if (landed && !errorIs(landedTxs[i]?.['error'], x.code, x.program)) {
      problems.push(`landed refusal ${String(i + 1)}: expected ${x.code}`);
    }
  });
  for (const t of txs) {
    if (t['step'] !== 'D5 landed failures' && t['error'] !== null) {
      problems.push(`unexpected failed transaction in "${String(t['step'])}"`);
    }
  }
  const gates = obj(e['gates']);
  for (const g of EXPECTED_GATES) {
    if (obj(gates[g])['pass'] !== true) {
      problems.push(`gate "${g}" ${g in gates ? 'failed' : 'missing'}`);
    }
  }
  const sims = arr(e['simulations']).map(obj);
  for (const x of EXPECTED_SIMULATIONS) {
    const s = sims.find((y) => y['step'] === x.step);
    if (s === undefined) {
      problems.push(`simulation "${x.step}" missing`);
    } else if (!errorIs(s['error'], x.code, x.program)) {
      problems.push(`simulation "${x.step}": expected ${x.code}`);
    }
  }

  // Deployment evidence and topology.
  let topology: Topology | null = null;
  if (deploy === undefined) {
    if (mode === 'devnet') {
      problems.push('Devnet evidence requires the deployment evidence');
    } else if (mode === 'rehearsal-devnet-elf') {
      problems.push('the Devnet-ELF rehearsal requires its deployment evidence');
    } else {
      topology = 'scenario-only-rehearsal';
    }
  } else {
    const d = obj(deploy);
    const dTxs = arr(d['transactions']).map(obj);
    if (d['tool'] !== 'solqrypt-devnet-deploy-record' || d['version'] !== 2) {
      problems.push('not a version 2 deployment record');
    }
    const deployMode = mode === 'rehearsal-localnet' ? 'rehearsal-devnet-elf' : mode;
    if (d['mode'] !== deployMode) {
      problems.push(`deployment mode ${String(d['mode'])}, expected ${deployMode}`);
    }
    if (
      d['deployedSha256'] !== d['expectedSha256'] ||
      d['deployedSha256'] !== profileFor(deployMode).binarySha256
    ) {
      problems.push('deployed binary is not the pinned Devnet build');
    }
    // F15: the minimum is derived from the pinned binary, never taken from the evidence.
    if (d['elfBytes'] !== DEVNET_BINARY_BYTES) {
      problems.push(
        `deployment ELF size ${String(d['elfBytes'])} is not the pinned ${String(DEVNET_BINARY_BYTES)} bytes`,
      );
    }
    if (dTxs.length < MIN_DEPLOYMENT_TRANSACTIONS) {
      problems.push(
        `deployment transactions incomplete: ${String(dTxs.length)}, at least ${String(MIN_DEPLOYMENT_TRANSACTIONS)} (buffer creation, ${String(MIN_WRITE_TRANSACTIONS)} Writes of ${String(WRITE_CHUNK_BYTES)} bytes, deploy)`,
      );
    }
    if (
      d['minimumTransactions'] !== undefined &&
      d['minimumTransactions'] !== MIN_DEPLOYMENT_TRANSACTIONS
    ) {
      problems.push('the declared minimum differs from the one derived from the pinned binary');
    }
    const labels = dTxs.map((t) => String(t['label']));
    if (labels[0] !== LABELS.create || labels.filter((l) => l === LABELS.create).length !== 1) {
      problems.push('deployment evidence must start with its single buffer creation');
    }
    if (
      labels[labels.length - 1] !== LABELS.deploy ||
      labels.filter((l) => l === LABELS.deploy).length !== 1
    ) {
      problems.push('deployment evidence must end with its single deploy transaction');
    }
    const writes = labels.filter((l) => l === LABELS.write).length;
    if (writes < MIN_WRITE_TRANSACTIONS) {
      problems.push(
        `${String(writes)} Write transactions, at least ${String(MIN_WRITE_TRANSACTIONS)}`,
      );
    }
    if (labels.some((l) => l !== LABELS.create && l !== LABELS.write && l !== LABELS.deploy)) {
      problems.push('a deployment transaction has an unknown label');
    }
    if (dTxs.some((t) => t['step'] !== 'deployment')) {
      problems.push('a deployment transaction is recorded under another step');
    }
    const slots = dTxs.map((t) => (isNum(t['slot']) ? BigInt(t['slot'] as string) : -1n));
    if (slots.some((v, i) => i > 0 && v < (slots[i - 1] ?? 0n))) {
      problems.push('deployment transactions are not in slot order');
    }
    if (typeof d['buffer'] !== 'string' || !BASE58.test(d['buffer'])) {
      problems.push('deployment buffer address missing');
    }
    for (const t of dTxs) {
      checkTransaction(t, 'deployment', profileFor(deployMode).explorer, problems);
      if (t['error'] !== null) {
        problems.push('a deployment transaction failed');
      }
      if (signatures.has(String(t['signature']))) {
        problems.push('a deployment signature also appears in the scenario');
      }
    }
    if (new Set(dTxs.map((t) => String(t['signature']))).size !== dTxs.length) {
      problems.push('duplicate deployment receipts');
    }
    if (mode === 'rehearsal-localnet') {
      if (d['programId'] === programId) {
        problems.push('a localnet-build scenario cannot run on the Devnet-build deployment');
      }
      if (d['genesisHash'] !== genesis) {
        problems.push('deployment and scenario were recorded on different validators');
      }
      topology = 'two-program-rehearsal';
    } else {
      if (d['programId'] !== programId) {
        problems.push('deployment and scenario name different programs');
      }
      if (d['genesisHash'] !== genesis) {
        problems.push('deployment and scenario name different clusters');
      }
      if (d['deployedSha256'] !== e['programSha256']) {
        problems.push('deployment and scenario name different builds');
      }
      topology = 'single-program';
    }
  }
  return { problems: [...new Set(problems)], topology, mode };
}

// ------------------------------------------------------------- verification records (F16)

/**
 * What a D8 verification record must state about the exact files it verified. `verify-evidence`
 * writes it; `report-devnet` recomputes it from the files it is given and accepts the record only
 * if every field is identical and the outcome is a pass.
 */
export interface VerificationBinding {
  readonly evidenceSha256: string;
  readonly deploySha256: string | null;
  readonly mode: RunMode;
  readonly genesisHash: string;
  readonly topology: Topology;
  readonly programId: string;
  readonly deployProgramId: string | null;
  readonly programSha256: string;
  readonly deployedSha256: string | null;
  readonly scenarioTransactions: number;
  readonly deploymentTransactions: number;
  readonly signatureSetSha256: string;
}

/** Binding of evidence files (their SHA-256 digests and parsed content). */
export function bindingFor(
  evidence: unknown,
  deploy: unknown,
  digests: { readonly evidence: string; readonly deploy: string | null },
): VerificationBinding | null {
  const assessment = assessEvidence(evidence, deploy);
  if (assessment.mode === null || assessment.topology === null) {
    return null;
  }
  const e = obj(evidence);
  const d = deploy === undefined ? null : obj(deploy);
  const scenario = arr(e['transactions']).map((t) => String(obj(t)['signature']));
  const deployment =
    d === null ? [] : arr(d['transactions']).map((t) => String(obj(t)['signature']));
  return {
    evidenceSha256: digests.evidence,
    deploySha256: digests.deploy,
    mode: assessment.mode,
    genesisHash: String(e['genesisHash']),
    topology: assessment.topology,
    programId: String(e['programId']),
    deployProgramId: d === null ? null : String(d['programId']),
    programSha256: String(e['programSha256']),
    deployedSha256: d === null ? null : String(d['deployedSha256']),
    scenarioTransactions: scenario.length,
    deploymentTransactions: deployment.length,
    signatureSetSha256: signatureSetSha256([...scenario, ...deployment]),
  };
}

/** Problems with a verification record for the given evidence files (empty = bound and passed). */
export function checkVerificationBinding(
  verification: unknown,
  evidence: unknown,
  deploy: unknown,
  digests: { readonly evidence: string; readonly deploy: string | null },
): string[] {
  const v = obj(verification);
  const problems: string[] = [];
  if (v['tool'] !== 'solqrypt-devnet-verify-evidence' || v['version'] !== 3) {
    return ['not a version 3 verification record'];
  }
  const expected = bindingFor(evidence, deploy, digests);
  if (expected === null) {
    return ['the evidence cannot be assessed'];
  }
  const bound = obj(v['binding']);
  for (const [k, want] of Object.entries(expected)) {
    if (bound[k] !== want) {
      problems.push(`verification record: ${k} does not match the evidence given`);
    }
  }
  if (
    v['pass'] !== true ||
    arr(v['mismatches']).length !== 0 ||
    v['verified'] !== expected.scenarioTransactions + expected.deploymentTransactions
  ) {
    problems.push('verification record does not report a complete pass');
  }
  return problems;
}
