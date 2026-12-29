/**
 * Builds the public Devnet evidence report (Markdown) from evidence files — offline.
 *
 *   node sdk/registry/devnet/report-devnet.ts --evidence devnet-evidence.json \
 *     [--deploy deploy-evidence.json] [--verification verification.json] > DEVNET-EVIDENCE.md
 *
 * The report holds only public data: cluster, program ID, hashes, addresses of the disposable
 * accounts, transaction signatures with Solana Explorer links, slots, sizes, compute units, fees,
 * results and gate outcomes. It refuses input that contains secret-shaped material.
 *
 * A verification record is accepted only if it is bound to exactly these files (F16): the
 * SHA-256 digests of the evidence and deployment files, mode, genesis, topology, program IDs,
 * binary hashes, transaction counts and signature set must all match, and it must report a
 * complete pass. Real Devnet evidence needs a bound verification record.
 */
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

import { assessEvidence, checkVerificationBinding } from './evidence-rules.ts';

import { assertNoSecrets } from '../integration/harness.ts';

interface Tx {
  step: string;
  label: string;
  signature: string;
  slot: string | null;
  bytes: number;
  computeUnits: string | null;
  feeLamports: string | null;
  error: { code: string } | null;
  explorer: string | null;
}

function arg(argv: readonly string[], name: string): string | undefined {
  const i = argv.indexOf(`--${name}`);
  return i >= 0 ? argv[i + 1] : undefined;
}

function read(path: string): unknown {
  const text = readFileSync(path, 'utf8');
  assertNoSecrets(text);
  return JSON.parse(text);
}

export function renderReport(
  evidence: {
    mode: string;
    cluster: string;
    network: string;
    programId: string;
    programExplorer: string | null;
    programSha256: string;
    genesisHash: string;
    backend: string;
    gates: Record<string, { pass: boolean }>;
    transactions: Tx[];
    simulations: { step: string; label: string; error: { code: string } | null }[];
    roles: Record<string, { address: string }>;
  },
  deploy?: {
    programId: string;
    programExplorer?: string | null;
    deployedSha256?: string;
    expectedSha256?: string;
    upgradeAuthority?: string | null;
    lastDeploySlot?: string | number;
    deployerCost?: { spent: string; expected: string; withinTenPercent: boolean } | null;
    transactions?: Tx[];
  },
  verification?: { pass: boolean; verified: number; mismatches: unknown[] },
  digests?: { evidence: string; deploy: string | null },
): string {
  const assessment = assessEvidence(evidence, deploy);
  if (evidence.mode === 'devnet' && assessment.problems.length > 0) {
    throw new Error(
      `incomplete or inconsistent Devnet evidence: ${assessment.problems.join('; ')}`,
    );
  }
  if (verification !== undefined) {
    if (digests === undefined) {
      throw new Error('a verification record needs the digests of the evidence files');
    }
    const problems = checkVerificationBinding(verification, evidence, deploy, digests);
    if (problems.length > 0) {
      throw new Error(`mismatched verification record: ${problems.join('; ')}`);
    }
  } else if (evidence.mode === 'devnet') {
    throw new Error('Devnet evidence needs its D8 verification record');
  }
  const l: string[] = [];
  const short = (s: string) => `${s.slice(0, 8)}…${s.slice(-8)}`;
  const txLink = (t: Tx) =>
    t.explorer === null ? `\`${short(t.signature)}\`` : `[${short(t.signature)}](${t.explorer})`;
  l.push(`# SolQrypt M5.6 — Devnet evidence (${evidence.mode})`);
  l.push('');
  if (evidence.mode === 'rehearsal-devnet-elf') {
    l.push(
      '> **Rehearsal on a local validator — not Devnet evidence.** The actual Devnet build ran with Devnet-domain messages; deployment and scenario used the same program.',
    );
    l.push('');
  } else if (evidence.mode !== 'devnet') {
    l.push(
      '> **Rehearsal on a local validator — not Devnet evidence.** The localnet build ran with localnet-domain messages.',
    );
    l.push('');
  }
  l.push(
    `- Evidence assessment: ${assessment.problems.length === 0 ? 'complete' : `${String(assessment.problems.length)} problems`}; topology ${String(assessment.topology)}`,
  );
  l.push(`- Authorization network: ${evidence.network}`);
  l.push(
    `- Program: ${evidence.programExplorer === null ? `\`${evidence.programId}\`` : `[${evidence.programId}](${evidence.programExplorer})`}`,
  );
  l.push(`- Program ELF SHA-256 (deployed = local build): \`${evidence.programSha256}\``);
  l.push(`- Genesis hash: \`${evidence.genesisHash}\``);
  l.push(`- ML-DSA-65 backend: ${evidence.backend}; commitment: finalized`);
  l.push(
    `- Disposable accounts: ${Object.entries(evidence.roles)
      .map(([k, v]) => `${k} \`${v.address}\``)
      .join(', ')}`,
  );
  if (deploy !== undefined) {
    const id =
      deploy.programExplorer === null || deploy.programExplorer === undefined
        ? `\`${deploy.programId}\``
        : `[${deploy.programId}](${deploy.programExplorer})`;
    l.push(
      `- Deployment record: ${id}; deployed SHA-256 \`${deploy.deployedSha256 ?? '—'}\` (expected \`${deploy.expectedSha256 ?? '—'}\`); upgrade authority \`${deploy.upgradeAuthority ?? '—'}\`; last deploy slot ${String(deploy.lastDeploySlot ?? '—')}`,
    );
    if (deploy.deployerCost !== undefined && deploy.deployerCost !== null) {
      const c = deploy.deployerCost;
      l.push(
        `- Deployment cost: ${String(deploy.transactions?.length ?? 0)} transactions; deployer spent ${c.spent} SOL against an estimate of ${c.expected} SOL (${c.withinTenPercent ? 'within' : 'outside'} ±10 %)`,
      );
    }
    if (assessment.topology === 'two-program-rehearsal') {
      l.push(
        '- Two-program rehearsal: the Devnet build was deployed to exercise the deployment mechanics; the scenario ran against a separate localnet-build program.',
      );
    }
  }
  if (verification !== undefined) {
    l.push(
      `- Re-verification (D8): PASS — ${String(verification.verified)} transactions re-fetched at finalized, 0 mismatches; bound to evidence SHA-256 \`${digests?.evidence ?? ''}\`${digests?.deploy === null || digests?.deploy === undefined ? '' : ` and deployment SHA-256 \`${digests.deploy}\``}`,
    );
  }
  l.push('');
  l.push('## Gates');
  l.push('');
  l.push('| Gate | Result |');
  l.push('| --- | --- |');
  for (const [k, g] of Object.entries(evidence.gates)) {
    l.push(`| ${k} | ${g.pass ? 'PASS' : 'FAIL'} |`);
  }
  const all = [
    ...(deploy?.transactions ?? []).map((t) => ({ ...t, step: `deploy: ${t.step}` })),
    ...evidence.transactions,
  ];
  l.push('');
  l.push('## Transactions');
  l.push('');
  l.push('| Step | Transaction | Signature | Slot | Bytes | Compute units | Fee | Result |');
  l.push('| --- | --- | --- | ---: | ---: | ---: | ---: | --- |');
  for (const t of all) {
    l.push(
      `| ${t.step} | ${t.label} | ${txLink(t)} | ${t.slot ?? '—'} | ${t.bytes > 0 ? String(t.bytes) : '—'} | ${t.computeUnits ?? '—'} | ${t.feeLamports ?? '—'} | ${t.error === null ? 'success' : `failed: ${t.error.code}`} |`,
    );
  }
  l.push('');
  l.push('## Simulated refusals (nothing landed)');
  l.push('');
  l.push('| Step | Transaction | Program result |');
  l.push('| --- | --- | --- |');
  for (const s of evidence.simulations) {
    l.push(`| ${s.step} | ${s.label} | ${s.error?.code ?? 'success'} |`);
  }
  const text = `${l.join('\n')}\n`;
  assertNoSecrets(text);
  return text;
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const argv = process.argv;
    const evidencePath = arg(argv, 'evidence');
    if (evidencePath === undefined) {
      throw new Error('missing --evidence');
    }
    const deployPath = arg(argv, 'deploy');
    const verificationPath = arg(argv, 'verification');
    const digest = (path: string) => createHash('sha256').update(readFileSync(path)).digest('hex');
    process.stdout.write(
      renderReport(
        read(evidencePath) as Parameters<typeof renderReport>[0],
        deployPath === undefined
          ? undefined
          : (read(deployPath) as Parameters<typeof renderReport>[1]),
        verificationPath === undefined
          ? undefined
          : (read(verificationPath) as Parameters<typeof renderReport>[2]),
        {
          evidence: digest(evidencePath),
          deploy: deployPath === undefined ? null : digest(deployPath),
        },
      ),
    );
  } catch (error) {
    console.error(`REFUSED ${error instanceof Error ? error.message : String(error)}`);
    process.exit(2);
  }
}
