/**
 * D8: re-verifies Devnet evidence — read-only.
 *
 *   node sdk/registry/devnet/verify-evidence.ts --url https://api.devnet.solana.com \
 *     --evidence devnet-evidence.json --deploy deploy-evidence.json [--out verification.json]
 *
 * 1. Offline rules (evidence-rules.ts): complete scenario, every gate passed, expected outcomes,
 *    unique receipts, measured sizes and compute units, network, binary and genesis identity of
 *    the run mode, and deployment/scenario identity (single program on Devnet; an explicit
 *    two-program topology only for a `rehearsal-localnet` scenario).
 * 2. On-chain, at `finalized`, for every recorded signature (scenario and deployment): the
 *    transaction exists with the same slot, fee, compute units, exact result (error code,
 *    program error code, instruction index) and wire size, and names the program it is recorded
 *    for (the registry program; loader-v3 for deployment transactions).
 * 3. The endpoint serves the recorded genesis (Devnet, never Mainnet) and the program holds the
 *    recorded build.
 * Empty, incomplete or inconsistent evidence is a failure, never a pass.
 */
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { address, createSolanaRpc } from '@solana/kit';
import {
  assertEndpointAllowed,
  fromKitRpc,
  RegistryError,
  verifyProgram,
  type DecodedTransactionError,
} from '@solqrypt/registry';

import { sameTransactionResult } from '../integration/harness.ts';
import { kitFetchTx, type ChainTx, type FetchTx } from './chain.ts';
import {
  checkScenarioSteps,
  slotsNeedingBlockOrder,
  type ScenarioTx,
} from './scenario-instructions.ts';
import {
  assertProfileEndpoint,
  assertProfileGenesis,
  explorerTx,
  LOADER_V3,
  profileFor,
  sha256Hex,
  type RunMode,
} from './common.ts';
import { checkDeploymentTransactions } from './deploy-instructions.ts';
import { type Reservation, reserveEvidence } from './evidence-io.ts';
import { assessEvidence, bindingFor } from './evidence-rules.ts';

let reserved: Reservation | undefined;

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../../..');

export interface RecordedTx {
  readonly signature: string;
  readonly slot: string | number | null;
  readonly feeLamports: string | number | null;
  readonly computeUnits: string | number | null;
  readonly bytes?: number;
  /** Scenario step of an acceptance transaction (absent for deployment transactions). */
  readonly step?: string;
  readonly error: DecodedTransactionError | null;
  readonly explorer: string | null;
  /** An account key the on-chain transaction must contain (program or loader). */
  readonly requiredKey?: string;
}

export interface Mismatch {
  readonly signature: string;
  readonly reason: string;
}

const big = (v: string | number | null): bigint | null => (v === null ? null : BigInt(v));

/**
 * Checks recorded transactions against the chain at `finalized`. Every field is required: a
 * missing slot, fee, compute units or size is a mismatch, as is an empty list.
 */
export async function verifyTransactions(
  fetchTx: FetchTx,
  recorded: readonly RecordedTx[],
  devnet: boolean,
): Promise<Mismatch[]> {
  const mismatches: Mismatch[] = [];
  if (recorded.length === 0) {
    return [{ signature: '-', reason: 'no transactions recorded' }];
  }
  const distinct = new Set(recorded.map((t) => t.signature));
  if (distinct.size !== recorded.length) {
    mismatches.push({ signature: '-', reason: 'duplicate signatures in the evidence' });
  }
  for (const t of recorded) {
    const miss = (reason: string) => mismatches.push({ signature: t.signature, reason });
    const chain = await fetchTx(t.signature);
    if (chain === null) {
      miss('not found at finalized');
      continue;
    }
    if (big(t.slot) === null || chain.slot !== big(t.slot)) {
      miss(`slot ${String(chain.slot)} differs or not recorded`);
    }
    if (big(t.feeLamports) === null || chain.fee !== big(t.feeLamports)) {
      miss(`fee ${String(chain.fee)} differs or not recorded`);
    }
    if (
      big(t.computeUnits) === null ||
      chain.computeUnits === null ||
      chain.computeUnits !== big(t.computeUnits)
    ) {
      miss('compute units differ or not recorded');
    }
    if (t.bytes === undefined || t.bytes <= 0 || t.bytes !== chain.bytes) {
      miss(`transaction size ${String(chain.bytes)} differs or not recorded`);
    }
    if (chain.executionKnown === false) {
      miss('execution status unavailable (no transaction metadata at finalized)');
    } else if (!sameTransactionResult(t.error, chain.err)) {
      miss('transaction result differs from the recorded result');
    }
    if (t.requiredKey !== undefined && !chain.accountKeys.includes(t.requiredKey)) {
      miss(`transaction does not name ${t.requiredKey}`);
    }
    if (devnet && t.explorer !== explorerTx(t.signature)) {
      miss('Explorer link missing or not canonical');
    }
  }
  return mismatches;
}

function arg(argv: readonly string[], name: string): string | undefined {
  const i = argv.indexOf(`--${name}`);
  return i >= 0 ? argv[i + 1] : undefined;
}

/**
 * The early URL check is the union of HTTPS endpoints and loopback HTTP endpoints.
 * It selects no run profile and makes no RPC request. After the evidence has been
 * assessed, assertProfileEndpoint applies the precise profile before RPC creation.
 */
export function verificationEndpointArg(argv: readonly string[]): string | undefined {
  const i = argv.indexOf('--url');
  if (i < 0) {
    return undefined;
  }
  const url = argv[i + 1];
  if (url === undefined || url.startsWith('--') || argv.lastIndexOf('--url') !== i) {
    throw new RegistryError('INVALID_ARGUMENT', 'give exactly one value for --url');
  }
  // The registry's devnet URL syntax policy permits HTTPS or loopback HTTP.
  // Mainnet, userinfo, malformed URLs and other protocols are refused here.
  assertEndpointAllowed(url, 'devnet');
  return url;
}

/** Signatures of a finalized block in block order (null if the block is not available). */
export type FetchBlockSignatures = (slot: bigint) => Promise<readonly string[] | null>;

/**
 * Adds the finalized block index to every transaction in a slot whose order matters (shared
 * slots and step boundaries, see slotsNeedingBlockOrder). A missing block, or a transaction
 * absent from its block, is a problem.
 */
export async function withBlockOrder(
  txs: readonly ScenarioTx[],
  fetchBlock: FetchBlockSignatures,
): Promise<{ txs: ScenarioTx[]; problems: string[] }> {
  const problems: string[] = [];
  const index = new Map<string, number>();
  for (const slot of slotsNeedingBlockOrder(txs)) {
    let signatures: readonly string[] | null;
    try {
      signatures = await fetchBlock(slot);
    } catch {
      signatures = null;
    }
    if (signatures === null) {
      problems.push(`finalized block ${String(slot)} is not available for ordering`);
      continue;
    }
    for (const t of txs.filter((x) => x.slot === slot)) {
      const k = signatures.indexOf(t.signature);
      if (k < 0) {
        problems.push(`${t.signature.slice(0, 12)}…: not in its finalized block ${String(slot)}`);
      } else {
        index.set(t.signature, k);
      }
    }
  }
  return { txs: txs.map((t) => ({ ...t, blockIndex: index.get(t.signature) ?? null })), problems };
}

async function main(argv: readonly string[]): Promise<number> {
  // Reject invalid URLs before evidence access; select the profile only from assessed evidence.
  const urlArg = verificationEndpointArg(argv);
  const evidencePath = arg(argv, 'evidence');
  if (evidencePath === undefined) {
    throw new RegistryError('INVALID_ARGUMENT', 'missing --evidence');
  }
  // F17: the output is validated and reserved (exclusive creation) before anything is read.
  const out = arg(argv, 'out');
  if (out !== undefined) {
    reserved = reserveEvidence(out, { tool: 'solqrypt-devnet-verify-evidence', version: 3 });
  }
  const evidenceText = readFileSync(evidencePath);
  const evidence = JSON.parse(evidenceText.toString('utf8')) as {
    mode: string;
    genesisHash: string;
    programId: string;
    programSha256: string;
    transactions?: RecordedTx[];
  };
  const deployPath = arg(argv, 'deploy');
  const deployText = deployPath === undefined ? null : readFileSync(deployPath);
  const deploy =
    deployText === null
      ? undefined
      : (JSON.parse(deployText.toString('utf8')) as {
          mode: RunMode;
          programId: string;
          buffer: string;
          programDataAddress: string;
          deployedSha256: string;
          transactions?: (RecordedTx & { label: string })[];
        });
  const digests = {
    evidence: createHash('sha256').update(evidenceText).digest('hex'),
    deploy: deployText === null ? null : createHash('sha256').update(deployText).digest('hex'),
  };
  const assessment = assessEvidence(evidence, deploy);
  const mismatches: Mismatch[] = assessment.problems.map((reason) => ({ signature: '-', reason }));
  let program: unknown = null;
  let deployedProgram: unknown = null;
  let verified = 0;
  if (assessment.mode !== null) {
    const profile = profileFor(assessment.mode);
    const url = urlArg ?? (profile.rehearsal ? '' : 'https://api.devnet.solana.com');
    assertProfileEndpoint(url, profile);
    const kit = createSolanaRpc(url);
    const rpc = fromKitRpc(kit);
    const genesis = await rpc.getGenesisHash();
    assertProfileGenesis(genesis, profile);
    if (genesis !== evidence.genesisHash) {
      mismatches.push({
        signature: '-',
        reason: 'the endpoint serves another cluster than the evidence',
      });
    }
    const recorded: RecordedTx[] = [
      ...(evidence.transactions ?? []).map((t) => ({ ...t, requiredKey: evidence.programId })),
      ...(deploy?.transactions ?? []).map((t) => ({ ...t, requiredKey: LOADER_V3 })),
    ];
    verified = recorded.length;
    const fetched = new Map<string, ChainTx | null>();
    const base = kitFetchTx(kit);
    const fetchTx: FetchTx = async (signature) => {
      const tx = await base(signature);
      fetched.set(signature, tx);
      return tx;
    };
    mismatches.push(...(await verifyTransactions(fetchTx, recorded, profile.explorer)));
    // Each scenario transaction must execute the registry instructions of its recorded step, with
    // the account and data relationships of the scenario, in the authoritative order (finalized
    // slot and block index); labels and evidence order are not trusted.
    const ordered = await withBlockOrder(
      (evidence.transactions ?? []).map((t) => {
        const chain = fetched.get(t.signature);
        return {
          signature: t.signature,
          step: t.step ?? '',
          slot: chain?.slot ?? null,
          instructions: chain?.instructions,
        };
      }),
      async (slot) => {
        const block = await kit
          .getBlock(slot, {
            commitment: 'finalized',
            transactionDetails: 'signatures',
            rewards: false,
            maxSupportedTransactionVersion: 0,
          })
          .send();
        return block === null ? null : block.signatures;
      },
    );
    const stepProblems = [
      ...ordered.problems,
      ...checkScenarioSteps(ordered.txs, evidence.programId),
    ];
    mismatches.push(...stepProblems.map((reason) => ({ signature: '-', reason })));
    // F15: the deployment transactions, decoded from the chain, must be one complete deployment
    // of the pinned binary (creation, Writes covering every byte, deploy of this program).
    if (deploy !== undefined) {
      const binary = readFileSync(resolve(root, profileFor(deploy.mode).binaryFile));
      if (sha256Hex(binary) !== profileFor(deploy.mode).binarySha256) {
        mismatches.push({ signature: '-', reason: 'the local binary is not the pinned build' });
      } else {
        const problems = checkDeploymentTransactions(
          (deploy.transactions ?? []).map((t) => ({
            signature: t.signature,
            label: t.label,
            instructions: fetched.get(t.signature)?.instructions ?? [],
            error: fetched.get(t.signature)?.err ?? null,
            executionKnown: fetched.get(t.signature)?.executionKnown ?? false,
          })),
          {
            programId: deploy.programId,
            buffer: deploy.buffer,
            programData: deploy.programDataAddress,
            binary,
          },
        );
        mismatches.push(...problems.map((reason) => ({ signature: '-', reason })));
      }
    }
    try {
      program = await verifyProgram(
        rpc,
        address(evidence.programId),
        evidence.programSha256,
        'finalized',
      );
      if (deploy !== undefined && deploy.programId !== evidence.programId) {
        deployedProgram = await verifyProgram(
          rpc,
          address(deploy.programId),
          deploy.deployedSha256,
          'finalized',
        );
      }
    } catch (error) {
      mismatches.push({
        signature: '-',
        reason: error instanceof Error ? error.message : String(error),
      });
    }
  }
  // F16: the record names the exact files it verified (SHA-256 of their bytes) and what they say.
  const result = {
    tool: 'solqrypt-devnet-verify-evidence',
    version: 3,
    time: new Date().toISOString(),
    binding: bindingFor(evidence, deploy, digests),
    verified,
    mismatches,
    program,
    deployedProgram,
    pass: mismatches.length === 0 && verified > 0,
  };
  reserved?.write(result);
  reserved?.close();
  console.log(
    `${result.pass ? 'PASS' : 'FAIL'}: ${String(verified)} transactions re-verified at finalized (${String(assessment.topology)}); ${String(mismatches.length)} problems`,
  );
  for (const m of mismatches.slice(0, 20)) {
    console.log(`  ${m.signature === '-' ? '' : `${m.signature.slice(0, 12)}… `}${m.reason}`);
  }
  return result.pass ? 0 : 1;
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    process.exit(await main(process.argv));
  } catch (error) {
    // A reserved output that never received a result is removed (only if still a placeholder).
    reserved?.abandon();
    const code = error instanceof RegistryError ? `${error.code}: ` : '';
    console.error(`REFUSED ${code}${error instanceof Error ? error.message : String(error)}`);
    process.exit(2);
  }
}
