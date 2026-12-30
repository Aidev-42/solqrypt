/**
 * Records the public evidence of a deployment — read-only. Called by `deploy-devnet.sh` after a
 * deployment, and by `cleanup-devnet.sh recover-evidence` after a deployment that succeeded but
 * was interrupted before its evidence was written (F13).
 *
 *   node sdk/registry/devnet/deploy-record.ts --url <URL> --intent deploy-intent.json \
 *     --out deploy-evidence.json [--signatures <SIG>[,<SIG>...]] [--balance-before <LAMPORTS>]
 *
 * Everything is taken from the deployment intent written before the deployment (mode, endpoint,
 * genesis, program ID, buffer, deployer, upgrade authority, binary). Every deployment transaction
 * (buffer creation, the Write transactions, the deploy instruction) is collected from the buffer
 * address's history and fetched at `finalized` with its exact wire size and account keys; the
 * deploy instruction is the one that names the program. The deployed ProgramData hash and
 * upgrade authority must equal the intent. An existing output file is never overwritten.
 * Without `--balance-before` (recovery) the deployer's cost is recorded as not measured.
 */
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { address, createSolanaRpc } from '@solana/kit';
import { fromKitRpc, RegistryError, verifyProgram } from '@solqrypt/registry';

import { kitFetchTx } from './chain.ts';
import {
  assertProfileEndpoint,
  assertProfileGenesis,
  explorerAddress,
  explorerTx,
  LOADER_V3,
  profileFor,
  sol,
} from './common.ts';
import {
  checkDeploymentTransactions,
  decodeLoaderInstruction,
  labelFor,
  type DecodedInstruction,
  type LoaderOp,
} from './deploy-instructions.ts';
import { estimate, WRITE_CHUNK_BYTES } from './estimate.ts';
import { type Reservation, reserveEvidence } from './evidence-io.ts';

let reserved: Reservation | undefined;
import { parseIntent } from './recovery.ts';

function arg(argv: readonly string[], name: string): string | undefined {
  const i = argv.indexOf(`--${name}`);
  return i >= 0 ? argv[i + 1] : undefined;
}

async function main(argv: readonly string[]): Promise<number> {
  const intentPath = arg(argv, 'intent');
  const out = arg(argv, 'out');
  if (intentPath === undefined || out === undefined) {
    throw new RegistryError('INVALID_ARGUMENT', '--intent and --out are required');
  }
  reserved = reserveEvidence(out, { tool: 'solqrypt-devnet-deploy-record', version: 2 });
  const intent = parseIntent(JSON.parse(readFileSync(intentPath, 'utf8')));
  const profile = profileFor(intent.mode);
  const url = arg(argv, 'url') ?? '';
  const host = assertProfileEndpoint(url, profile).host;
  if (host !== intent.endpointHost) {
    throw new RegistryError('UNSUPPORTED_CLUSTER', 'the endpoint differs from the intent');
  }
  const kit = createSolanaRpc(url);
  const rpc = fromKitRpc(kit);
  const genesis = await rpc.getGenesisHash();
  assertProfileGenesis(genesis, profile);
  if (genesis !== intent.genesisHash) {
    throw new RegistryError('UNSUPPORTED_CLUSTER', 'the cluster genesis differs from the intent');
  }
  const programId = address(intent.programId);
  const identity = await verifyProgram(rpc, programId, intent.binarySha256, 'finalized');
  if (identity.upgradeAuthority !== intent.upgradeAuthority) {
    throw new RegistryError('PROGRAM_MISMATCH', 'the upgrade authority differs from the intent');
  }
  const reported = (arg(argv, 'signatures') ?? '').split(',').filter((s) => s.length > 0);
  const history = await kit
    .getSignaturesForAddress(address(intent.buffer), { limit: 1000, commitment: 'finalized' })
    .send();
  // Oldest first; CLI-reported signatures must be part of the buffer's history.
  const ordered = [...history].reverse().map((h) => h.signature as string);
  for (const s of reported) {
    if (!ordered.includes(s)) {
      throw new Error(`reported signature ${s} is not in the buffer's history`);
    }
  }
  const fetchTx = kitFetchTx(kit);
  const minimum = Math.ceil(identity.elfBytes / WRITE_CHUNK_BYTES) + 2;
  const transactions = [];
  const instructionsOf = new Map<string, readonly DecodedInstruction[]>();
  for (const [i, s] of ordered.entries()) {
    const tx = await fetchTx(s);
    if (tx === null) {
      throw new Error(`deployment transaction ${s} not found at finalized`);
    }
    if (tx.executionKnown === false) {
      throw new Error(`deployment transaction ${s}: execution status unavailable at finalized`);
    }
    instructionsOf.set(s, tx.instructions ?? []);
    if (!tx.accountKeys.includes(LOADER_V3)) {
      throw new Error(`transaction ${s} in the buffer's history does not use loader-v3`);
    }
    transactions.push({
      step: 'deployment',
      // The label comes from the decoded loader-v3 instructions (F15).
      label:
        labelFor(
          (tx.instructions ?? [])
            .map(decodeLoaderInstruction)
            .filter((o): o is LoaderOp => o !== null),
        ) ?? `unrecognised transaction ${String(i)}`,
      signature: s,
      slot: tx.slot,
      bytes: tx.bytes,
      computeUnits: tx.computeUnits,
      feeLamports: tx.fee,
      error: tx.err,
      explorer: profile.explorer ? explorerTx(s) : null,
    });
  }
  // F15: one complete deployment of the pinned binary, decoded from the chain.
  const root = resolve(dirname(fileURLToPath(import.meta.url)), '../../..');
  const binary = readFileSync(resolve(root, profile.binaryFile));
  const decoded = transactions.map((t) => ({
    signature: t.signature,
    label: t.label,
    instructions: instructionsOf.get(t.signature) ?? [],
    error: t.error,
  }));
  const problems = checkDeploymentTransactions(decoded, {
    programId: intent.programId,
    buffer: intent.buffer,
    programData: identity.programDataAddress,
    binary,
  });
  if (problems.length > 0) {
    throw new Error(`incomplete deployment: ${problems.join('; ')}`);
  }
  const deploys = transactions.filter((t) => t.label.startsWith('deploy')).length;
  // At least one transaction per 916-byte chunk plus creation and deployment. The CLI may resend
  // a Write with a fresh blockhash; both copies can land (writes are idempotent), so more is fine.
  if (transactions.length < minimum || deploys !== 1) {
    throw new Error(
      `found ${String(transactions.length)} deployment transactions (${String(deploys)} deploy), expected at least ${String(minimum)} with exactly one deploy`,
    );
  }
  const failed = transactions.filter((t) => t.error !== null).length;
  // Deployer cost: balance delta against the estimate at the live rent (±10 %).
  const balanceBefore = arg(argv, 'balance-before');
  let cost: Record<string, unknown> | null = null;
  if (balanceBefore !== undefined) {
    const after = (
      await kit.getBalance(address(intent.deployer), { commitment: 'finalized' }).send()
    ).value;
    const spent = BigInt(balanceBefore) - after;
    const live = new Map<number, bigint>();
    for (const b of [0, 36, 45 + identity.elfBytes, 37 + identity.elfBytes]) {
      live.set(b, await rpc.getMinimumBalanceForRentExemption(b));
    }
    const lpb = (live.get(0) ?? 0n) / 128n;
    const expected = estimate((b) => live.get(b) ?? (128n + BigInt(b)) * lpb, identity.elfBytes)
      .roles.deployer.spent;
    cost = {
      deployer: intent.deployer,
      spent: sol(spent),
      expected: sol(expected),
      withinTenPercent: spent * 10n >= expected * 9n && spent * 10n <= expected * 11n,
      lamportsPerByte: lpb,
    };
  }
  reserved.write({
    tool: 'solqrypt-devnet-deploy-record',
    version: 2,
    mode: profile.mode,
    cluster: profile.mode,
    network: profile.network,
    endpointHost: host,
    genesisHash: genesis,
    programId,
    programExplorer: profile.explorer ? explorerAddress(programId) : null,
    programDataAddress: identity.programDataAddress,
    upgradeAuthority: identity.upgradeAuthority,
    lastDeploySlot: identity.lastDeploySlot,
    elfBytes: identity.elfBytes,
    expectedSha256: intent.binarySha256,
    deployedSha256: identity.programDataSha256,
    buffer: intent.buffer,
    deployer: intent.deployer,
    intentTime: intent.time,
    costMeasured: balanceBefore !== undefined,
    minimumTransactions: minimum,
    deployerCost: cost,
    transactions,
  });
  reserved.close();
  console.log(
    `deployment recorded: ${programId}, ProgramData SHA-256 ${identity.programDataSha256}; ${String(transactions.length)} finalized transactions (${String(failed)} failed)` +
      (cost === null
        ? '; deployer cost not measured (resumed deployment or recovered evidence)'
        : `; deployer spent ${String(cost['spent'])} SOL (estimate ${String(cost['expected'])})`),
  );
  return failed === 0 && (cost === null || cost['withinTenPercent'] === true) ? 0 : 1;
}

try {
  process.exit(await main(process.argv));
} catch (error) {
  // A reserved output that never received a result is removed (only if still a placeholder).
  reserved?.abandon();
  const code = error instanceof RegistryError ? `${error.code}: ` : '';
  console.error(`REFUSED ${code}${error instanceof Error ? error.message : String(error)}`);
  process.exit(2);
}
