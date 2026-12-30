/**
 * M5.6 P5 Devnet preflight — read-only. It never signs, sends, requests airdrops or transfers.
 *
 *   node sdk/registry/devnet/preflight.ts --purpose deploy|accept|info \
 *     --url https://api.devnet.solana.com --program-id <PUBKEY> \
 *     --deployer <PUBKEY> --owner-a <PUBKEY> --relayer <PUBKEY> --owner-b <PUBKEY> \
 *     [--program-so <PATH>] [--out preflight.json] [--rehearsal-devnet-elf | --rehearsal-localnet]
 *
 * Checks: endpoint (https, no Mainnet name, no credentials), complete genesis hash, cluster
 * version, feature gates (SIMD-0500, transaction v1, SIMD-0437 rent steps), transaction format of
 * the client (legacy), program deployment compatibility (ELF sBPF v3 with the pinned hash of the
 * run profile, loader-v3 present, program ID state), live rent and fees, the SOL each role needs
 * and the balances of the given public addresses.
 *
 * Purposes (F12): `info` is informational and never "ready". `deploy` is ready only with every
 * role configured and funded and the program ID confirmed unused (absence read at `finalized`,
 * with its context slot; an RPC error never counts as absence). `accept` is ready only with the
 * scenario roles configured and funded and the program ID holding exactly the expected build.
 * Any failed check, including an RPC error, makes the result not ready.
 *
 * Rehearsal modes (loopback only) run the same code against a local validator; their result is
 * marked `rehearsal: true` and is never accepted for a Devnet deployment.
 */
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { address, createSolanaRpc, type Address } from '@solana/kit';
import {
  COUNTER,
  DEVNET_GENESIS_HASH,
  fromKitRpc,
  IDENTITY,
  KEY_ACCOUNT,
  PRECOMPUTE,
  RegistryError,
  STAGE,
  verifyProgram,
  type RegistryRpc,
} from '@solqrypt/registry';

import {
  assertProfileEndpoint,
  assertProfileGenesis,
  checkElf,
  decodeFeature,
  FEATURES,
  LOADER_V3,
  modeFromArgv,
  profileFor,
  sol,
  type RunMode,
  type RunProfile,
} from './common.ts';
import {
  BUFFER_HEADER_BYTES,
  estimate,
  PROGRAM_ACCOUNT_BYTES,
  PROGRAMDATA_HEADER_BYTES,
  type Estimate,
} from './estimate.ts';
import { type Reservation, reserveEvidence } from './evidence-io.ts';

let reserved: Reservation | undefined;

export type Status = 'pass' | 'fail' | 'warn' | 'info';
export type Purpose = 'info' | 'deploy' | 'accept';
export type RoleName = 'deployer' | 'owner-a' | 'relayer' | 'owner-b';

/** Roles that must be configured (and funded) for each purpose. */
export const REQUIRED_ROLES: Record<Purpose, readonly RoleName[]> = {
  info: [],
  deploy: ['deployer', 'owner-a', 'relayer', 'owner-b'],
  accept: ['owner-a', 'relayer', 'owner-b'],
};

export interface PreflightCheck {
  readonly id: string;
  readonly status: Status;
  readonly detail: unknown;
}

export interface PreflightInput {
  readonly url: string;
  readonly mode: RunMode;
  readonly purpose: Purpose;
  readonly program: Uint8Array;
  readonly programId?: Address | undefined;
  readonly roles: Partial<Record<RoleName, Address>>;
  /** Clock for the result's timestamp (tests). */
  readonly now?: () => Date;
}

export interface PreflightDeps {
  readonly rpc: RegistryRpc;
  readonly getVersion: () => Promise<string>;
  readonly getBalance: (a: Address) => Promise<bigint>;
}

export type ProgramIdState =
  'not-given' | 'unused' | 'deployed-with-this-build' | 'other-account' | 'unknown';

export interface PreflightResult {
  readonly tool: 'solqrypt-devnet-preflight';
  readonly version: 2;
  readonly time: string;
  readonly purpose: Purpose;
  readonly mode: RunMode;
  readonly rehearsal: boolean;
  readonly network: RunProfile['network'];
  readonly endpointHost: string;
  readonly genesisHash: string | null;
  readonly programSha256: string;
  readonly programBytes: number;
  readonly programId: string | null;
  readonly programIdState: ProgramIdState;
  readonly roles: Partial<Record<RoleName, string>>;
  readonly lamportsPerByte: bigint | null;
  readonly estimate: Estimate | null;
  readonly checks: readonly PreflightCheck[];
  /** True only for `deploy`/`accept` with every readiness condition met. */
  readonly ready: boolean;
  /** Why the result is not ready (empty when ready). */
  readonly blockers: readonly string[];
  readonly status: 'ready' | 'not-ready' | 'informational';
}

function message(error: unknown): string {
  return error instanceof RegistryError
    ? `${error.code}: ${error.message}`
    : error instanceof Error
      ? error.message
      : String(error);
}

export async function runPreflight(
  input: PreflightInput,
  deps: PreflightDeps,
): Promise<PreflightResult> {
  const profile = profileFor(input.mode);
  const checks: PreflightCheck[] = [];
  const add = (id: string, status: Status, detail: unknown) => {
    checks.push({ id, status, detail });
  };
  const elf = checkElf(input.program, profile.binarySha256);
  let host = '';
  let genesis: string | null = null;
  let lamportsPerByte: bigint | null = null;
  let est: Estimate | null = null;
  let programIdState: ProgramIdState = input.programId === undefined ? 'not-given' : 'unknown';

  // 1. Endpoint (Mainnet rejection by name, https or loopback, no credentials).
  try {
    host = assertProfileEndpoint(input.url, profile).host;
    add('endpoint', 'pass', { host, protocol: new URL(input.url).protocol });
  } catch (error) {
    add('endpoint', 'fail', message(error));
    return finish();
  }

  // 2. Complete genesis hash (32 bytes compared; Mainnet and testnet rejected).
  try {
    genesis = await deps.rpc.getGenesisHash();
    assertProfileGenesis(genesis, profile);
    add('genesis-hash', 'pass', {
      genesis,
      expected: profile.genesis === 'devnet' ? DEVNET_GENESIS_HASH : 'a local validator',
    });
  } catch (error) {
    add('genesis-hash', 'fail', { genesis, error: message(error) });
    return finish();
  }

  // 3. Cluster version.
  try {
    const version = await deps.getVersion();
    const major = Number(version.split('.')[0]);
    add('cluster-version', Number.isFinite(major) && major >= 4 ? 'pass' : 'fail', { version });
  } catch (error) {
    add('cluster-version', 'fail', { rpcError: message(error) });
  }

  // 4. Feature gates (an absent feature account is a confirmed "not activated"; an RPC error is
  //    a failure).
  try {
    const ids = Object.values(FEATURES).map((f) => address(f));
    const snapshot = await deps.rpc.getMultipleAccounts(ids, 'finalized');
    if (!Array.isArray(snapshot.accounts) || snapshot.accounts.length !== ids.length) {
      throw new Error('malformed getMultipleAccounts response');
    }
    const features = Object.fromEntries(
      Object.keys(FEATURES).map((name, i) => [
        name,
        decodeFeature(snapshot.accounts[i]?.data ?? null),
      ]),
    );
    const simd500 = features['SIMD-0500 (sBPF v0-v2 deployment disabled)'];
    add('feature-simd-0500', simd500?.active === true ? 'pass' : 'warn', {
      active: simd500?.active ?? false,
      slot: simd500?.slot ?? null,
      contextSlot: snapshot.contextSlot,
      note:
        simd500?.active === true
          ? 'sBPF v3 is required for deployment; the Devnet build is sBPF v3'
          : 'not active: older formats are still deployable; the sBPF v3 build is accepted by the loader of current releases, confirmed only by the deployment itself',
    });
    add('feature-transaction-v1', 'info', {
      ...features['transaction v1'],
      note: 'the client sends legacy transactions only (E10)',
    });
    add(
      'feature-rent-steps',
      'info',
      Object.fromEntries(Object.entries(features).filter(([k]) => k.startsWith('SIMD-0437'))),
    );
  } catch (error) {
    add('features', 'fail', { rpcError: message(error) });
  }

  // 5. Transaction format used by the client.
  add('transaction-format', 'pass', {
    client: 'legacy (1,232 bytes)',
    largestMeasuredP4: 1216,
    note: 'legacy transactions are accepted by every current cluster',
  });

  // 6. Program deployment compatibility.
  add('program-elf', elf.ok ? 'pass' : 'fail', elf);
  try {
    const loader = await deps.rpc.getAccountInfo(address(LOADER_V3), 'finalized');
    add('loader-v3', loader?.executable === true ? 'pass' : 'fail', {
      present: loader !== null,
      executable: loader?.executable ?? false,
    });
  } catch (error) {
    add('loader-v3', 'fail', { rpcError: message(error) });
  }
  if (input.programId !== undefined) {
    try {
      // Absence must be confirmed by a successful read with its context slot.
      const snapshot = await deps.rpc.getMultipleAccounts([input.programId], 'finalized');
      if (
        !Array.isArray(snapshot.accounts) ||
        snapshot.accounts.length !== 1 ||
        typeof snapshot.contextSlot !== 'bigint'
      ) {
        throw new Error('malformed getMultipleAccounts response');
      }
      if (snapshot.accounts[0] === null) {
        programIdState = 'unused';
        add('program-id', 'pass', {
          programId: input.programId,
          state: 'unused (confirmed absent)',
          contextSlot: snapshot.contextSlot,
        });
      } else {
        try {
          const identity = await verifyProgram(deps.rpc, input.programId, elf.sha256, 'finalized');
          programIdState = 'deployed-with-this-build';
          add('program-id', 'pass', { state: 'deployed with exactly this build', ...identity });
        } catch (error) {
          programIdState = 'other-account';
          add('program-id', 'fail', {
            programId: input.programId,
            state: 'holds something other than this build',
            error: message(error),
          });
        }
      }
    } catch (error) {
      programIdState = 'unknown';
      add('program-id', 'fail', {
        programId: input.programId,
        state: 'unknown: the RPC read failed (absence not confirmed)',
        rpcError: message(error),
      });
    }
  }

  // 7. Live rent, fees and the SOL each role needs.
  try {
    const sizes = [
      0,
      IDENTITY.length,
      KEY_ACCOUNT.length,
      PRECOMPUTE.length,
      STAGE.length,
      COUNTER.length,
      PROGRAM_ACCOUNT_BYTES,
      PROGRAMDATA_HEADER_BYTES + elf.bytes,
      BUFFER_HEADER_BYTES + elf.bytes,
    ];
    const live = new Map<number, bigint>();
    for (const s of sizes) {
      const v = await deps.rpc.getMinimumBalanceForRentExemption(s);
      if (typeof v !== 'bigint' || v <= 0n) {
        throw new Error(`invalid rent for ${String(s)} bytes`);
      }
      live.set(s, v);
    }
    const lpb = (live.get(0) ?? 0n) / 128n;
    lamportsPerByte = lpb;
    const rent = (bytes: number) => live.get(bytes) ?? (128n + BigInt(bytes)) * lpb;
    const consistent = sizes.every((s) => live.get(s) === (128n + BigInt(s)) * lpb);
    est = estimate(rent, elf.bytes);
    add('rent', consistent ? 'pass' : 'warn', {
      lamportsPerByte,
      formulaMatches: consistent,
      perAccount: Object.fromEntries(sizes.slice(1).map((s) => [String(s), live.get(s)])),
    });
    add('fees', 'info', {
      lamportsPerSignature: 5000,
      priorityFee: 0,
      deployWriteTransactions: est.writeTransactions,
    });
  } catch (error) {
    add('rent', 'fail', { rpcError: message(error) });
  }

  // 8. Role configuration and balances (read-only).
  const required = REQUIRED_ROLES[input.purpose];
  const missing = required.filter((r) => input.roles[r] === undefined);
  add('roles', missing.length === 0 ? (input.purpose === 'info' ? 'info' : 'pass') : 'fail', {
    required,
    configured: Object.keys(input.roles),
    missing,
  });
  for (const [roleName, pubkey] of Object.entries(input.roles) as [RoleName, Address][]) {
    if (est === null) {
      add(`balance-${roleName}`, 'fail', {
        address: pubkey,
        error: 'no estimate (rent unavailable)',
      });
      continue;
    }
    const need = est.roles[roleName];
    try {
      const balance = await deps.getBalance(pubkey);
      if (typeof balance !== 'bigint') {
        throw new Error('malformed balance');
      }
      add(`balance-${roleName}`, balance >= need.peak ? 'pass' : 'fail', {
        address: pubkey,
        balance: sol(balance),
        peakRequired: sol(need.peak),
        recommended: sol(est.recommended[roleName]),
      });
    } catch (error) {
      add(`balance-${roleName}`, 'fail', { address: pubkey, rpcError: message(error) });
    }
  }
  return finish();

  function finish(): PreflightResult {
    const blockers: string[] = checks
      .filter((c) => c.status === 'fail')
      .map((c) => `check ${c.id} failed`);
    if (input.purpose === 'info') {
      blockers.push('informational preflight: never a deployment or acceptance readiness');
    } else {
      if (input.programId === undefined) {
        blockers.push('the expected program ID is required');
      } else if (input.purpose === 'deploy' && programIdState !== 'unused') {
        blockers.push(`program ID state ${programIdState}: a first deployment needs it unused`);
      } else if (input.purpose === 'accept' && programIdState !== 'deployed-with-this-build') {
        blockers.push(`program ID state ${programIdState}: acceptance needs exactly this build`);
      }
      for (const r of REQUIRED_ROLES[input.purpose]) {
        const c = checks.find((x) => x.id === `balance-${r}`);
        if (c === undefined) {
          blockers.push(`role ${r} is not configured`);
        } else if (c.status !== 'pass') {
          blockers.push(`role ${r} is not sufficiently funded`);
        }
      }
    }
    const unique = [...new Set(blockers)];
    const ready = input.purpose !== 'info' && unique.length === 0;
    return {
      tool: 'solqrypt-devnet-preflight',
      version: 2,
      time: (input.now ?? (() => new Date()))().toISOString(),
      purpose: input.purpose,
      mode: profile.mode,
      rehearsal: profile.rehearsal,
      network: profile.network,
      endpointHost: host,
      genesisHash: genesis,
      programSha256: elf.sha256,
      programBytes: elf.bytes,
      programId: input.programId ?? null,
      programIdState,
      roles: { ...input.roles },
      lamportsPerByte,
      estimate: est,
      checks,
      ready,
      blockers: unique,
      status: input.purpose === 'info' ? 'informational' : ready ? 'ready' : 'not-ready',
    };
  }
}

// ------------------------------------------------------------- consuming a preflight record

export interface PreflightExpectation {
  readonly purpose: Exclude<Purpose, 'info'>;
  readonly mode: RunMode;
  readonly url: string;
  readonly genesisHash: string;
  readonly programSha256: string;
  readonly programId: string;
  readonly roles: Partial<Record<RoleName, string>>;
  readonly now: Date;
  /** Maximum age (default 60 minutes) and tolerated clock skew into the future (default 60 s). */
  readonly maxAgeMs?: number;
  readonly maxSkewMs?: number;
}

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/;

/**
 * Checks a stored preflight result before a state-changing step: right tool and version,
 * purpose, mode, ready, endpoint host, genesis, binary, program ID and role addresses; the
 * timestamp must be a valid UTC ISO-8601 time, not in the future (beyond the skew) and not
 * stale. Returns the problems (empty when acceptable).
 */
export function validatePreflightRecord(record: unknown, expect: PreflightExpectation): string[] {
  const problems: string[] = [];
  if (typeof record !== 'object' || record === null) {
    return ['not a JSON object'];
  }
  const r = record as Record<string, unknown>;
  const profile = profileFor(expect.mode);
  if (r['tool'] !== 'solqrypt-devnet-preflight' || r['version'] !== 2) {
    problems.push('not a version 2 preflight result');
  }
  if (r['purpose'] !== expect.purpose) {
    problems.push(`purpose ${String(r['purpose'])}, expected ${expect.purpose}`);
  }
  if (r['mode'] !== expect.mode || r['rehearsal'] !== profile.rehearsal) {
    problems.push(`mode ${String(r['mode'])}, expected ${expect.mode}`);
  }
  if (r['ready'] !== true || r['status'] !== 'ready') {
    problems.push(`not ready (${String(r['status'])})`);
  }
  let host = '';
  try {
    host = assertProfileEndpoint(expect.url, profile).host;
  } catch (error) {
    problems.push(`endpoint refused: ${message(error)}`);
  }
  if (r['endpointHost'] !== host) {
    problems.push(`endpoint ${String(r['endpointHost'])} differs from ${host}`);
  }
  if (r['genesisHash'] !== expect.genesisHash) {
    problems.push('genesis differs');
  }
  if (r['programSha256'] !== expect.programSha256 || r['programSha256'] !== profile.binarySha256) {
    problems.push('binary differs');
  }
  if (r['programId'] !== expect.programId) {
    problems.push('program ID differs');
  }
  const roles = (r['roles'] ?? {}) as Record<string, unknown>;
  for (const role of REQUIRED_ROLES[expect.purpose]) {
    const want = expect.roles[role];
    if (want === undefined || roles[role] !== want) {
      problems.push(`role ${role} differs or is missing`);
    }
  }
  const time = r['time'];
  const parsed = typeof time === 'string' && ISO.test(time) ? Date.parse(time) : Number.NaN;
  if (Number.isNaN(parsed)) {
    problems.push('invalid timestamp');
  } else {
    const age = expect.now.getTime() - parsed;
    if (age < -(expect.maxSkewMs ?? 60_000)) {
      problems.push('timestamp in the future');
    } else if (age > (expect.maxAgeMs ?? 60 * 60_000)) {
      problems.push('stale (older than the maximum age)');
    }
  }
  return problems;
}

export function toJson(value: unknown): string {
  return `${JSON.stringify(value, (_k, v: unknown) => (typeof v === 'bigint' ? v.toString() : v), 2)}\n`;
}

function arg(argv: readonly string[], name: string): string | undefined {
  const i = argv.indexOf(`--${name}`);
  return i >= 0 ? argv[i + 1] : undefined;
}

async function main(argv: readonly string[]): Promise<number> {
  const root = resolve(dirname(fileURLToPath(import.meta.url)), '../../..');
  const mode = modeFromArgv(argv);
  const profile = profileFor(mode);
  const url = arg(argv, 'url') ?? 'https://api.devnet.solana.com';
  const purpose = arg(argv, 'purpose') ?? 'info';
  if (purpose !== 'info' && purpose !== 'deploy' && purpose !== 'accept') {
    throw new RegistryError('INVALID_ARGUMENT', '--purpose must be info, deploy or accept');
  }
  const programPath = arg(argv, 'program-so') ?? resolve(root, profile.binaryFile);
  const roles: PreflightInput['roles'] = {};
  for (const r of ['deployer', 'owner-a', 'relayer', 'owner-b'] as const) {
    const v = arg(argv, r);
    if (v !== undefined) {
      roles[r] = address(v);
    }
  }
  const programIdArg = arg(argv, 'program-id');
  // Mainnet rejection and an existing output path are refused before any request.
  assertProfileEndpoint(url, profile);
  const out = arg(argv, 'out');
  if (out !== undefined) {
    reserved = reserveEvidence(out, { tool: 'solqrypt-devnet-preflight' });
  }
  const kit = createSolanaRpc(url);
  const result = await runPreflight(
    {
      url,
      mode,
      purpose,
      program: readFileSync(programPath),
      programId: programIdArg === undefined ? undefined : address(programIdArg),
      roles,
    },
    {
      rpc: fromKitRpc(kit),
      getVersion: async () => (await kit.getVersion().send())['solana-core'],
      getBalance: async (a) => (await kit.getBalance(a, { commitment: 'finalized' }).send()).value,
    },
  );
  for (const c of result.checks) {
    console.log(`${c.status.toUpperCase().padEnd(4)} ${c.id}`);
  }
  if (result.estimate !== null) {
    console.log(
      `required (peak, all roles): ${sol(result.estimate.totalPeak)} SOL; recommended funding: ${sol(result.estimate.totalRecommended)} SOL`,
    );
  }
  for (const b of result.blockers) {
    console.log(`BLOCKER ${b}`);
  }
  console.log(`status: ${result.status} (purpose ${purpose}, mode ${mode})`);
  reserved?.write(result);
  reserved?.close();
  return result.status === 'not-ready' ? 1 : 0;
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    process.exit(await main(process.argv));
  } catch (error) {
    // A reserved output that never received a result is removed (only if still a placeholder).
    reserved?.abandon();
    console.error(`REFUSED ${message(error)}`);
    process.exit(2);
  }
}
