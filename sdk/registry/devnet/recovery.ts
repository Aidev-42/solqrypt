/**
 * Interrupted-deployment recovery (F13) — read-only inspection.
 *
 * `deploy-devnet.sh` writes a deployment intent (public data only) BEFORE anything is sent:
 * mode, endpoint host, genesis, program ID, buffer address, deployer, upgrade authority, binary
 * hash and size. From that intent alone this module classifies the on-chain state, so an
 * interrupted deployment can be recovered even though no deployment evidence exists:
 *
 *   not-started            no buffer, no program
 *   buffer-partial         our buffer exists; every written chunk equals the binary; some empty
 *   buffer-complete        our buffer holds the whole binary; program not deployed
 *   deployed               the program holds exactly the binary (buffer consumed): evidence can
 *                          be recovered with `cleanup-devnet.sh recover-evidence`
 *   buffer-inconsistent    a chunk differs from the binary (never resumed; close only)
 *   pending                the latest (confirmed) state differs from the finalized one — a
 *                          transaction is still settling: every action is refused until it is
 *                          finalized
 *   foreign                the buffer or program address holds an account this run did not
 *                          create (wrong owner, type or authority): refused
 *
 *   node sdk/registry/devnet/recovery.ts inspect --url <URL> --intent deploy-intent.json
 *   node sdk/registry/devnet/recovery.ts check-close-buffer --url <URL> --intent <F> \
 *     --buffer <ADDRESS> --authority <PUBKEY>
 *   node sdk/registry/devnet/recovery.ts check-resume --url <URL> --intent <F>
 *
 * Every command re-checks endpoint, cluster genesis and endpoint host against the intent.
 */
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { address, createSolanaRpc, getBase58Decoder } from '@solana/kit';
import { RegistryError } from '@solqrypt/registry';

import { kitReadAccount, type RawAccount, type ReadAccount } from './chain.ts';
import {
  assertProfileEndpoint,
  assertProfileGenesis,
  LOADER_V3,
  profileFor,
  sha256Hex,
  type RunMode,
} from './common.ts';
import { WRITE_CHUNK_BYTES } from './estimate.ts';
import { toJson } from './preflight.ts';

export interface DeployIntent {
  readonly tool: 'solqrypt-devnet-deploy-intent';
  readonly version: 1;
  readonly time: string;
  readonly mode: RunMode;
  readonly endpointHost: string;
  readonly genesisHash: string;
  readonly programId: string;
  readonly buffer: string;
  readonly deployer: string;
  readonly upgradeAuthority: string;
  readonly binarySha256: string;
  readonly binaryBytes: number;
}

/** Strict parse of an intent file; throws on any missing or malformed field. */
export function parseIntent(value: unknown): DeployIntent {
  if (typeof value !== 'object' || value === null) {
    throw new RegistryError('INVALID_ARGUMENT', 'not a valid deployment intent');
  }
  const v = value as Record<string, unknown>;
  const b58 = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
  const ok =
    v['tool'] === 'solqrypt-devnet-deploy-intent' &&
    v['version'] === 1 &&
    typeof v['time'] === 'string' &&
    (v['mode'] === 'devnet' ||
      v['mode'] === 'rehearsal-devnet-elf' ||
      v['mode'] === 'rehearsal-localnet') &&
    typeof v['endpointHost'] === 'string' &&
    typeof v['genesisHash'] === 'string' &&
    b58.test(v['genesisHash']) &&
    ['programId', 'buffer', 'deployer', 'upgradeAuthority'].every((k) => b58.test(String(v[k]))) &&
    typeof v['binarySha256'] === 'string' &&
    /^[0-9a-f]{64}$/.test(v['binarySha256']) &&
    Number.isInteger(v['binaryBytes']) &&
    (v['binaryBytes'] as number) > 0;
  if (!ok) {
    throw new RegistryError('INVALID_ARGUMENT', 'not a valid deployment intent');
  }
  if (v['binarySha256'] !== profileFor(v['mode'] as RunMode).binarySha256) {
    throw new RegistryError('PROGRAM_MISMATCH', 'the intent names another build than its mode');
  }
  return v as unknown as DeployIntent;
}

// Loader-v3 account states (bincode enum, u32 tag).
const BUFFER = 1;
const PROGRAM = 2;
const PROGRAMDATA = 3;
export const BUFFER_METADATA_BYTES = 37;
export const PROGRAMDATA_METADATA_BYTES = 45;

function tag(data: Uint8Array): number {
  return data.length >= 4 ? new DataView(data.buffer, data.byteOffset, 4).getUint32(0, true) : -1;
}
const b58 = (bytes: Uint8Array): string => getBase58Decoder().decode(bytes);

/** Authority of a Buffer (`Option<Pubkey>` after the tag), or null if none/malformed. */
export function bufferAuthority(data: Uint8Array): string | null {
  return data.length >= 37 && tag(data) === BUFFER && data[4] === 1
    ? b58(data.subarray(5, 37))
    : null;
}

export interface ChunkReport {
  readonly chunks: number;
  readonly written: number;
  readonly empty: number;
  readonly differing: number;
}

/**
 * Compares buffer contents with the binary, chunk by chunk (the CLI writes 916-byte chunks in
 * any order): each chunk must equal the binary or be all zero (not yet written).
 */
export function compareChunks(content: Uint8Array, binary: Uint8Array): ChunkReport {
  let written = 0;
  let empty = 0;
  let differing = 0;
  const chunks = Math.ceil(binary.length / WRITE_CHUNK_BYTES);
  for (let i = 0; i < chunks; i += 1) {
    const from = i * WRITE_CHUNK_BYTES;
    const to = Math.min(from + WRITE_CHUNK_BYTES, binary.length);
    const got = content.subarray(from, to);
    const want = binary.subarray(from, to);
    if (got.length === want.length && got.every((b, j) => b === want[j])) {
      written += 1;
    } else if (got.length === want.length && got.every((b) => b === 0)) {
      empty += 1;
    } else {
      differing += 1;
    }
  }
  return { chunks, written, empty, differing };
}

export type DeploymentState =
  | 'not-started'
  | 'buffer-partial'
  | 'buffer-complete'
  | 'buffer-inconsistent'
  | 'deployed'
  | 'pending'
  | 'foreign';

export interface Inspection {
  readonly state: DeploymentState;
  readonly reasons: readonly string[];
  readonly buffer: {
    readonly address: string;
    readonly exists: boolean;
    readonly owner: string | null;
    readonly authority: string | null;
    readonly lamports: bigint | null;
    readonly chunks: ChunkReport | null;
  };
  readonly program: {
    readonly exists: boolean;
    readonly programData: string | null;
    readonly sha256: string | null;
    readonly upgradeAuthority: string | null;
  };
  readonly contextSlot: bigint;
}

/**
 * Classifies the on-chain deployment state of an intent (read-only), from `finalized` reads.
 * With `readLatest` (a `confirmed` reader) a buffer or program whose existence differs between
 * the two commitments is reported as `pending`.
 */
export async function inspectDeployment(
  read: ReadAccount,
  intent: DeployIntent,
  binary: Uint8Array,
  readLatest?: ReadAccount,
): Promise<Inspection> {
  if (sha256Hex(binary) !== intent.binarySha256 || binary.length !== intent.binaryBytes) {
    throw new RegistryError('PROGRAM_MISMATCH', 'the local binary is not the one in the intent');
  }
  const reasons: string[] = [];
  const runKeys = new Set([intent.deployer, intent.upgradeAuthority]);
  const buf = await read(address(intent.buffer));
  const prog = await read(address(intent.programId));
  let contextSlot = buf.contextSlot < prog.contextSlot ? buf.contextSlot : prog.contextSlot;

  let bufferInfo: Inspection['buffer'] = {
    address: intent.buffer,
    exists: false,
    owner: null,
    authority: null,
    lamports: null,
    chunks: null,
  };
  let foreign = false;
  let chunks: ChunkReport | null = null;
  if (buf.account !== null) {
    const a: RawAccount = buf.account;
    const authority = bufferAuthority(a.data);
    if (a.owner !== LOADER_V3) {
      foreign = true;
      reasons.push(`buffer address owned by ${a.owner}, not loader-v3`);
    } else if (tag(a.data) !== BUFFER) {
      foreign = true;
      reasons.push('buffer address is not a loader-v3 Buffer');
    } else if (authority === null || !runKeys.has(authority)) {
      foreign = true;
      reasons.push(`buffer authority ${String(authority)} is not a key of this run`);
    } else {
      chunks = compareChunks(a.data.subarray(BUFFER_METADATA_BYTES), binary);
      if (a.data.length - BUFFER_METADATA_BYTES !== binary.length) {
        reasons.push('buffer size differs from the binary');
        chunks = { ...chunks, differing: chunks.differing + 1 };
      }
    }
    bufferInfo = {
      address: intent.buffer,
      exists: true,
      owner: a.owner,
      authority,
      lamports: a.lamports,
      chunks,
    };
  }

  let programInfo: Inspection['program'] = {
    exists: false,
    programData: null,
    sha256: null,
    upgradeAuthority: null,
  };
  let deployed = false;
  if (prog.account !== null) {
    const p = prog.account;
    if (p.owner !== LOADER_V3 || tag(p.data) !== PROGRAM || p.data.length < 36) {
      foreign = true;
      reasons.push('program address holds an account that is not a loader-v3 program');
      programInfo = { ...programInfo, exists: true };
    } else {
      const programData = b58(p.data.subarray(4, 36));
      const pd = await read(address(programData));
      contextSlot = pd.contextSlot < contextSlot ? pd.contextSlot : contextSlot;
      const d = pd.account?.data ?? new Uint8Array(0);
      const upgradeAuthority =
        tag(d) === PROGRAMDATA && d[12] === 1 ? b58(d.subarray(13, 45)) : null;
      const sha = tag(d) === PROGRAMDATA ? sha256Hex(d.subarray(PROGRAMDATA_METADATA_BYTES)) : null;
      programInfo = { exists: true, programData, sha256: sha, upgradeAuthority };
      if (sha === intent.binarySha256 && upgradeAuthority === intent.upgradeAuthority) {
        deployed = true;
      } else {
        foreign = true;
        reasons.push('the program holds another build or another upgrade authority');
      }
    }
  }

  let pending = false;
  if (readLatest !== undefined) {
    const latestBuffer = await readLatest(address(intent.buffer));
    const latestProgram = await readLatest(address(intent.programId));
    if (
      (latestBuffer.account === null) !== (buf.account === null) ||
      (latestProgram.account === null) !== (prog.account === null) ||
      (latestBuffer.account !== null &&
        buf.account !== null &&
        sha256Hex(latestBuffer.account.data) !== sha256Hex(buf.account.data))
    ) {
      pending = true;
      reasons.push('a transaction is still settling (confirmed and finalized states differ)');
    }
  }
  let state: DeploymentState;
  if (pending) {
    state = 'pending';
  } else if (foreign) {
    state = 'foreign';
  } else if (deployed) {
    state = 'deployed';
    if (bufferInfo.exists) {
      reasons.push('program deployed while the buffer still exists (closable)');
    }
  } else if (!bufferInfo.exists) {
    state = 'not-started';
  } else if (chunks !== null && chunks.differing > 0) {
    state = 'buffer-inconsistent';
  } else if (chunks !== null && chunks.empty === 0) {
    state = 'buffer-complete';
  } else {
    state = 'buffer-partial';
  }
  return { state, reasons, buffer: bufferInfo, program: programInfo, contextSlot };
}

// ------------------------------------------------------------------------------------ CLI

function arg(argv: readonly string[], name: string): string {
  const i = argv.indexOf(`--${name}`);
  const v = i >= 0 ? argv[i + 1] : undefined;
  if (v === undefined) {
    throw new RegistryError('INVALID_ARGUMENT', `missing --${name}`);
  }
  return v;
}

async function main(argv: readonly string[]): Promise<number> {
  const command = argv[2];
  const root = resolve(dirname(fileURLToPath(import.meta.url)), '../../..');
  const intent = parseIntent(JSON.parse(readFileSync(arg(argv, 'intent'), 'utf8')));
  const profile = profileFor(intent.mode);
  const url = arg(argv, 'url');
  const host = assertProfileEndpoint(url, profile).host;
  if (host !== intent.endpointHost) {
    throw new RegistryError(
      'UNSUPPORTED_CLUSTER',
      `endpoint ${host} differs from the intent's ${intent.endpointHost}`,
    );
  }
  const kit = createSolanaRpc(url);
  const genesis = await kit.getGenesisHash().send();
  assertProfileGenesis(genesis, profile);
  if (genesis !== intent.genesisHash) {
    throw new RegistryError('UNSUPPORTED_CLUSTER', 'the cluster genesis differs from the intent');
  }
  const binary = readFileSync(resolve(root, profile.binaryFile));
  const inspection = await inspectDeployment(
    kitReadAccount(kit),
    intent,
    binary,
    kitReadAccount(kit, 'confirmed'),
  );
  if (command === 'inspect') {
    process.stdout.write(toJson(inspection));
    return 0;
  }
  if (command === 'check-close-buffer') {
    const buffer = arg(argv, 'buffer');
    const authority = arg(argv, 'authority');
    const problems: string[] = [];
    if (buffer !== intent.buffer) {
      problems.push('not the buffer recorded in the intent');
    }
    if (!inspection.buffer.exists) {
      problems.push('the buffer does not exist (nothing to close)');
    } else if (inspection.buffer.owner !== LOADER_V3 || inspection.buffer.authority === null) {
      problems.push('not a loader-v3 buffer of this run');
    } else if (inspection.buffer.authority !== authority) {
      problems.push(`buffer authority is ${inspection.buffer.authority}, not ${authority}`);
    }
    if (inspection.state === 'foreign' || inspection.state === 'pending') {
      problems.push(`state ${inspection.state}: ${inspection.reasons.join('; ')}`);
    }
    if (problems.length > 0) {
      console.error(`REFUSED: ${problems.join('; ')}`);
      return 1;
    }
    console.log(
      `buffer ${buffer}: state ${inspection.state}, ${String(inspection.buffer.lamports)} lamports, authority ${authority}`,
    );
    return 0;
  }
  if (command === 'check-resume') {
    if (inspection.state !== 'buffer-partial' && inspection.state !== 'buffer-complete') {
      console.error(
        `REFUSED: state ${inspection.state} cannot be resumed${inspection.reasons.length > 0 ? `: ${inspection.reasons.join('; ')}` : ''}`,
      );
      return 1;
    }
    const c = inspection.buffer.chunks;
    console.log(
      `resumable: ${inspection.state}; ${String(c?.written)} of ${String(c?.chunks)} chunks written and equal to the binary`,
    );
    return 0;
  }
  throw new RegistryError('INVALID_ARGUMENT', 'unknown command');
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
