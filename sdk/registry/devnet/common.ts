/**
 * Shared constants and helpers of the M5.6 P5 Devnet tooling.
 *
 * Everything here is either pure or read-only. Nothing in this module signs, sends, funds or
 * deploys. Keypair files are read only by `loadKeypairSigner`, on the owner's machine, into
 * in-memory signers; their contents are never logged or written.
 */
import { createHash } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';
import { resolve as resolvePath, sep } from 'node:path';

import {
  createKeyPairSignerFromBytes,
  getBase58Encoder,
  type Address,
  type KeyPairSigner,
} from '@solana/kit';
import {
  assertEndpointAllowed,
  assertGenesis,
  DEVNET_GENESIS_HASH,
  MAINNET_GENESIS_HASH,
  networkIdFor,
  RegistryError,
} from '@solqrypt/registry';

/** SHA-256 of `registry-v3-devnet.so` from the reproducible P1 build (results/p1-sha256.txt). */
export const DEVNET_BINARY_SHA256 =
  'a1d075c4f141542213ae4b7e4dd15d5ee16aac16a4d8c64f196aec6951fb4324';
/** SHA-256 of the localnet build: never deployable to Devnet. */
export const LOCALNET_BINARY_SHA256 =
  '66a4c1b2ef3c02b1b29654868d7e43cf0375366dfa76fa9bfd970714eaa3a6bc';
/** Size of the reproducible Devnet build, bytes. */
export const DEVNET_BINARY_BYTES = 95_280;

/** Feature gates recorded by the preflight (D1). */
export const FEATURES = {
  'SIMD-0500 (sBPF v0-v2 deployment disabled)': 'B8JJXCy5amZyWG9r7EnUYLwzXSXTxG7GZ1qZ1qggo83g',
  'transaction v1': 'txv1aq4pp281K9um3tnPgkfX8UqtFT6wcVW3hNezGLL',
  'SIMD-0437-1 rent 6,333': '4a6f7o7iTcA8hRDCrPLkSatnt5Ykxiu36wo5p1Tt12wC',
  'SIMD-0437-2 rent 5,080': '61BtM7BkDEE8Yq5fskEVAQT9mYA8qCejJWoLe5apqg81',
  'SIMD-0437-3 rent 2,575': 'Ftxb3ZKq7aNqgxDBbP7EonvR2RszZk9ctjdsTX38kQaz',
  'SIMD-0437-4 rent 1,322': 'GsUBNYNDPdMLHPD37TToHzrzcNcjpC9w5n1EcJk5iTaM',
  'SIMD-0437-5 rent 696': 'mZdnRh9T2EbDNvqKjkCR3bvo5c816tJaojtE9Xs7iuY',
} as const;

/** Protocol base fee per signature (lamports); priority fees are 0 unless configured. */
export const LAMPORTS_PER_SIGNATURE = 5_000n;
export const LAMPORTS_PER_SOL = 1_000_000_000n;

export const LOADER_V3 = 'BPFLoaderUpgradeab1e11111111111111111111111';

export { DEVNET_GENESIS_HASH, MAINNET_GENESIS_HASH };

/**
 * Strict Mainnet rejection for every Devnet tool: the URL must not name Mainnet, must be https
 * (loopback only in rehearsal mode) and carry no credentials. The genesis hash is checked
 * separately, in full, before anything else is done.
 */
export function assertDevnetEndpoint(url: string, rehearsal = false): URL {
  if (/mainnet/i.test(url)) {
    throw new RegistryError('MAINNET_REJECTED', 'the RPC endpoint names Mainnet');
  }
  const parsed = assertEndpointAllowed(url, rehearsal ? 'localnet' : 'devnet');
  if (!rehearsal && parsed.protocol !== 'https:') {
    throw new RegistryError('UNSUPPORTED_CLUSTER', 'Devnet tooling requires an https endpoint');
  }
  return parsed;
}

export function sha256Hex(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex');
}

export interface ElfCheck {
  readonly ok: boolean;
  readonly machine: number;
  readonly flags: number;
  readonly bytes: number;
  readonly sha256: string;
  readonly problems: string[];
}

/**
 * Deployment compatibility of an ELF: 64-bit little-endian, e_machine 247 (BPF), e_flags 3
 * (sBPF v3, the only format SIMD-0500 accepts), the pinned Devnet hash and not the localnet hash.
 */
export function checkDevnetElf(bytes: Uint8Array): ElfCheck {
  return checkElf(bytes, DEVNET_BINARY_SHA256);
}

/** As `checkDevnetElf`, against the pinned hash a run profile expects. */
export function checkElf(bytes: Uint8Array, expectedSha256: string): ElfCheck {
  const problems: string[] = [];
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const magic =
    bytes.length >= 64 &&
    bytes[0] === 0x7f &&
    bytes[1] === 0x45 &&
    bytes[2] === 0x4c &&
    bytes[3] === 0x46;
  if (!magic) {
    problems.push('not an ELF file');
  }
  if (bytes[4] !== 2 || bytes[5] !== 1) {
    problems.push('not a 64-bit little-endian ELF');
  }
  const machine = bytes.length >= 20 ? view.getUint16(18, true) : 0;
  const flags = bytes.length >= 52 ? view.getUint32(48, true) : 0;
  if (machine !== 247) {
    problems.push(`e_machine ${String(machine)}, expected 247 (BPF)`);
  }
  if (flags !== 3) {
    problems.push(`e_flags ${String(flags)}, expected 3 (sBPF v3)`);
  }
  const sha256 = sha256Hex(bytes);
  if (sha256 === LOCALNET_BINARY_SHA256 && expectedSha256 !== LOCALNET_BINARY_SHA256) {
    problems.push('this is the localnet build; it must never be deployed to Devnet');
  } else if (sha256 !== expectedSha256) {
    problems.push(
      expectedSha256 === DEVNET_BINARY_SHA256
        ? 'SHA-256 differs from the reproducible Devnet build'
        : 'SHA-256 differs from the expected build',
    );
  }
  return { ok: problems.length === 0, machine, flags, bytes: bytes.length, sha256, problems };
}

/** Decodes a feature account (bincode `Option<u64>`: tag byte, then the activation slot). */
export function decodeFeature(data: Uint8Array | null): { active: boolean; slot: bigint | null } {
  if (data === null || data.length < 1 || data[0] !== 1 || data.length < 9) {
    return { active: false, slot: null };
  }
  const slot = new DataView(data.buffer, data.byteOffset, data.byteLength).getBigUint64(1, true);
  return { active: true, slot };
}

export function explorerTx(signature: string): string {
  return `https://explorer.solana.com/tx/${signature}?cluster=devnet`;
}

export function explorerAddress(address: string): string {
  return `https://explorer.solana.com/address/${address}?cluster=devnet`;
}

/** Lamports as SOL with 9 decimals (exact). */
export function sol(lamports: bigint): string {
  const negative = lamports < 0n;
  const v = negative ? -lamports : lamports;
  return `${negative ? '-' : ''}${String(v / LAMPORTS_PER_SOL)}.${String(v % LAMPORTS_PER_SOL).padStart(9, '0')}`;
}

/**
 * Loads a Solana CLI keypair file (64-number JSON array) into an in-memory signer, on the owner's
 * machine. Refuses files readable by group or others (POSIX) and files inside the repository.
 * The bytes are zeroed after use; nothing is logged.
 */
export async function loadKeypairSigner(
  path: string,
  repositoryRoot?: string,
): Promise<KeyPairSigner> {
  const absolute = resolvePath(path);
  if (repositoryRoot !== undefined && absolute.startsWith(`${resolvePath(repositoryRoot)}${sep}`)) {
    throw new Error('keypair files must live outside the repository');
  }
  if (process.platform !== 'win32' && (statSync(absolute).mode & 0o077) !== 0) {
    throw new Error(`keypair file permissions too open (chmod 600 ${path})`);
  }
  const parsed: unknown = JSON.parse(readFileSync(absolute, 'utf8'));
  if (
    !Array.isArray(parsed) ||
    parsed.length !== 64 ||
    !parsed.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)
  ) {
    throw new Error('not a Solana keypair file');
  }
  const bytes = Uint8Array.from(parsed as number[]);
  try {
    return await createKeyPairSignerFromBytes(bytes);
  } finally {
    bytes.fill(0);
    (parsed as number[]).fill(0);
  }
}

/** Base58 address → 32 bytes (for comparisons). */
export function addressBytes(a: Address | string): Uint8Array {
  return Uint8Array.from(getBase58Encoder().encode(a));
}

// ------------------------------------------------------------------------------ run profiles

/**
 * How a tool runs:
 * - `devnet`: the real Devnet run (https endpoint, Devnet genesis, Devnet build, Devnet-domain
 *   messages, public Explorer links);
 * - `rehearsal-devnet-elf`: a local validator on loopback running the actual Devnet build with
 *   Devnet-domain messages (isolated acceptance of the Devnet ELF; F11);
 * - `rehearsal-localnet`: a local validator running the localnet build with localnet-domain
 *   messages (the P4 configuration).
 * Rehearsal modes never accept the Devnet genesis, so they can never act on Devnet.
 */
export type RunMode = 'devnet' | 'rehearsal-devnet-elf' | 'rehearsal-localnet';

export interface RunProfile {
  readonly mode: RunMode;
  readonly rehearsal: boolean;
  /** Authorization network of every key, and the cluster the client is created for. */
  readonly network: 'devnet' | 'localnet';
  /** 32-byte network id that network binds into every message (hex). */
  readonly networkIdHex: string;
  /** The genesis the endpoint must serve: Devnet, or a local (non-public) validator. */
  readonly genesis: 'devnet' | 'local';
  /** Pinned SHA-256 and repository path of the program build this mode runs. */
  readonly binarySha256: string;
  readonly binaryFile: string;
  /** Public Solana Explorer links (Devnet only). */
  readonly explorer: boolean;
  /** Cluster label used in approval phrases. */
  readonly label: 'DEVNET' | 'DEVNET-ELF-REHEARSAL' | 'LOCALNET-REHEARSAL';
}

const hex = (b: Uint8Array): string => Buffer.from(b).toString('hex');

export function profileFor(mode: RunMode): RunProfile {
  switch (mode) {
    case 'devnet':
      return {
        mode,
        rehearsal: false,
        network: 'devnet',
        networkIdHex: hex(networkIdFor('devnet')),
        genesis: 'devnet',
        binarySha256: DEVNET_BINARY_SHA256,
        binaryFile: 'target/local-sbf/registry-v3-devnet.so',
        explorer: true,
        label: 'DEVNET',
      };
    case 'rehearsal-devnet-elf':
      return {
        mode,
        rehearsal: true,
        network: 'devnet',
        networkIdHex: hex(networkIdFor('devnet')),
        genesis: 'local',
        binarySha256: DEVNET_BINARY_SHA256,
        binaryFile: 'target/local-sbf/registry-v3-devnet.so',
        explorer: false,
        label: 'DEVNET-ELF-REHEARSAL',
      };
    case 'rehearsal-localnet':
      return {
        mode,
        rehearsal: true,
        network: 'localnet',
        networkIdHex: hex(networkIdFor('localnet')),
        genesis: 'local',
        binarySha256: LOCALNET_BINARY_SHA256,
        binaryFile: 'target/local-sbf/registry-v3-localnet.so',
        explorer: false,
        label: 'LOCALNET-REHEARSAL',
      };
    default:
      throw new RegistryError('UNSUPPORTED_CLUSTER', 'unknown run mode');
  }
}

/** The run mode named on a command line: at most one rehearsal flag; default `devnet`. */
export function modeFromArgv(argv: readonly string[]): RunMode {
  const flags = (['rehearsal-devnet-elf', 'rehearsal-localnet'] as const).filter((m) =>
    argv.includes(`--${m}`),
  );
  if (flags.length > 1) {
    throw new RegistryError('INVALID_ARGUMENT', 'give at most one rehearsal mode');
  }
  return flags[0] ?? 'devnet';
}

/** Endpoint rules of a profile: Devnet needs https; rehearsals need loopback. */
export function assertProfileEndpoint(url: string, profile: RunProfile): URL {
  const parsed = assertDevnetEndpoint(url, profile.rehearsal);
  if (profile.rehearsal) {
    const host = parsed.hostname.replace(/^\[|\]$/g, '');
    if (host !== '127.0.0.1' && host !== 'localhost' && host !== '::1') {
      throw new RegistryError('UNSUPPORTED_CLUSTER', 'rehearsals run against loopback only');
    }
  }
  return parsed;
}

/** Genesis rules of a profile (complete 32-byte comparison; Mainnet and testnet refused). */
export function assertProfileGenesis(genesisHash: string, profile: RunProfile): void {
  assertGenesis(genesisHash, profile.genesis === 'devnet' ? 'devnet' : 'localnet');
}

/**
 * Typed approval phrase, bound to the action, the cluster label and the endpoint host:
 * `<ACTION> IN <LABEL> AT <host>`, e.g. `DEPLOY <ID> IN DEVNET AT api.devnet.solana.com`.
 */
export function approvalPhrase(action: string, profile: RunProfile, url: string): string {
  if (!/^[A-Z][A-Za-z0-9 ]{0,199}$/.test(action)) {
    throw new RegistryError('INVALID_ARGUMENT', 'malformed approval action');
  }
  return `${action} IN ${profile.label} AT ${assertProfileEndpoint(url, profile).host}`;
}
