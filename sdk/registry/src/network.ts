/**
 * Cluster allowlist, Mainnet rejection and program identity checks (amendment 4).
 *
 * Supported clusters: `localnet` (a loopback `solana-test-validator` running the `localnet`
 * build, network id `01..01`) and `devnet` (the `devnet` build, network id = the 32 bytes of the
 * Devnet genesis hash). Mainnet is rejected by endpoint name and by genesis hash at every entry
 * point; there is no Mainnet build and no code path that builds a Mainnet client.
 *
 * @packageDocumentation
 */

import { getBase58Encoder, type Address } from '@solana/kit';

import {
  addressBytes,
  bytesToAddress,
  equalBytes,
  readU64,
  sha256,
  slice,
  toHex,
} from './bytes.js';
import { LOADER_V3_ADDRESS, PROGRAM_DATA_METADATA_BYTES } from './constants.js';
import { RegistryError } from './errors.js';
import type { Commitment, RegistryRpc } from './rpc.js';

export type RegistryCluster = 'localnet' | 'devnet';

/** Devnet genesis hash (compiled into `registry-v3-devnet.so`); confirmed again in the Devnet preflight. */
export const DEVNET_GENESIS_HASH = 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG';
/** Mainnet-beta genesis hash. Used only to reject. */
export const MAINNET_GENESIS_HASH = '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d';
/** Testnet genesis hash. Used only to reject. */
export const TESTNET_GENESIS_HASH = '4uhcVJyU9pJkvQyS88uRDiswHXSCkY3zQawwpjk2NsNY';

/** Network id of the `localnet` build. */
export const LOCALNET_NETWORK_ID: Uint8Array = new Uint8Array(32).fill(0x01);

const base58 = getBase58Encoder();

/** Decodes a base58 genesis hash to exactly 32 bytes. */
export function decodeGenesisHash(text: string): Uint8Array {
  let bytes: Uint8Array;
  try {
    bytes = Uint8Array.from(base58.encode(text));
  } catch {
    throw new RegistryError('UNSUPPORTED_CLUSTER', 'the genesis hash is not valid base58');
  }
  if (bytes.length !== 32) {
    throw new RegistryError('UNSUPPORTED_CLUSTER', 'the genesis hash is not 32 bytes');
  }
  return bytes;
}

const MAINNET_BYTES = decodeGenesisHash(MAINNET_GENESIS_HASH);
const TESTNET_BYTES = decodeGenesisHash(TESTNET_GENESIS_HASH);
const DEVNET_BYTES = decodeGenesisHash(DEVNET_GENESIS_HASH);

/** True for the Mainnet genesis hash bytes (used by the authorizer as a last check). */
export function isMainnetNetworkId(networkId: Uint8Array): boolean {
  return equalBytes(networkId, MAINNET_BYTES);
}

function assertCluster(cluster: unknown): asserts cluster is RegistryCluster {
  if (cluster === 'mainnet' || cluster === 'mainnet-beta') {
    throw new RegistryError('MAINNET_REJECTED', 'Mainnet is not supported by this client');
  }
  if (cluster !== 'localnet' && cluster !== 'devnet') {
    throw new RegistryError('UNSUPPORTED_CLUSTER', 'only localnet and devnet are supported');
  }
}

/** Network id the program build for `cluster` binds into every signed message. */
export function networkIdFor(cluster: RegistryCluster): Uint8Array {
  assertCluster(cluster);
  return cluster === 'devnet' ? DEVNET_BYTES.slice() : LOCALNET_NETWORK_ID.slice();
}

function isLoopback(hostname: string): boolean {
  const host = hostname.replace(/^\[|\]$/g, '');
  return host === 'localhost' || host === '::1' || /^127(?:\.\d{1,3}){3}$/.test(host);
}

/**
 * Checks an RPC endpoint URL before any request: http(s) only; any host naming Mainnet is
 * rejected; `localnet` requires a loopback host; `devnet` requires HTTPS unless loopback.
 */
export function assertEndpointAllowed(endpoint: string, cluster: RegistryCluster): URL {
  assertCluster(cluster);
  let url: URL;
  try {
    url = new URL(endpoint);
  } catch {
    throw new RegistryError('UNSUPPORTED_CLUSTER', 'the RPC endpoint is not a URL');
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new RegistryError('UNSUPPORTED_CLUSTER', 'the RPC endpoint must use http or https');
  }
  if (url.username !== '' || url.password !== '') {
    throw new RegistryError('UNSUPPORTED_CLUSTER', 'credentials in the RPC URL are not accepted');
  }
  const host = url.hostname.toLowerCase();
  if (host.includes('mainnet') || endpoint.toLowerCase().includes('mainnet')) {
    throw new RegistryError('MAINNET_REJECTED', 'the RPC endpoint names Mainnet');
  }
  if (cluster === 'localnet' && !isLoopback(host)) {
    throw new RegistryError('UNSUPPORTED_CLUSTER', 'localnet requires a loopback RPC endpoint');
  }
  if (cluster === 'devnet' && url.protocol !== 'https:' && !isLoopback(host)) {
    throw new RegistryError('UNSUPPORTED_CLUSTER', 'devnet requires an https RPC endpoint');
  }
  return url;
}

/**
 * Checks the genesis hash reported by the RPC: the full decoded 32 bytes are compared. Mainnet
 * is rejected; testnet is unsupported; devnet must equal the Devnet genesis hash; localnet must
 * be none of the public clusters.
 */
export function assertGenesis(genesisHash: string, cluster: RegistryCluster): Uint8Array {
  assertCluster(cluster);
  const bytes = decodeGenesisHash(genesisHash);
  if (equalBytes(bytes, MAINNET_BYTES)) {
    throw new RegistryError('MAINNET_REJECTED', 'the RPC serves Mainnet');
  }
  if (equalBytes(bytes, TESTNET_BYTES)) {
    throw new RegistryError('UNSUPPORTED_CLUSTER', 'the RPC serves testnet');
  }
  const isDevnet = equalBytes(bytes, DEVNET_BYTES);
  if (cluster === 'devnet' && !isDevnet) {
    throw new RegistryError('UNSUPPORTED_CLUSTER', 'the RPC does not serve Devnet');
  }
  if (cluster === 'localnet' && isDevnet) {
    throw new RegistryError('UNSUPPORTED_CLUSTER', 'the RPC serves Devnet, not a local validator');
  }
  return bytes;
}

/** Reads and checks the genesis hash. */
export async function assertSupportedCluster(
  rpc: RegistryRpc,
  cluster: RegistryCluster,
): Promise<Uint8Array> {
  return assertGenesis(await rpc.getGenesisHash(), cluster);
}

export interface ProgramIdentity {
  readonly programId: Address;
  readonly programDataAddress: Address;
  /** SHA-256 of the ProgramData bytes after the 45-byte metadata (= `solana program dump`). */
  readonly programDataSha256: string;
  readonly elfBytes: number;
  readonly lastDeploySlot: bigint;
  readonly upgradeAuthority: Address | null;
}

/** Lowercase 64-character hexadecimal SHA-256, or throws `INVALID_ARGUMENT`. */
export function normalizeSha256(value: string): string {
  const lower = value.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(lower)) {
    throw new RegistryError(
      'INVALID_ARGUMENT',
      'expectedProgramDataSha256 must be 64 hexadecimal digits',
    );
  }
  return lower;
}

function u32(data: Uint8Array, offset: number): number {
  return new DataView(data.buffer, data.byteOffset, data.byteLength).getUint32(offset, true);
}

/**
 * Checks the deployed program: executable, owned by loader-v3, its ProgramData owned by loader-v3,
 * and (when given) the SHA-256 of the ProgramData ELF bytes. Throws `PROGRAM_MISMATCH`.
 */
export async function verifyProgram(
  rpc: RegistryRpc,
  programId: Address,
  expectedSha256: string | undefined,
  commitment: Commitment,
): Promise<ProgramIdentity> {
  const mismatch = (rule: string) =>
    new RegistryError('PROGRAM_MISMATCH', `program check failed: ${rule}`);
  const program = await rpc.getAccountInfo(programId, commitment);
  if (program?.owner !== LOADER_V3_ADDRESS || !program.executable) {
    throw mismatch('the program is not an executable loader-v3 account');
  }
  if (program.data.length !== 36 || u32(program.data, 0) !== 2) {
    throw mismatch('the program account is not a loader-v3 Program record');
  }
  const programDataAddress = bytesToAddress(slice(program.data, 4, 32));
  const programData = await rpc.getAccountInfo(programDataAddress, commitment);
  if (programData?.owner !== LOADER_V3_ADDRESS || programData.executable) {
    throw mismatch('the ProgramData account is missing or not owned by loader-v3');
  }
  const data = programData.data;
  if (data.length <= PROGRAM_DATA_METADATA_BYTES || u32(data, 0) !== 3) {
    throw mismatch('the ProgramData account is not a loader-v3 ProgramData record');
  }
  const option = data[12];
  if (option !== 0 && option !== 1) {
    throw mismatch('invalid upgrade-authority option');
  }
  const elf = data.subarray(PROGRAM_DATA_METADATA_BYTES);
  const digest = toHex(await sha256(elf));
  if (expectedSha256 !== undefined && digest !== normalizeSha256(expectedSha256)) {
    throw mismatch('the ProgramData SHA-256 differs from the expected value');
  }
  return {
    programId,
    programDataAddress,
    programDataSha256: digest,
    elfBytes: elf.length,
    lastDeploySlot: readU64(data, 4),
    upgradeAuthority: option === 1 ? bytesToAddress(slice(data, 13, 32)) : null,
  };
}

/** Used by tests: the 32 bytes of an address (re-exported helper). */
export function programIdBytes(programId: Address): Uint8Array {
  return addressBytes(programId);
}
