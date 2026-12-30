/**
 * Network binding of an ML-DSA-65 authorizer (F11), checked before any transaction is sent.
 *
 * The program build verifies messages for one network only (the Devnet build: Devnet network
 * id; the localnet build: localnet id). An authorizer bound to another network refuses every
 * message, which the original P5 acceptance tool would only have discovered after its first
 * enrollment transaction had landed. This check proves, without sending anything:
 *
 *  1. the key is bound to the run profile's network (declared network and 32-byte id);
 *  2. it signs a message of that network — an inert probe: expiry slot 0 (already expired for
 *     every program state), maximal nonce, generation 0; the signature is discarded;
 *  3. it refuses the same message for the other network (AUTHORIZER_REFUSED) and for the
 *     Mainnet network id (MAINNET_REJECTED), without producing a signature.
 */
import type { Address } from '@solana/kit';
import {
  decodeGenesisHash,
  encodeRegistryMessage,
  keyDigest,
  MAINNET_GENESIS_HASH,
  MessageKind,
  ML_DSA_65_SIGNATURE_BYTES,
  networkIdFor,
  RegistryError,
  type RegistryAuthorizer,
  type RegistryCluster,
} from '@solqrypt/registry';

import type { RunProfile } from './common.ts';

/** Mainnet network id as a build would bind it: the 32 bytes of the Mainnet genesis hash. */
const MAINNET_NETWORK_ID = decodeGenesisHash(MAINNET_GENESIS_HASH);

export interface BoundKey {
  readonly raw: RegistryAuthorizer;
  readonly network: RegistryCluster;
  readonly networkId: Uint8Array;
}

export interface NetworkBindingRecord {
  readonly network: RegistryCluster;
  readonly networkIdHex: string;
  readonly probeSignatureBytes: number;
  readonly otherNetworkRefused: string;
  readonly mainnetRefused: string;
}

async function refusal(run: () => Promise<unknown>): Promise<string> {
  try {
    await run();
    return 'signed';
  } catch (error) {
    return error instanceof RegistryError ? error.code : String(error);
  }
}

export async function assertNetworkBinding(
  key: BoundKey,
  profile: RunProfile,
  programId: Address,
  owner: Address,
): Promise<NetworkBindingRecord> {
  const hex = Buffer.from(key.networkId).toString('hex');
  if (key.network !== profile.network || hex !== profile.networkIdHex) {
    throw new RegistryError(
      'AUTHORIZER_REFUSED',
      `the key is bound to ${key.network} (${hex.slice(0, 16)}…), the run needs ${profile.network}`,
    );
  }
  const other: RegistryCluster = profile.network === 'devnet' ? 'localnet' : 'devnet';
  const probe = async (networkId: Uint8Array) =>
    encodeRegistryMessage({
      kind: MessageKind.CounterIncrement,
      networkId,
      programId,
      owner,
      keyDigest: await keyDigest(key.raw.publicKey),
      generation: 0n,
      nonce: 0xffff_ffff_ffff_ffffn,
      expirySlot: 0n,
    });
  const signature = await key.raw.sign(await probe(networkIdFor(profile.network)));
  if (signature.length !== ML_DSA_65_SIGNATURE_BYTES) {
    throw new RegistryError('AUTHORIZER_REFUSED', 'the probe signature is malformed');
  }
  const otherNetworkRefused = await refusal(async () =>
    key.raw.sign(await probe(networkIdFor(other))),
  );
  const mainnetRefused = await refusal(async () => key.raw.sign(await probe(MAINNET_NETWORK_ID)));
  if (otherNetworkRefused !== 'AUTHORIZER_REFUSED' || mainnetRefused !== 'MAINNET_REJECTED') {
    throw new RegistryError(
      'AUTHORIZER_REFUSED',
      `binding not strict: other network ${otherNetworkRefused}, Mainnet ${mainnetRefused}`,
    );
  }
  return {
    network: key.network,
    networkIdHex: hex,
    probeSignatureBytes: signature.length,
    otherNetworkRefused,
    mainnetRefused,
  };
}
