/**
 * Example 1 — offline: messages, addresses, instructions, cluster checks. No network.
 *
 *   npm run build && node sdk/registry/examples/offline.ts
 */
import { pathToFileURL } from 'node:url';

import { address, generateKeyPairSigner } from '@solana/kit';
import {
  assertEndpointAllowed,
  assertGenesis,
  DEVNET_GENESIS_HASH,
  encodeRegistryMessage,
  findIdentityAddress,
  findKeyAddress,
  findStageAddress,
  isRegistryError,
  MAINNET_GENESIS_HASH,
  MessageKind,
  networkIdFor,
  signatureFragmentInstructions,
} from '@solqrypt/registry';

export async function main(log: (line: string) => void = console.log): Promise<void> {
  // A program id is fixed per deployment; this one is only an example value.
  const programId = address('8qbHbw2BbbTHBW1sbeqakYXVKRQM8Ne7pLK7m6CVfeR');
  const owner = await generateKeyPairSigner();
  const relayer = await generateKeyPairSigner();

  const [identity] = await findIdentityAddress(programId, owner.address);
  const [key] = await findKeyAddress(programId, identity, 0n);
  const [stage] = await findStageAddress(programId, identity, relayer.address);
  log(`identity ${identity}`);
  log(`key (generation 0) ${key}`);
  log(`stage of the relayer ${stage}`);

  // The 162-byte message an ML-DSA-65 key signs to authorize a counter increment on Devnet.
  const message = encodeRegistryMessage({
    kind: MessageKind.CounterIncrement,
    networkId: networkIdFor('devnet'),
    programId,
    owner: owner.address,
    keyDigest: new Uint8Array(32).fill(7), // keyDigest(publicKey) in real use
    generation: 0n,
    nonce: 1n,
    expirySlot: 400_000_000n,
  });
  log(`message bytes ${String(message.length)}`);

  // A 3,309-byte signature is staged in four fragments (943, 943, 943, 480 bytes).
  const fragments = signatureFragmentInstructions({
    programId,
    payer: relayer.address,
    identity,
    stage,
    nonce: 1n,
    expirySlot: 400_000_000n,
    signature: new Uint8Array(3309),
  });
  log(`fragments ${fragments.map((ix) => String((ix.data?.length ?? 0) - 19)).join(', ')}`);

  // Cluster checks: Devnet passes, Mainnet is rejected by URL and by genesis hash.
  assertEndpointAllowed('https://api.devnet.solana.com', 'devnet');
  assertGenesis(DEVNET_GENESIS_HASH, 'devnet');
  for (const check of [
    () => assertEndpointAllowed('https://api.mainnet-beta.solana.com', 'devnet'),
    () => assertGenesis(MAINNET_GENESIS_HASH, 'devnet'),
  ]) {
    try {
      check();
      throw new Error('Mainnet was not rejected');
    } catch (error) {
      if (!isRegistryError(error, 'MAINNET_REJECTED')) {
        throw error;
      }
      log(`rejected: ${error.code}`);
    }
  }
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await main();
}
