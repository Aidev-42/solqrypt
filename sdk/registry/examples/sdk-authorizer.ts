/**
 * Example 2 — an ML-DSA-65 authorizer backed by @solqrypt/sdk (native addon).
 *
 *   npm run build:node && npm run build && node sdk/registry/examples/sdk-authorizer.ts
 *
 * The private key stays in a Rust-owned handle; the authorizer only signs well-formed registry
 * messages for the bound network, program and owner. Keep real keys in a keystore
 * (`backend.keystore.seal`) and never log them.
 */
import { pathToFileURL } from 'node:url';

import { address } from '@solana/kit';
import { loadNodeBackend } from '@solqrypt/sdk/node';
import {
  backendAuthorizer,
  encodeRegistryMessage,
  keyDigest,
  MessageKind,
  networkIdFor,
} from '@solqrypt/registry';

export async function main(log: (line: string) => void = console.log): Promise<void> {
  const backend = await loadNodeBackend();
  const scheme = await backend.signatureScheme('ML-DSA-65');
  const keyPair = await scheme.generateKeyPair();
  const programId = address('8qbHbw2BbbTHBW1sbeqakYXVKRQM8Ne7pLK7m6CVfeR');
  const owner = address('GH7ome3EiwEr7tu9JuTh2dpYWBJK3z69Xm1ZE3MEE6JC');
  const networkId = networkIdFor('localnet');
  const authorizer = backendAuthorizer(scheme, keyPair, { networkId, programId, owner });
  try {
    const message = encodeRegistryMessage({
      kind: MessageKind.EnrollmentProof,
      networkId,
      programId,
      owner,
      keyDigest: await keyDigest(authorizer.publicKey),
      generation: 0n,
      nonce: 0n,
      expirySlot: 1_000n,
    });
    const signature = await authorizer.sign(message);
    await scheme.verify(keyPair.publicKey, message, signature);
    log(
      `public key ${String(authorizer.publicKey.length)} bytes, signature ${String(signature.length)} bytes, verified`,
    );
    log(`authorizer as JSON: ${JSON.stringify(authorizer)}`);
  } finally {
    keyPair.privateKey.destroy();
  }
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await main();
}
