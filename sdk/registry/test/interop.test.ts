/**
 * S10: ML-DSA-65 interoperability through @solqrypt/sdk (Rust core; native addon and WASM).
 *
 * - Signatures made by m55-signer (fips204 0.5.1) over registry messages verify under both SDK
 *   backends; corrupted signatures and other messages do not.
 * - Signatures made through `backendAuthorizer` on each backend verify under the other backend.
 * - The full workflow runs on the mock ledger with real ML-DSA verification by the SDK.
 * - Optional: with SOLQRYPT_INTEROP_OUT set, SDK signatures are written for verification by
 *   m55-signer (fips204), done by the validation script; with SOLQRYPT_M55_SIGNER set, this test
 *   runs m55-signer itself.
 *
 * Missing native or WASM artifacts fail these tests; they never skip (as in @solqrypt/sdk).
 */
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import type { Backend, SignatureScheme } from '@solqrypt/sdk';
import { loadNodeBackend } from '@solqrypt/sdk/node';
import { loadWasmBackend, type WasmGlue } from '@solqrypt/sdk/wasm';
import { beforeAll, describe, expect, it } from 'vitest';

import { backendAuthorizer } from '../src/authorizer.js';
import { fromHex, toHex } from '../src/bytes.js';
import { IdentityStatus, MessageKind } from '../src/constants.js';
import { encodeRegistryMessage } from '../src/message.js';
import { LOCALNET_NETWORK_ID } from '../src/network.js';
import { keyDigest } from '../src/pda.js';
import { fixture, newClient, newLedger, PROGRAM_ID, testSigner } from './helpers/common.js';

interface InteropVector {
  name: string;
  publicKey: string;
  message: string;
  signature: string;
  corruptedSignature: string;
  otherMessage: string;
}
const vectors = (fixture('interop-vectors.json') as { vectors: InteropVector[] }).vectors;

const WASM_DIR = new URL('../../typescript/wasm/', import.meta.url);

async function loadWasm(): Promise<Backend> {
  const gluePath = fileURLToPath(new URL('solqrypt_wasm.js', WASM_DIR));
  const wasmPath = fileURLToPath(new URL('solqrypt_wasm_bg.wasm', WASM_DIR));
  if (!existsSync(gluePath) || !existsSync(wasmPath)) {
    throw new Error(
      'The WebAssembly module is not built (npm run build:wasm). This test does not skip.',
    );
  }
  const glue = (await import(
    /* @vite-ignore */ new URL('solqrypt_wasm.js', WASM_DIR).href
  )) as WasmGlue;
  return loadWasmBackend({ glue, wasm: readFileSync(wasmPath) });
}

let native: SignatureScheme<'ML-DSA-65'>;
let wasm: SignatureScheme<'ML-DSA-65'>;

beforeAll(async () => {
  native = await (await loadNodeBackend()).signatureScheme('ML-DSA-65');
  wasm = await (await loadWasm()).signatureScheme('ML-DSA-65');
});

const pk = (bytes: Uint8Array) => ({ algorithm: 'ML-DSA-65' as const, bytes });

describe('fips204 (m55-signer) signatures verify under both SDK backends', () => {
  it('uses at least 6 vectors with distinct keys', () => {
    expect(vectors.length).toBeGreaterThanOrEqual(6);
    expect(new Set(vectors.map((v) => v.publicKey)).size).toBe(vectors.length);
  });

  for (const v of vectors) {
    it(v.name, async () => {
      for (const scheme of [native, wasm]) {
        await expect(
          scheme.verify(pk(fromHex(v.publicKey)), fromHex(v.message), fromHex(v.signature)),
        ).resolves.toBeUndefined();
        await expect(
          scheme.verify(
            pk(fromHex(v.publicKey)),
            fromHex(v.message),
            fromHex(v.corruptedSignature),
          ),
        ).rejects.toMatchObject({ code: 'VERIFICATION_FAILED' });
        await expect(
          scheme.verify(pk(fromHex(v.publicKey)), fromHex(v.otherMessage), fromHex(v.signature)),
        ).rejects.toMatchObject({ code: 'VERIFICATION_FAILED' });
        // A registry message is signed with an empty context: a non-empty one must not verify.
        await expect(
          scheme.verify(
            pk(fromHex(v.publicKey)),
            fromHex(v.message),
            fromHex(v.signature),
            Uint8Array.of(1),
          ),
        ).rejects.toMatchObject({ code: 'VERIFICATION_FAILED' });
      }
    });
  }
});

describe('SDK authorizers interoperate across backends', () => {
  it('native-signed registry messages verify under WASM and vice versa', async () => {
    const out: { backend: string; publicKey: string; message: string; signature: string }[] = [];
    for (const [name, signer, verifier] of [
      ['native', native, wasm],
      ['wasm', wasm, native],
    ] as const) {
      const keyPair = await signer.generateKeyPair();
      const owner = (await testSigner(`owner/interop/${name}`)).address;
      const authorizer = backendAuthorizer(signer, keyPair, {
        networkId: LOCALNET_NETWORK_ID,
        programId: PROGRAM_ID,
        owner,
      });
      for (const kind of [
        MessageKind.EnrollmentProof,
        MessageKind.CounterIncrement,
        MessageKind.Revocation,
      ]) {
        const message = encodeRegistryMessage({
          kind,
          networkId: LOCALNET_NETWORK_ID,
          programId: PROGRAM_ID,
          owner,
          keyDigest: await keyDigest(authorizer.publicKey),
          generation: 0n,
          nonce: BigInt(kind),
          expirySlot: 1000n,
        });
        const signature = await authorizer.sign(message);
        expect(signature.length).toBe(3309);
        await expect(
          verifier.verify(pk(authorizer.publicKey), message, signature),
        ).resolves.toBeUndefined();
        await expect(
          signer.verify(pk(authorizer.publicKey), message, signature),
        ).resolves.toBeUndefined();
        out.push({
          backend: name,
          publicKey: toHex(authorizer.publicKey),
          message: toHex(message),
          signature: toHex(signature),
        });
      }
      // Bound authorizers refuse messages for another network, program or owner.
      const foreign = encodeRegistryMessage({
        kind: MessageKind.CounterIncrement,
        networkId: new Uint8Array(32).fill(0xa5),
        programId: PROGRAM_ID,
        owner,
        keyDigest: new Uint8Array(32),
        generation: 0n,
        nonce: 1n,
        expirySlot: 5n,
      });
      await expect(authorizer.sign(foreign)).rejects.toMatchObject({ code: 'AUTHORIZER_REFUSED' });
      keyPair.privateKey.destroy();
      await expect(authorizer.sign(fromHex(out.at(-1)?.message ?? ''))).rejects.toMatchObject({
        code: 'HANDLE_DESTROYED',
      });
    }
    const target = process.env['SOLQRYPT_INTEROP_OUT'];
    if (target !== undefined && target !== '') {
      writeFileSync(
        target,
        `${JSON.stringify({ format: 'solqrypt-m56-sdk-signatures/1', vectors: out }, null, 1)}\n`,
      );
    }
    const signerBinary = process.env['SOLQRYPT_M55_SIGNER'];
    if (signerBinary !== undefined && signerBinary !== '') {
      const input =
        out.map((v) => `verify ${v.publicKey} ${v.message} ${v.signature}`).join('\n') + '\n';
      const result = spawnSync(signerBinary, { input, encoding: 'utf8' });
      expect(result.stdout.trim().split('\n')).toEqual(out.map(() => '1'));
    }
  });
});

describe('full workflow with real ML-DSA-65 verification (mock ledger)', () => {
  for (const backend of ['native', 'wasm'] as const) {
    it(`${backend} authorizer: enroll, counter, 3 increments, replay, revoke, rent recovery`, async () => {
      const scheme = backend === 'native' ? native : wasm;
      const verifier = async (
        publicKey: Uint8Array,
        message: Uint8Array,
        signature: Uint8Array,
      ) => {
        try {
          await native.verify(pk(publicKey), message, signature);
          return true;
        } catch {
          return false;
        }
      };
      const { ledger } = await newLedger(verifier);
      const owner = await testSigner(`owner/real/${backend}`);
      const payer = await testSigner('payer');
      const relayer = await testSigner(`relayer/real/${backend}`);
      for (const s of [owner, payer, relayer]) {
        ledger.fund(s.address);
      }
      const client = await newClient(ledger);
      const keyPair = await scheme.generateKeyPair();
      const authorizer = backendAuthorizer(scheme, keyPair, {
        networkId: client.networkId,
        programId: PROGRAM_ID,
        owner: owner.address,
      });
      const enrolled = await client.enroll({ owner, payer, authorizer });
      expect(enrolled.identity?.status).toBe(IdentityStatus.Active);
      await client.createCounter({ owner: owner.address, payer });
      for (let i = 1n; i <= 3n; i += 1n) {
        const outcome = await client.increment({
          owner: owner.address,
          submitter: relayer,
          authorizer,
        });
        expect(outcome.kind).toBe('confirmed');
        if (outcome.kind === 'confirmed') {
          expect(outcome.nonce).toBe(i);
          expect(outcome.observation).toEqual({
            status: 'observed',
            contextSlot: ledger.slot,
            identityStatus: IdentityStatus.Active,
            sequence: i + 1n,
            counter: i,
            includesLaterOperations: false,
          });
        }
      }
      // Replay of the last accepted authorization: no effect.
      const prepared = await client.prepareAuthorization({
        owner: owner.address,
        kind: MessageKind.CounterIncrement,
      });
      const signature = await authorizer.sign(prepared.message);
      expect((await client.submitPrepared({ prepared, signature, submitter: relayer })).kind).toBe(
        'confirmed',
      );
      expect((await client.submitPrepared({ prepared, signature, submitter: relayer })).kind).toBe(
        'consumed-externally',
      );
      // A wrong key cannot authorize, even with a correctly built message.
      const stranger = await scheme.generateKeyPair();
      const next = await client.prepareAuthorization({
        owner: owner.address,
        kind: MessageKind.CounterIncrement,
      });
      const forged = await scheme.sign(stranger.privateKey, next.message);
      const rejected = await client.submitPrepared({
        prepared: next,
        signature: forged,
        submitter: relayer,
      });
      expect(rejected.kind).toBe('rejected');
      if (rejected.kind === 'rejected') {
        expect(rejected.error.code).toBe('INVALID_SIGNATURE');
      }
      expect(
        (await client.revoke({ owner: owner.address, submitter: relayer, authorizer })).kind,
      ).toBe('confirmed');
      await expect(
        client.increment({ owner: owner.address, submitter: relayer, authorizer }),
      ).rejects.toMatchObject({ code: 'REVOKED' });
      await client.closeRevoked({ owner });
      await client.closeStage({
        identity: await client.findIdentity(owner.address),
        payer: relayer,
      });
      const counter = await client.getCounter(await client.findIdentity(owner.address));
      expect(counter?.value).toBe(4n);
      keyPair.privateKey.destroy();
      stranger.privateKey.destroy();
    });
  }
});
