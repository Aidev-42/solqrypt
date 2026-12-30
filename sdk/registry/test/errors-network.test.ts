/** S6 (error mapping) and S7 (Mainnet rejection, cluster allowlist, program checks). */
import { address } from '@solana/kit';
import { describe, expect, it } from 'vitest';

import { backendAuthorizer } from '../src/authorizer.js';
import { RegistryClient } from '../src/client.js';
import { MessageKind } from '../src/constants.js';
import {
  decodeProgramError,
  decodeTransactionError,
  REGISTRY_ERROR_CODES,
  RegistryError,
} from '../src/errors.js';
import { encodeRegistryMessage } from '../src/message.js';
import {
  assertEndpointAllowed,
  assertGenesis,
  decodeGenesisHash,
  DEVNET_GENESIS_HASH,
  MAINNET_GENESIS_HASH,
  networkIdFor,
  TESTNET_GENESIS_HASH,
  verifyProgram,
  type RegistryCluster,
} from '../src/network.js';
import { FakeLedger } from './helpers/fake-ledger.js';
import { FAST_RETRY, newClient, newLedger, PROGRAM_DATA, PROGRAM_ID } from './helpers/common.js';

const REGISTRY_TABLE: Record<number, string> = {
  0x60: 'INVALID_IDENTITY',
  0x61: 'INVALID_KEY_ACCOUNT',
  0x62: 'INVALID_STAGE',
  0x63: 'INVALID_COUNTER',
  0x64: 'UNAUTHORIZED',
  0x65: 'INVALID_STATE',
  0x66: 'INVALID_UPLOAD',
  0x67: 'NONCE_MISMATCH',
  0x68: 'EXPIRED',
  0x69: 'STAGE_INCOMPLETE',
  0x6a: 'ADDRESS_MISMATCH',
  0x6b: 'ACCOUNT_ALIASING',
  0x6c: 'UNSUPPORTED',
  0x6d: 'INVALID_INSTRUCTION',
  0x6e: 'PRECOMPUTE_MISMATCH',
  65: 'INVALID_SIGNATURE',
};

describe('on-chain error mapping (S6)', () => {
  it('maps every registry code 0x60..0x6e and the signature code 65', () => {
    for (const [code, name] of Object.entries(REGISTRY_TABLE)) {
      expect(decodeProgramError(Number(code))).toBe(name);
    }
  });

  it('maps every precomputation code 0x50..0x5c', () => {
    for (let code = 0x50; code <= 0x5c; code += 1) {
      expect(decodeProgramError(code)).toBe('PRECOMPUTE_ERROR');
    }
  });

  it('keeps unknown codes numerically', () => {
    for (const custom of [0, 1, 0x4f, 0x5d, 0x5f, 0x6f, 66, 6000, 0xffff_ffff]) {
      expect(decodeProgramError(custom)).toBeUndefined();
      const decoded = decodeTransactionError({ InstructionError: [2, { Custom: custom }] });
      expect(decoded.code).toBe('PROGRAM_RUNTIME_ERROR');
      expect(decoded.programErrorCode).toBe(custom);
      expect(decoded.instructionIndex).toBe(2);
    }
  });

  it('decodes runtime errors from the JSON-RPC shapes', () => {
    expect(decodeTransactionError({ InstructionError: [1, { Custom: 0x67 }] })).toMatchObject({
      code: 'NONCE_MISMATCH',
      programErrorCode: 0x67,
      instructionIndex: 1,
    });
    expect(decodeTransactionError({ InstructionError: [0, 'NotEnoughAccountKeys'] })).toMatchObject(
      {
        code: 'PROGRAM_RUNTIME_ERROR',
        instructionIndex: 0,
      },
    );
    expect(decodeTransactionError('BlockhashNotFound').code).toBe('BLOCKHASH_EXPIRED');
    expect(decodeTransactionError('InsufficientFundsForFee').code).toBe('PROGRAM_RUNTIME_ERROR');
    expect(
      decodeTransactionError({ InstructionError: [0, { Custom: 0x52 }] }).description,
    ).toContain('AddressMismatch');
  });

  it('every error code is unique and errors serialize without a cause chain', () => {
    expect(new Set(REGISTRY_ERROR_CODES).size).toBe(REGISTRY_ERROR_CODES.length);
    const error = new RegistryError('NONCE_MISMATCH', 'x', { programErrorCode: 0x67, logs: ['a'] });
    expect(Object.keys(error.toJSON())).not.toContain('cause');
    expect(error.cause).toBeUndefined();
  });
});

describe('cluster allowlist and Mainnet rejection (S7)', () => {
  it.each([
    'https://api.mainnet-beta.solana.com',
    'https://mainnet.helius-rpc.com/?api-key=x',
    'https://solana-mainnet.g.alchemy.com/v2/x',
    'https://rpc.example.com/mainnet',
    'http://127.0.0.1:8899/?cluster=mainnet-beta',
  ])('rejects the endpoint %s for every cluster', (url) => {
    for (const cluster of ['localnet', 'devnet'] as const) {
      expect(() => assertEndpointAllowed(url, cluster)).toThrow(
        expect.objectContaining({ code: 'MAINNET_REJECTED' }),
      );
    }
  });

  it('requires a loopback endpoint for localnet and https for devnet', () => {
    expect(assertEndpointAllowed('http://127.0.0.1:8899', 'localnet').port).toBe('8899');
    expect(assertEndpointAllowed('http://localhost:8899', 'localnet').hostname).toBe('localhost');
    expect(assertEndpointAllowed('http://[::1]:8899', 'localnet').hostname).toBe('[::1]');
    expect(assertEndpointAllowed('https://api.devnet.solana.com', 'devnet').hostname).toBe(
      'api.devnet.solana.com',
    );
    for (const [url, cluster] of [
      ['http://10.0.0.5:8899', 'localnet'],
      ['https://api.devnet.solana.com', 'localnet'],
      ['http://api.devnet.solana.com', 'devnet'],
      ['ftp://127.0.0.1', 'localnet'],
      ['not a url', 'devnet'],
      ['https://user:secret@api.devnet.solana.com', 'devnet'],
    ] as const) {
      expect(() => assertEndpointAllowed(url, cluster), url).toThrow(
        expect.objectContaining({ code: 'UNSUPPORTED_CLUSTER' }),
      );
    }
  });

  it('rejects the Mainnet genesis hash for every cluster, compares all 32 bytes', () => {
    for (const cluster of ['localnet', 'devnet'] as const) {
      expect(() => assertGenesis(MAINNET_GENESIS_HASH, cluster)).toThrow(
        expect.objectContaining({ code: 'MAINNET_REJECTED' }),
      );
      expect(() => assertGenesis(TESTNET_GENESIS_HASH, cluster)).toThrow(
        expect.objectContaining({ code: 'UNSUPPORTED_CLUSTER' }),
      );
    }
    expect(Array.from(assertGenesis(DEVNET_GENESIS_HASH, 'devnet'))).toEqual(
      Array.from(networkIdFor('devnet')),
    );
    const devnet = decodeGenesisHash(DEVNET_GENESIS_HASH);
    for (const index of [0, 15, 31]) {
      const altered = devnet.slice();
      altered[index] = (altered[index] ?? 0) ^ 1;
      expect(() => assertGenesis(FakeLedger.encode(altered), 'devnet')).toThrow(
        expect.objectContaining({ code: 'UNSUPPORTED_CLUSTER' }),
      );
    }
    expect(() => assertGenesis(DEVNET_GENESIS_HASH, 'localnet')).toThrow(
      expect.objectContaining({ code: 'UNSUPPORTED_CLUSTER' }),
    );
    expect(() => assertGenesis('1111', 'localnet')).toThrow(
      expect.objectContaining({ code: 'UNSUPPORTED_CLUSTER' }),
    );
  });

  it('has no Mainnet cluster: networkIdFor and create reject it', async () => {
    expect(() => networkIdFor('mainnet' as RegistryCluster)).toThrow(
      expect.objectContaining({ code: 'MAINNET_REJECTED' }),
    );
    expect(() => networkIdFor('mainnet-beta' as RegistryCluster)).toThrow(
      expect.objectContaining({ code: 'MAINNET_REJECTED' }),
    );
    expect(() => networkIdFor('testnet' as RegistryCluster)).toThrow(
      expect.objectContaining({ code: 'UNSUPPORTED_CLUSTER' }),
    );
    const { ledger } = await newLedger();
    await expect(
      RegistryClient.create({
        endpoint: 'http://127.0.0.1:8899',
        cluster: 'mainnet' as 'localnet',
        programId: PROGRAM_ID,
        rpc: ledger,
      }),
    ).rejects.toMatchObject({ code: 'MAINNET_REJECTED' });
    expect(ledger.calls).toEqual([]); // rejected before any request
  });

  it('create() rejects a Mainnet genesis hash served behind an allowed URL', async () => {
    const { ledger } = await newLedger();
    ledger.genesisHash = MAINNET_GENESIS_HASH;
    await expect(newClient(ledger)).rejects.toMatchObject({ code: 'MAINNET_REJECTED' });
  });

  it('devnet requires expectedProgramDataSha256 and checks it', async () => {
    const { ledger, sha } = await newLedger();
    ledger.genesisHash = DEVNET_GENESIS_HASH;
    const base = {
      endpoint: 'https://api.devnet.solana.com',
      cluster: 'devnet' as const,
      programId: PROGRAM_ID,
      rpc: ledger,
      retry: FAST_RETRY,
    };
    await expect(
      RegistryClient.create({ ...base } as unknown as Parameters<typeof RegistryClient.create>[0]),
    ).rejects.toMatchObject({
      code: 'PROGRAM_MISMATCH',
    });
    await expect(
      RegistryClient.create({ ...base, expectedProgramDataSha256: 'ab'.repeat(32) }),
    ).rejects.toMatchObject({ code: 'PROGRAM_MISMATCH' });
    await expect(
      RegistryClient.create({ ...base, expectedProgramDataSha256: 'xyz' }),
    ).rejects.toMatchObject({ code: 'INVALID_ARGUMENT' });
    const client = await RegistryClient.create({
      ...base,
      expectedProgramDataSha256: sha.toUpperCase(),
    });
    expect(client.cluster).toBe('devnet');
    expect(client.program.programDataSha256).toBe(sha);
  });

  it('rechecks cluster and program before signing: a changed program or genesis aborts', async () => {
    const { ledger } = await newLedger();
    const client = await newClient(ledger);
    await ledger.installProgram(new Uint8Array([1, 2, 3, 4]), PROGRAM_DATA, null);
    await expect(client.recheck()).rejects.toMatchObject({ code: 'PROGRAM_MISMATCH' });
    const second = await newLedger();
    const other = await newClient(second.ledger);
    second.ledger.genesisHash = MAINNET_GENESIS_HASH;
    await expect(other.recheck()).rejects.toMatchObject({ code: 'MAINNET_REJECTED' });
  });

  it('verifyProgram rejects non-executable, wrong owner and malformed ProgramData', async () => {
    const { ledger } = await newLedger();
    const program = ledger.accounts.get(PROGRAM_ID);
    if (!program) {
      throw new Error('missing');
    }
    program.executable = false;
    await expect(verifyProgram(ledger, PROGRAM_ID, undefined, 'confirmed')).rejects.toMatchObject({
      code: 'PROGRAM_MISMATCH',
    });
    program.executable = true;
    const data = ledger.accounts.get(PROGRAM_DATA);
    if (!data) {
      throw new Error('missing');
    }
    data.data[0] = 9;
    await expect(verifyProgram(ledger, PROGRAM_ID, undefined, 'confirmed')).rejects.toMatchObject({
      code: 'PROGRAM_MISMATCH',
    });
  });

  it('the cross-check RPC must agree', async () => {
    const { ledger } = await newLedger();
    const other = await newLedger();
    await other.ledger.installProgram(new Uint8Array([9, 9]), PROGRAM_DATA, null);
    await expect(newClient(ledger, { crossCheckRpc: other.ledger })).rejects.toMatchObject({
      code: 'PROGRAM_MISMATCH',
    });
    const same = await newLedger();
    await expect(newClient(ledger, { crossCheckRpc: same.ledger })).resolves.toBeInstanceOf(
      RegistryClient,
    );
  });

  it('the backend authorizer refuses to sign for the Mainnet network id', async () => {
    const scheme = {
      algorithm: 'ML-DSA-65' as const,
      generateKeyPair: () => Promise.reject(new Error('unused')),
      sign: () => Promise.resolve(new Uint8Array(3309)),
      verify: () => Promise.resolve(),
    };
    const keyPair = {
      publicKey: { algorithm: 'ML-DSA-65' as const, bytes: new Uint8Array(1952) },
      privateKey: { algorithm: 'ML-DSA-65' as const, isDestroyed: false, destroy: () => undefined },
    };
    const authorizer = backendAuthorizer(scheme, keyPair);
    const message = encodeRegistryMessage({
      kind: MessageKind.CounterIncrement,
      networkId: decodeGenesisHash(MAINNET_GENESIS_HASH),
      programId: PROGRAM_ID,
      owner: address('8qbHbw2BbbTHBW1sbeqakYXVKRQM8Ne7pLK7m6CVfeR'),
      keyDigest: new Uint8Array(32),
      generation: 0n,
      nonce: 1n,
      expirySlot: 5n,
    });
    await expect(authorizer.sign(message)).rejects.toMatchObject({ code: 'MAINNET_REJECTED' });
  });
});
