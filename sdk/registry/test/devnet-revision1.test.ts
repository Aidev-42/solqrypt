// M5.6 P5 Rev1 regression tests for the independent-review findings F11–F14 (offline: no
// network, no cluster). Each `reproduces …` test is the reviewer's reproduction, which the
// original P5 Phase 0 code fails.
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

import { address, getBase58Encoder, type Address } from '@solana/kit';
import { describe, expect, it } from 'vitest';

import { DEVNET_GENESIS_HASH, MAINNET_GENESIS_HASH } from '../src/network.js';
import {
  decodeGenesisHash,
  encodeRegistryMessage,
  keyDigest,
  MessageKind,
  networkIdFor,
  RegistryError,
  type RegistryRpc,
} from '../src/index.js';
import type { ChainTx, RawAccount, ReadAccount } from '../devnet/chain.ts';
import {
  approvalPhrase,
  DEVNET_BINARY_SHA256,
  explorerAddress,
  explorerTx,
  FEATURES,
  LOADER_V3,
  modeFromArgv,
  profileFor,
  type RunMode,
} from '../devnet/common.ts';
import { devnetElfView } from '../devnet/devnet-elf-rpc.ts';
import { assessEvidence, expectedSteps } from '../devnet/evidence-rules.ts';
import { assertNetworkBinding } from '../devnet/network-binding.ts';
import {
  runPreflight,
  validatePreflightRecord,
  type PreflightResult,
} from '../devnet/preflight.ts';
import {
  bufferAuthority,
  compareChunks,
  inspectDeployment,
  parseIntent,
  type DeployIntent,
} from '../devnet/recovery.ts';
import { verifyTransactions, type RecordedTx } from '../devnet/verify-evidence.ts';
import {
  mlDsaKey,
  parseArgs,
  parseNetwork,
  type BackendName,
  type Environment,
} from '../integration/harness.ts';

const REPO = resolve(import.meta.dirname, '../../..');
const TESTNET = '4uhcVJyU9pJkvQyS88uRDiswHXSCkY3zQawwpjk2NsNY';
const LOCAL_GENESIS = 'GH7ome3EiwEr7tu9JuTh2dpYWBJK3z69Xm1ZE3MEE6JD';
const PROGRAM = address('9j38hY6g8iQALtuTMRQEvjv6UA1iXJxKxPMpycj6SkZh');
const OWNER = address('FK4VTzqLAKa3hx7X8upWdgTycxbThuZBKpqUTRFgYTPS');
const ROLES = {
  deployer: address('8ju8GHmXs21t8QJ9HP9ebxvMNunPCJsQYD5CCrMRvcGU'),
  'owner-a': OWNER,
  relayer: address('9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin'),
  'owner-b': address('EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v'),
};
const WASM_BUILT = existsSync(join(REPO, 'sdk/typescript/wasm/solqrypt_wasm_bg.wasm'));
const DEVNET_SO = join(REPO, 'target/local-sbf/registry-v3-devnet.so');
const BUILT = existsSync(DEVNET_SO);

async function code(run: () => unknown): Promise<string> {
  try {
    await run();
    return 'no error';
  } catch (error) {
    return error instanceof RegistryError ? error.code : String(error);
  }
}

// ======================================================================================== F11

function env(network: unknown, backend: BackendName): Environment {
  return {
    args: {
      url: 'http://127.0.0.1:8899',
      program: PROGRAM,
      programSha256: '0'.repeat(64),
      out: '',
      backend,
      network,
    },
    kit: undefined,
    rpc: undefined,
    events: [],
  } as unknown as Environment;
}

async function message(kind: MessageKind, networkId: Uint8Array, publicKey: Uint8Array) {
  return encodeRegistryMessage({
    kind,
    networkId,
    programId: PROGRAM,
    owner: OWNER,
    keyDigest: await keyDigest(publicKey),
    generation: 0n,
    nonce: 1n,
    expirySlot: 1_000n,
  });
}

describe('F11 authorization network: explicit and validated', () => {
  it('requires an explicit network and refuses anything but localnet and devnet', async () => {
    expect(await code(() => parseNetwork(undefined))).toBe('UNSUPPORTED_CLUSTER');
    expect(await code(() => parseNetwork(''))).toBe('UNSUPPORTED_CLUSTER');
    expect(await code(() => parseNetwork('mainnet-beta'))).toBe('MAINNET_REJECTED');
    expect(await code(() => parseNetwork('mainnet'))).toBe('MAINNET_REJECTED');
    expect(await code(() => parseNetwork('testnet'))).toBe('UNSUPPORTED_CLUSTER');
    expect(parseNetwork('devnet')).toBe('devnet');
    expect(parseNetwork('localnet')).toBe('localnet');
  });
  it('the P4 command line validates the network (default localnet, as in P4)', () => {
    const base = [
      'node',
      'x',
      '--url',
      'http://127.0.0.1:8899',
      '--program',
      PROGRAM,
      '--program-sha256',
      '0'.repeat(64),
      '--out',
      'o.json',
    ];
    expect(parseArgs(base).network).toBe('localnet');
    expect(parseArgs([...base, '--network', 'devnet']).network).toBe('devnet');
    expect(() => parseArgs([...base, '--network'])).toThrow(/explicit/);
    expect(() => parseArgs([...base, '--network', 'testnet'])).toThrow(/localnet and devnet/);
    expect(() => parseArgs([...base, '--network', 'mainnet-beta'])).toThrow(/Mainnet/);
  });
  it('a harness key refuses to exist for an unsupported network', async () => {
    expect(await code(() => mlDsaKey(env(undefined, 'native'), OWNER))).toBe('UNSUPPORTED_CLUSTER');
    expect(await code(() => mlDsaKey(env('mainnet-beta', 'native'), OWNER))).toBe(
      'MAINNET_REJECTED',
    );
  });

  for (const backend of ['native', 'wasm'] as const) {
    describe(`${backend} backend`, () => {
      const run = backend === 'wasm' && !WASM_BUILT ? it.skip : it;

      run(
        'reproduces F11: a Devnet-domain activation message is signed (3,309 bytes)',
        async () => {
          const key = await mlDsaKey(env('devnet', backend), OWNER, backend);
          try {
            const m = await message(
              MessageKind.EnrollmentProof,
              networkIdFor('devnet'),
              key.raw.publicKey,
            );
            expect((await key.raw.sign(m)).length).toBe(3309);
            expect(key.network).toBe('devnet');
            expect(Buffer.from(key.networkId)).toEqual(Buffer.from(networkIdFor('devnet')));
          } finally {
            key.destroy();
          }
        },
      );
      run('a Devnet-bound key refuses localnet and Mainnet messages', async () => {
        const key = await mlDsaKey(env('devnet', backend), OWNER, backend);
        try {
          for (const kind of [
            MessageKind.EnrollmentProof,
            MessageKind.CounterIncrement,
            MessageKind.Revocation,
          ]) {
            const local = await message(kind, networkIdFor('localnet'), key.raw.publicKey);
            expect(await code(() => key.raw.sign(local))).toBe('AUTHORIZER_REFUSED');
            const main = await message(
              kind,
              decodeGenesisHash(MAINNET_GENESIS_HASH),
              key.raw.publicKey,
            );
            expect(await code(() => key.raw.sign(main))).toBe('MAINNET_REJECTED');
          }
        } finally {
          key.destroy();
        }
      });
      run(
        'P4 behaviour preserved: a localnet-bound key signs localnet, refuses Devnet',
        async () => {
          const key = await mlDsaKey(env('localnet', backend), OWNER, backend);
          try {
            const local = await message(
              MessageKind.EnrollmentProof,
              networkIdFor('localnet'),
              key.raw.publicKey,
            );
            expect((await key.raw.sign(local)).length).toBe(3309);
            const dev = await message(
              MessageKind.EnrollmentProof,
              networkIdFor('devnet'),
              key.raw.publicKey,
            );
            expect(await code(() => key.raw.sign(dev))).toBe('AUTHORIZER_REFUSED');
          } finally {
            key.destroy();
          }
        },
      );
      run('the pre-write binding check passes for the matching profile only', async () => {
        const dev = await mlDsaKey(env('devnet', backend), OWNER, backend);
        const local = await mlDsaKey(env('localnet', backend), OWNER, backend);
        try {
          for (const mode of ['devnet', 'rehearsal-devnet-elf'] as const) {
            const r = await assertNetworkBinding(dev, profileFor(mode), PROGRAM, OWNER);
            expect(r).toMatchObject({
              network: 'devnet',
              probeSignatureBytes: 3309,
              otherNetworkRefused: 'AUTHORIZER_REFUSED',
              mainnetRefused: 'MAINNET_REJECTED',
            });
            expect(
              await code(() => assertNetworkBinding(local, profileFor(mode), PROGRAM, OWNER)),
            ).toBe('AUTHORIZER_REFUSED');
          }
          await expect(
            assertNetworkBinding(local, profileFor('rehearsal-localnet'), PROGRAM, OWNER),
          ).resolves.toMatchObject({ network: 'localnet' });
          expect(
            await code(() =>
              assertNetworkBinding(dev, profileFor('rehearsal-localnet'), PROGRAM, OWNER),
            ),
          ).toBe('AUTHORIZER_REFUSED');
        } finally {
          dev.destroy();
          local.destroy();
        }
      });
    });
  }

  it('run profiles bind build, network and genesis together', () => {
    expect(profileFor('devnet')).toMatchObject({
      network: 'devnet',
      genesis: 'devnet',
      binarySha256: DEVNET_BINARY_SHA256,
      explorer: true,
    });
    expect(profileFor('rehearsal-devnet-elf')).toMatchObject({
      network: 'devnet',
      genesis: 'local',
      binarySha256: DEVNET_BINARY_SHA256,
      explorer: false,
    });
    expect(profileFor('rehearsal-localnet')).toMatchObject({
      network: 'localnet',
      genesis: 'local',
    });
    expect(profileFor('devnet').networkIdHex).toBe(
      Buffer.from(networkIdFor('devnet')).toString('hex'),
    );
    expect(() => modeFromArgv(['--rehearsal-localnet', '--rehearsal-devnet-elf'])).toThrow();
    expect(modeFromArgv([])).toBe('devnet');
  });

  describe('Devnet-ELF rehearsal view (test-only genesis alias)', () => {
    const rpcWith = (genesis: string) =>
      ({
        getGenesisHash: () => Promise.resolve(genesis),
        getMinimumBalanceForRentExemption: (b: number) => Promise.resolve(BigInt(b)),
      }) as unknown as RegistryRpc;
    it('presents the Devnet genesis for a loopback local validator, forwarding everything else', async () => {
      const view = await devnetElfView('http://127.0.0.1:8899', rpcWith(LOCAL_GENESIS));
      expect(view.realGenesis).toBe(LOCAL_GENESIS);
      expect(await view.rpc.getGenesisHash()).toBe(DEVNET_GENESIS_HASH);
      expect(await view.rpc.getMinimumBalanceForRentExemption(7)).toBe(7n);
    });
    it('refuses non-loopback endpoints and public clusters', async () => {
      expect(
        await code(() => devnetElfView('https://api.devnet.solana.com', rpcWith(LOCAL_GENESIS))),
      ).toBe('UNSUPPORTED_CLUSTER');
      expect(await code(() => devnetElfView('http://10.0.0.2:8899', rpcWith(LOCAL_GENESIS)))).toBe(
        'UNSUPPORTED_CLUSTER',
      );
      expect(
        await code(() => devnetElfView('http://127.0.0.1:8899', rpcWith(DEVNET_GENESIS_HASH))),
      ).toBe('UNSUPPORTED_CLUSTER');
      expect(
        await code(() => devnetElfView('http://127.0.0.1:8899', rpcWith(MAINNET_GENESIS_HASH))),
      ).toBe('MAINNET_REJECTED');
      expect(await code(() => devnetElfView('http://127.0.0.1:8899', rpcWith(TESTNET)))).toBe(
        'UNSUPPORTED_CLUSTER',
      );
    });
  });
});

// ======================================================================================== F12

interface FakeOptions {
  genesis?: string;
  programAccount?: 'absent' | 'error' | 'malformed';
  featuresError?: boolean;
  rentError?: boolean;
}

function fakeRpc(o: FakeOptions = {}): RegistryRpc {
  const features = new Set<string>(Object.values(FEATURES));
  const feature = Uint8Array.of(1, 1, 0, 0, 0, 0, 0, 0, 0);
  return {
    getGenesisHash: () => Promise.resolve(o.genesis ?? DEVNET_GENESIS_HASH),
    getMultipleAccounts: (ids: readonly Address[]) => {
      if (ids.length === 1 && ids[0] === PROGRAM) {
        if (o.programAccount === 'error') {
          return Promise.reject(new Error('503 Service Unavailable'));
        }
        if (o.programAccount === 'malformed') {
          return Promise.resolve({ contextSlot: undefined, accounts: [null] });
        }
        return Promise.resolve({ contextSlot: 10n, accounts: [null] });
      }
      if (o.featuresError === true) {
        return Promise.reject(new Error('429 Too Many Requests'));
      }
      return Promise.resolve({
        contextSlot: 10n,
        accounts: ids.map((id) =>
          features.has(id)
            ? { lamports: 1n, owner: LOADER_V3, executable: false, data: feature }
            : null,
        ),
      });
    },
    getAccountInfo: (id: Address) =>
      Promise.resolve(
        id === LOADER_V3
          ? { lamports: 1n, owner: LOADER_V3, executable: true, data: new Uint8Array(0) }
          : null,
      ),
    getMinimumBalanceForRentExemption: (bytes: number) =>
      o.rentError === true
        ? Promise.reject(new Error('timeout'))
        : Promise.resolve((128n + BigInt(bytes)) * 2_575n),
  } as unknown as RegistryRpc;
}

const program = BUILT ? readFileSync(DEVNET_SO) : new Uint8Array(95_280);
const deps = (
  rpc: RegistryRpc,
  balance: () => Promise<bigint> = () => Promise.resolve(10n ** 10n),
) => ({
  rpc,
  getVersion: () => Promise.resolve('4.4.2'),
  getBalance: balance,
});
const devnetUrl = 'https://api.devnet.solana.com';

describe('F12 preflight readiness and deployment safety', () => {
  it('reproduces F12: empty roles with a mocked RPC are never ready', async () => {
    for (const purpose of ['deploy', 'accept'] as const) {
      const r = await runPreflight(
        { url: devnetUrl, mode: 'devnet', purpose, program, programId: PROGRAM, roles: {} },
        deps(fakeRpc()),
      );
      expect(r.ready).toBe(false);
      expect(r.status).toBe('not-ready');
      expect(r.blockers.some((b) => b.includes('not configured'))).toBe(true);
    }
  });
  it('an informational preflight is never ready', async () => {
    const r = await runPreflight(
      {
        url: devnetUrl,
        mode: 'devnet',
        purpose: 'info',
        program,
        programId: PROGRAM,
        roles: ROLES,
      },
      deps(fakeRpc()),
    );
    expect(r.status).toBe('informational');
    expect(r.ready).toBe(false);
  });
  it.skipIf(!BUILT)(
    'deploy readiness needs every role, funded, and the program ID unused',
    async () => {
      const ok = await runPreflight(
        {
          url: devnetUrl,
          mode: 'devnet',
          purpose: 'deploy',
          program,
          programId: PROGRAM,
          roles: ROLES,
        },
        deps(fakeRpc()),
      );
      expect(ok.blockers).toEqual([]);
      expect(ok).toMatchObject({ ready: true, status: 'ready', programIdState: 'unused' });
      const partial = {
        deployer: ROLES.deployer,
        'owner-a': ROLES['owner-a'],
        'owner-b': ROLES['owner-b'],
      };
      const missing = await runPreflight(
        {
          url: devnetUrl,
          mode: 'devnet',
          purpose: 'deploy',
          program,
          programId: PROGRAM,
          roles: partial,
        },
        deps(fakeRpc()),
      );
      expect(missing.ready).toBe(false);
      expect(missing.blockers).toContain('role relayer is not configured');
      const noId = await runPreflight(
        { url: devnetUrl, mode: 'devnet', purpose: 'deploy', program, roles: ROLES },
        deps(fakeRpc()),
      );
      expect(noId.blockers).toContain('the expected program ID is required');
      const poor = await runPreflight(
        {
          url: devnetUrl,
          mode: 'devnet',
          purpose: 'deploy',
          program,
          programId: PROGRAM,
          roles: ROLES,
        },
        deps(fakeRpc(), () => Promise.resolve(1n)),
      );
      expect(poor.ready).toBe(false);
      expect(poor.blockers).toContain('role deployer is not sufficiently funded');
    },
  );
  it.skipIf(!BUILT)(
    'acceptance readiness needs the program deployed with exactly the build',
    async () => {
      const r = await runPreflight(
        {
          url: devnetUrl,
          mode: 'devnet',
          purpose: 'accept',
          program,
          programId: PROGRAM,
          roles: ROLES,
        },
        deps(fakeRpc()),
      );
      expect(r.ready).toBe(false);
      expect(r.blockers.some((b) => b.includes('acceptance needs exactly this build'))).toBe(true);
    },
  );
  it.each([
    ['an RPC error', 'error'],
    ['a malformed response', 'malformed'],
  ] as const)('%s on the program ID is never taken as absence', async (_n, programAccount) => {
    const r = await runPreflight(
      {
        url: devnetUrl,
        mode: 'devnet',
        purpose: 'deploy',
        program,
        programId: PROGRAM,
        roles: ROLES,
      },
      deps(fakeRpc({ programAccount })),
    );
    expect(r.programIdState).toBe('unknown');
    expect(r.checks.find((c) => c.id === 'program-id')?.status).toBe('fail');
    expect(r.ready).toBe(false);
  });
  it('RPC errors on features, rent and balances fail the preflight instead of throwing', async () => {
    const f = await runPreflight(
      {
        url: devnetUrl,
        mode: 'devnet',
        purpose: 'deploy',
        program,
        programId: PROGRAM,
        roles: ROLES,
      },
      deps(fakeRpc({ featuresError: true })),
    );
    expect(f.checks.find((c) => c.id === 'features')?.status).toBe('fail');
    expect(f.ready).toBe(false);
    const r = await runPreflight(
      {
        url: devnetUrl,
        mode: 'devnet',
        purpose: 'deploy',
        program,
        programId: PROGRAM,
        roles: ROLES,
      },
      deps(fakeRpc({ rentError: true })),
    );
    expect(r.checks.find((c) => c.id === 'rent')?.status).toBe('fail');
    expect(r.checks.find((c) => c.id === 'balance-deployer')?.status).toBe('fail');
    const b = await runPreflight(
      {
        url: devnetUrl,
        mode: 'devnet',
        purpose: 'deploy',
        program,
        programId: PROGRAM,
        roles: ROLES,
      },
      deps(fakeRpc(), () => Promise.reject(new Error('reset'))),
    );
    expect(b.checks.find((c) => c.id === 'balance-owner-b')?.status).toBe('fail');
    expect(b.ready).toBe(false);
  });

  describe('stored preflight records', () => {
    const now = new Date('2026-12-23T10:00:00.000Z');
    const record = (over: Partial<Record<keyof PreflightResult, unknown>> = {}) => ({
      tool: 'solqrypt-devnet-preflight',
      version: 2,
      time: '2026-12-23T09:30:00.000Z',
      purpose: 'deploy',
      mode: 'devnet',
      rehearsal: false,
      endpointHost: 'api.devnet.solana.com',
      genesisHash: DEVNET_GENESIS_HASH,
      programSha256: DEVNET_BINARY_SHA256,
      programId: PROGRAM,
      roles: ROLES,
      ready: true,
      status: 'ready',
      ...over,
    });
    const expectation = {
      purpose: 'deploy' as const,
      mode: 'devnet' as const,
      url: devnetUrl,
      genesisHash: DEVNET_GENESIS_HASH,
      programSha256: DEVNET_BINARY_SHA256,
      programId: PROGRAM,
      roles: ROLES,
      now,
    };
    it('accepts a fresh, matching, ready record', () => {
      expect(validatePreflightRecord(record(), expectation)).toEqual([]);
    });
    it.each([
      ['an invalid timestamp', { time: 'yesterday' }, /invalid timestamp/],
      ['a local-time timestamp', { time: '2026-12-23T09:30:00' }, /invalid timestamp/],
      ['a future timestamp', { time: '2026-12-23T10:05:00.000Z' }, /future/],
      ['a stale timestamp', { time: '2026-12-23T08:59:00.000Z' }, /stale/],
      [
        'an informational record',
        { purpose: 'info', status: 'informational', ready: false },
        /purpose/,
      ],
      ['a not-ready record', { ready: false, status: 'not-ready' }, /not ready/],
      ['a rehearsal record', { mode: 'rehearsal-devnet-elf', rehearsal: true }, /mode/],
      ['another endpoint', { endpointHost: 'devnet.example.org' }, /endpoint/],
      ['another genesis', { genesisHash: LOCAL_GENESIS }, /genesis/],
      ['another binary', { programSha256: '1'.repeat(64) }, /binary/],
      ['another program', { programId: OWNER }, /program ID/],
      ['other roles', { roles: { ...ROLES, relayer: OWNER } }, /role relayer/],
      ['a version 1 record', { version: 1 }, /version 2/],
    ])('refuses %s', (_n, over, reason) => {
      const problems = validatePreflightRecord(record(over), expectation);
      expect(problems.join('; ')).toMatch(reason);
    });
    it('refuses a record for another endpoint even when everything else matches', () => {
      expect(
        validatePreflightRecord(record(), { ...expectation, url: 'https://devnet.example.org' }),
      ).toContain('endpoint api.devnet.solana.com differs from devnet.example.org');
    });
  });

  describe('approval phrases bound to action, cluster and endpoint', () => {
    it('names the action, the cluster and the endpoint host', () => {
      expect(approvalPhrase(`DEPLOY ${PROGRAM}`, profileFor('devnet'), devnetUrl)).toBe(
        `DEPLOY ${PROGRAM} IN DEVNET AT api.devnet.solana.com`,
      );
      expect(
        approvalPhrase(
          `DEPLOY ${PROGRAM}`,
          profileFor('rehearsal-devnet-elf'),
          'http://127.0.0.1:8899',
        ),
      ).toBe(`DEPLOY ${PROGRAM} IN DEVNET-ELF-REHEARSAL AT 127.0.0.1:8899`);
    });
    it('differs for another endpoint or cluster, so an approval cannot be reused', () => {
      const a = approvalPhrase(`DEPLOY ${PROGRAM}`, profileFor('devnet'), devnetUrl);
      const b = approvalPhrase(
        `DEPLOY ${PROGRAM}`,
        profileFor('devnet'),
        'https://rpc.example.org',
      );
      expect(a).not.toBe(b);
    });
    it('refuses Mainnet, plain http on Devnet, non-loopback rehearsals and malformed actions', async () => {
      expect(
        await code(() =>
          approvalPhrase('DEPLOY X', profileFor('devnet'), 'https://api.mainnet-beta.solana.com'),
        ),
      ).toBe('MAINNET_REJECTED');
      expect(
        await code(() =>
          approvalPhrase('DEPLOY X', profileFor('devnet'), 'http://api.devnet.solana.com'),
        ),
      ).toBe('UNSUPPORTED_CLUSTER');
      expect(
        await code(() =>
          approvalPhrase('DEPLOY X', profileFor('rehearsal-devnet-elf'), 'http://10.0.0.2:8899'),
        ),
      ).toBe('UNSUPPORTED_CLUSTER');
      expect(await code(() => approvalPhrase('deploy\nX', profileFor('devnet'), devnetUrl))).toBe(
        'INVALID_ARGUMENT',
      );
    });
  });
});

// ======================================================================================== F13

const BINARY = Uint8Array.from({ length: 2_000 }, (_, i) => (i % 251) + 1);
const KEYS = [
  '8ju8GHmXs21t8QJ9HP9ebxvMNunPCJsQYD5CCrMRvcGU',
  'FK4VTzqLAKa3hx7X8upWdgTycxbThuZBKpqUTRFgYTPS',
  '9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin',
  'SysvarRent111111111111111111111111111111111',
  '9j38hY6g8iQALtuTMRQEvjv6UA1iXJxKxPMpycj6SkZh',
  'Vote111111111111111111111111111111111111111',
];
const key = (i: number): Address => address(KEYS[i] ?? '');
const bytesOf = (a: string): Uint8Array => Uint8Array.from(getBase58Encoder().encode(a));
const sha = (b: Uint8Array) => createHash('sha256').update(b).digest('hex');

const INTENT: DeployIntent = {
  tool: 'solqrypt-devnet-deploy-intent',
  version: 1,
  time: '2026-12-23T09:00:00.000Z',
  mode: 'rehearsal-devnet-elf',
  endpointHost: '127.0.0.1:8899',
  genesisHash: LOCAL_GENESIS,
  programId: key(4),
  buffer: key(5),
  deployer: key(0),
  upgradeAuthority: key(1),
  binarySha256: sha(BINARY),
  binaryBytes: BINARY.length,
};

function bufferAccount(
  content: Uint8Array,
  authority: string | null,
  owner = LOADER_V3,
): RawAccount {
  const data = new Uint8Array(37 + content.length);
  new DataView(data.buffer).setUint32(0, 1, true);
  if (authority !== null) {
    data[4] = 1;
    data.set(bytesOf(authority), 5);
  }
  data.set(content, 37);
  return { owner, lamports: 1_000n, executable: false, data };
}
function programAccounts(programData: string, content: Uint8Array, authority: string) {
  const p = new Uint8Array(36);
  new DataView(p.buffer).setUint32(0, 2, true);
  p.set(bytesOf(programData), 4);
  const d = new Uint8Array(45 + content.length);
  new DataView(d.buffer).setUint32(0, 3, true);
  d[12] = 1;
  d.set(bytesOf(authority), 13);
  d.set(content, 45);
  return {
    program: { owner: LOADER_V3, lamports: 1n, executable: true, data: p } as RawAccount,
    programData: { owner: LOADER_V3, lamports: 1n, executable: false, data: d } as RawAccount,
  };
}
function chain(accounts: Record<string, RawAccount | 'error'>): ReadAccount {
  return (a) => {
    const v = accounts[a];
    if (v === 'error') {
      return Promise.reject(new Error('503'));
    }
    return Promise.resolve({ contextSlot: 5n, account: v ?? null });
  };
}

describe('F13 interrupted deployment recovery', () => {
  it('parses only complete intents whose binary matches their mode', () => {
    const real = { ...INTENT, binarySha256: DEVNET_BINARY_SHA256, binaryBytes: 95_280 };
    expect(parseIntent(real).programId).toBe(INTENT.programId);
    expect(() => parseIntent({ ...real, buffer: undefined })).toThrow(/intent/);
    expect(() => parseIntent({ ...real, mode: 'mainnet' })).toThrow(/intent/);
    expect(() => parseIntent({ ...real, binarySha256: '0'.repeat(64) })).toThrow(/another build/);
  });
  it('decodes the buffer authority', () => {
    expect(bufferAuthority(bufferAccount(BINARY, INTENT.upgradeAuthority).data)).toBe(
      INTENT.upgradeAuthority,
    );
    expect(bufferAuthority(bufferAccount(BINARY, null).data)).toBeNull();
  });
  it('compares uploaded chunks with the binary (written, empty, differing)', () => {
    expect(compareChunks(BINARY, BINARY)).toMatchObject({ written: 3, empty: 0, differing: 0 });
    const partial = Uint8Array.from(BINARY);
    partial.fill(0, 916, 1832);
    expect(compareChunks(partial, BINARY)).toMatchObject({ written: 2, empty: 1, differing: 0 });
    const corrupt = Uint8Array.from(BINARY);
    corrupt[10] = 0;
    expect(compareChunks(corrupt, BINARY)).toMatchObject({ written: 2, differing: 1 });
  });
  it('classifies every interruption point from the intent alone', async () => {
    const partial = Uint8Array.from(BINARY);
    partial.fill(0, 0, 916);
    const pd = key(3);
    const deployed = programAccounts(pd, BINARY, INTENT.upgradeAuthority);
    const cases: [string, Record<string, RawAccount | 'error'>, string][] = [
      ['interrupted before anything landed', {}, 'not-started'],
      [
        'interrupted during the upload',
        { [INTENT.buffer]: bufferAccount(partial, INTENT.upgradeAuthority) },
        'buffer-partial',
      ],
      [
        'interrupted after the upload',
        { [INTENT.buffer]: bufferAccount(BINARY, INTENT.deployer) },
        'buffer-complete',
      ],
      [
        'interrupted after the deployment, before the evidence',
        { [INTENT.programId]: deployed.program, [pd]: deployed.programData },
        'deployed',
      ],
    ];
    for (const [, accounts, state] of cases) {
      const r = await inspectDeployment(chain(accounts), INTENT, BINARY);
      expect(r.state).toBe(state);
    }
  });
  it('refuses buffers and programs this run did not create', async () => {
    const corrupt = Uint8Array.from(BINARY);
    corrupt[5] = 0;
    const cases: Record<string, RawAccount | 'error'>[] = [
      { [INTENT.buffer]: bufferAccount(BINARY, key(2)) },
      {
        [INTENT.buffer]: bufferAccount(BINARY, INTENT.deployer, '11111111111111111111111111111111'),
      },
      (() => {
        const d = programAccounts(key(3), BINARY, key(2));
        return { [INTENT.programId]: d.program, [key(3)]: d.programData };
      })(),
      (() => {
        const d = programAccounts(key(3), corrupt, INTENT.upgradeAuthority);
        return { [INTENT.programId]: d.program, [key(3)]: d.programData };
      })(),
    ];
    for (const accounts of cases) {
      expect((await inspectDeployment(chain(accounts), INTENT, BINARY)).state).toBe('foreign');
    }
    expect(
      (
        await inspectDeployment(
          chain({ [INTENT.buffer]: bufferAccount(corrupt, INTENT.deployer) }),
          INTENT,
          BINARY,
        )
      ).state,
    ).toBe('buffer-inconsistent');
  });
  it('reports a state still settling (confirmed differs from finalized) as pending', async () => {
    const latest = chain({ [INTENT.buffer]: bufferAccount(BINARY, INTENT.deployer) });
    expect((await inspectDeployment(chain({}), INTENT, BINARY, latest)).state).toBe('pending');
    const settled = chain({ [INTENT.buffer]: bufferAccount(BINARY, INTENT.deployer) });
    expect((await inspectDeployment(settled, INTENT, BINARY, settled)).state).toBe(
      'buffer-complete',
    );
  });
  it('an RPC error is never classified as "not started"', async () => {
    await expect(
      inspectDeployment(chain({ [INTENT.buffer]: 'error' }), INTENT, BINARY),
    ).rejects.toThrow('503');
  });
  it('refuses a local binary other than the intent', async () => {
    expect(await code(() => inspectDeployment(chain({}), INTENT, BINARY.subarray(1)))).toBe(
      'PROGRAM_MISMATCH',
    );
  });
});

// ======================================================================================== F14

const DIGITS = 'ABCDEFGHJK';
const SIG = (n: number) =>
  `${'5'.repeat(80)}${String(n)
    .padStart(7, '0')
    .replace(/\d/g, (d) => DIGITS.charAt(Number(d)))}`;

function scenario(mode: RunMode = 'devnet', over: Record<string, unknown> = {}) {
  const profile = profileFor(mode);
  const transactions: Record<string, unknown>[] = [];
  let n = 0;
  for (const [step, count] of Object.entries(expectedSteps(true))) {
    for (let i = 0; i < count; i += 1) {
      const signature = SIG((n += 1));
      const landed = step === 'D5 landed failures';
      transactions.push({
        step,
        label: `${step} ${String(i)}`,
        signature,
        slot: String(100 + n),
        bytes: 300,
        computeUnits: '1000',
        feeLamports: '5000',
        error: landed
          ? i === 0
            ? { code: 'NONCE_MISMATCH', programErrorCode: 103, instructionIndex: 1 }
            : { code: 'STAGE_INCOMPLETE', programErrorCode: 105, instructionIndex: 1 }
          : null,
        explorer: profile.explorer ? explorerTx(signature) : null,
      });
    }
  }
  return {
    tool: 'solqrypt-devnet-acceptance',
    version: 2,
    mode,
    cluster: mode,
    network: profile.network,
    networkIdHex: profile.networkIdHex,
    genesisHash: mode === 'devnet' ? DEVNET_GENESIS_HASH : LOCAL_GENESIS,
    programId: PROGRAM,
    programExplorer: profile.explorer ? explorerAddress(PROGRAM) : null,
    programSha256: profile.binarySha256,
    allowLandedFailures: true,
    gates: Object.fromEntries(
      [
        'D1 cluster',
        'D2 program hash',
        'D3 enrollment',
        'D4 increments',
        'D5 refusals',
        'D6 revocation and rent recovery',
        'D7 limits and costs',
        'owner B interrupted and cancelled',
      ].map((g) => [g, { pass: true }]),
    ),
    simulations: [
      { step: 'D5 replay', error: { code: 'NONCE_MISMATCH', programErrorCode: 103 } },
      {
        step: 'D5 classical-only revoke',
        error: { code: 'STAGE_INCOMPLETE', programErrorCode: 105 },
      },
      { step: 'D6 post-revocation', error: { code: 'INVALID_STATE', programErrorCode: 101 } },
    ],
    transactions,
    ...over,
  };
}

function deployment(
  mode: 'devnet' | 'rehearsal-devnet-elf' = 'devnet',
  over: Record<string, unknown> = {},
) {
  const explorer = profileFor(mode).explorer;
  const transactions = Array.from({ length: 107 }, (_, i) => {
    const signature = SIG(1000 + i);
    return {
      step: 'deployment',
      label:
        i === 106
          ? 'deploy (loader-v3 DeployWithMaxDataLen)'
          : i === 0
            ? 'create buffer'
            : 'buffer write',
      signature,
      slot: String(10 + i),
      bytes: 1200,
      computeUnits: '2000',
      feeLamports: '10000',
      error: null,
      explorer: explorer ? explorerTx(signature) : null,
    };
  });
  return {
    tool: 'solqrypt-devnet-deploy-record',
    version: 2,
    mode,
    genesisHash: mode === 'devnet' ? DEVNET_GENESIS_HASH : LOCAL_GENESIS,
    programId: PROGRAM,
    expectedSha256: DEVNET_BINARY_SHA256,
    deployedSha256: DEVNET_BINARY_SHA256,
    minimumTransactions: 107,
    elfBytes: 95_280,
    buffer: 'Vote111111111111111111111111111111111111111',
    transactions,
    ...over,
  };
}

const at = (list: readonly unknown[], i: number): Record<string, unknown> => {
  const v = list[i];
  if (typeof v !== 'object' || v === null) {
    throw new Error(`no element ${String(i)}`);
  }
  return v as Record<string, unknown>;
};
const withoutBytes = (r: RecordedTx): RecordedTx => {
  const copy: Record<string, unknown> = { ...r };
  delete copy['bytes'];
  return copy as unknown as RecordedTx;
};

describe('F14 evidence verification', () => {
  const ok: ChainTx = {
    slot: 100n,
    fee: 5000n,
    computeUnits: 1000n,
    err: null,
    bytes: 300,
    accountKeys: [PROGRAM],
  };
  const rec = (over: Partial<RecordedTx> = {}): RecordedTx => ({
    signature: SIG(1),
    slot: '100',
    feeLamports: '5000',
    computeUnits: '1000',
    bytes: 300,
    error: null,
    explorer: explorerTx(SIG(1)),
    requiredKey: PROGRAM,
    ...over,
  });
  const fetchOk = () => Promise.resolve(ok);

  it('reproduces F14: an empty transaction list is a failure, not zero mismatches', async () => {
    const m = await verifyTransactions(fetchOk, [], true);
    expect(m).toEqual([{ signature: '-', reason: 'no transactions recorded' }]);
  });
  it.each([
    ['missing compute units', rec({ computeUnits: null }), /compute units/],
    ['a zero size', rec({ bytes: 0 }), /size/],
    ['a missing size', withoutBytes(rec()), /size/],
    ['a missing slot', rec({ slot: null }), /slot/],
    ['a missing fee', rec({ feeLamports: null }), /fee/],
    ['another program', rec({ requiredKey: OWNER }), /does not name/],
  ])('on-chain verification rejects %s', async (_n, recorded, reason) => {
    const m = await verifyTransactions(fetchOk, [recorded], true);
    expect(m.map((x) => x.reason).join('; ')).toMatch(reason);
  });
  it('on-chain verification rejects compute units missing on the chain', async () => {
    const m = await verifyTransactions(
      () => Promise.resolve({ ...ok, computeUnits: null }),
      [rec()],
      true,
    );
    expect(m.map((x) => x.reason).join()).toMatch(/compute units/);
  });

  it('accepts complete, consistent Devnet evidence (single program)', () => {
    const a = assessEvidence(scenario(), deployment());
    expect(a.problems).toEqual([]);
    expect(a.topology).toBe('single-program');
  });
  it('accepts the Devnet-ELF rehearsal only with its own deployment (single program)', () => {
    const e = scenario('rehearsal-devnet-elf');
    expect(assessEvidence(e, deployment('rehearsal-devnet-elf')).topology).toBe('single-program');
    expect(assessEvidence(e).problems).toContain(
      'the Devnet-ELF rehearsal requires its deployment evidence',
    );
  });
  it('labels the localnet two-program rehearsal explicitly', () => {
    const e = scenario('rehearsal-localnet');
    const d = deployment('rehearsal-devnet-elf', { programId: OWNER });
    const a = assessEvidence(e, d);
    expect(a.problems).toEqual([]);
    expect(a.topology).toBe('two-program-rehearsal');
    expect(assessEvidence(e, deployment('rehearsal-devnet-elf')).problems).toContain(
      'a localnet-build scenario cannot run on the Devnet-build deployment',
    );
  });

  const mutate = (f: (e: ReturnType<typeof scenario>) => void) => {
    const e = structuredClone(scenario());
    f(e);
    return e;
  };
  it.each([
    ['empty evidence', mutate((e) => (e.transactions = [])), /no transactions recorded/],
    [
      'a missing step',
      mutate((e) => (e.transactions = e.transactions.filter((t) => t['step'] !== 'D6 revocation'))),
      /"D6 revocation" missing/,
    ],
    ['an incomplete step', mutate((e) => e.transactions.splice(0, 1)), /"D3 enrollment": 10/],
    [
      'an unexpected step',
      mutate((e) => (at(e.transactions, 0)['step'] = 'extra')),
      /unexpected step/,
    ],
    [
      'a duplicate receipt',
      mutate((e) => (at(e.transactions, 1)['signature'] = at(e.transactions, 0)['signature'])),
      /duplicate receipt/,
    ],
    [
      'missing compute units',
      mutate((e) => (at(e.transactions, 3)['computeUnits'] = null)),
      /compute units not recorded/,
    ],
    ['a zero size', mutate((e) => (at(e.transactions, 3)['bytes'] = 0)), /size not measured/],
    [
      'an oversized transaction',
      mutate((e) => (at(e.transactions, 3)['bytes'] = 1233)),
      /above 1,232/,
    ],
    [
      'an unexpected failure',
      mutate((e) => (at(e.transactions, 3)['error'] = { code: 'X' })),
      /unexpected failed/,
    ],
    [
      'a wrong landed refusal',
      mutate((e) => {
        const t = at(
          e.transactions,
          e.transactions.findIndex((x) => x['step'] === 'D5 landed failures'),
        );
        t['error'] = null;
      }),
      /landed refusal 1/,
    ],
    [
      'a failed gate',
      mutate(
        (e) => ((e.gates as Record<string, { pass: boolean }>)['D5 refusals'] = { pass: false }),
      ),
      /gate "D5 refusals" failed/,
    ],
    [
      'a missing gate',
      mutate((e) => delete (e.gates as Record<string, unknown>)['D7 limits and costs']),
      /gate "D7 limits and costs" missing/,
    ],
    [
      'a missing simulation',
      mutate((e) => (e.simulations = e.simulations.slice(1))),
      /simulation "D5 replay" missing/,
    ],
    [
      'a wrong simulated outcome',
      mutate(
        (e) =>
          (e.simulations[2] = {
            step: 'D6 post-revocation',
            error: { code: 'REVOKED', programErrorCode: 1 },
          }),
      ),
      /expected INVALID_STATE/,
    ],
    [
      'another network identity',
      mutate((e) => (e.networkIdHex = profileFor('rehearsal-localnet').networkIdHex)),
      /network identity/,
    ],
    [
      'the localnet build',
      mutate((e) => (e.programSha256 = profileFor('rehearsal-localnet').binarySha256)),
      /binary identity/,
    ],
    [
      'a non-Devnet genesis',
      mutate((e) => (e.genesisHash = LOCAL_GENESIS)),
      /genesis is not Devnet/,
    ],
    [
      'a missing Explorer link',
      mutate((e) => (at(e.transactions, 0)['explorer'] = null)),
      /Explorer/,
    ],
  ])('rejects %s', (_n, e, reason) => {
    expect(assessEvidence(e, deployment()).problems.join('; ')).toMatch(reason);
  });
  it.each([
    ['without its deployment', undefined, /requires the deployment evidence/],
    ['with another program', deployment('devnet', { programId: OWNER }), /different programs/],
    [
      'with another cluster',
      deployment('devnet', { genesisHash: LOCAL_GENESIS }),
      /different clusters/,
    ],
    [
      'with another build',
      deployment('devnet', { deployedSha256: '1'.repeat(64) }),
      /pinned Devnet build/,
    ],
    ['with a rehearsal deployment', deployment('rehearsal-devnet-elf'), /deployment mode/],
    [
      'with incomplete deployment transactions',
      deployment('devnet', { transactions: [] }),
      /incomplete/,
    ],
    [
      'with a failed deployment transaction',
      (() => {
        const d = deployment();
        (d.transactions[5] as Record<string, unknown>)['error'] = { code: 'X' };
        return d;
      })(),
      /deployment transaction failed/,
    ],
    [
      'with an overlapping receipt',
      (() => {
        const d = deployment();
        (d.transactions[0] as Record<string, unknown>)['signature'] = SIG(1);
        (d.transactions[0] as Record<string, unknown>)['explorer'] = explorerTx(SIG(1));
        return d;
      })(),
      /also appears in the scenario/,
    ],
  ])('rejects real Devnet evidence %s', (_n, d, reason) => {
    expect(assessEvidence(scenario(), d).problems.join('; ')).toMatch(reason);
  });
  it('rejects unknown or old evidence formats', () => {
    expect(assessEvidence({ ...scenario(), version: 1 }).problems).toEqual([
      'not a version 2 acceptance evidence file',
    ]);
    expect(assessEvidence({ ...scenario(), mode: 'mainnet' }).problems).toEqual(['unknown mode']);
  });
});
