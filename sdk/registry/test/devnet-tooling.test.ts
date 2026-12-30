// M5.6 P5 Phase 0: unit tests of the Devnet tooling (offline; no network, no cluster).
import { generateKeyPairSync } from 'node:crypto';
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

import { address, type Address } from '@solana/kit';
import { describe, expect, it } from 'vitest';

import {
  assertDevnetEndpoint,
  checkDevnetElf,
  decodeFeature,
  DEVNET_BINARY_SHA256,
  DEVNET_GENESIS_HASH,
  explorerAddress,
  explorerTx,
  FEATURES,
  LOADER_V3,
  loadKeypairSigner,
  LOCALNET_BINARY_SHA256,
  MAINNET_GENESIS_HASH,
  sol,
} from '../devnet/common.ts';
import { estimateAtRate, rentAtRate } from '../devnet/estimate.ts';
import { runPreflight } from '../devnet/preflight.ts';
import { renderReport } from '../devnet/report-devnet.ts';
import type { ChainTx } from '../devnet/chain.ts';
import { type RecordedTx, verifyTransactions } from '../devnet/verify-evidence.ts';
import type { RegistryRpc } from '../src/index.ts';

const REPO = resolve(import.meta.dirname, '../../..');
const TESTNET_GENESIS = '4uhcVJyU9pJkvQyS88uRDiswHXSCkY3zQawwpjk2NsNY';
const SIG = '5'.repeat(87);

/** Synthetic ELF header with the given machine and flags, padded to `size` bytes. */
function elf(machine: number, flags: number, size = 256): Uint8Array {
  const b = new Uint8Array(size);
  b.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]);
  new DataView(b.buffer).setUint16(18, machine, true);
  new DataView(b.buffer).setUint32(48, flags, true);
  return b;
}

function featureAccount(slot: bigint | null): Uint8Array {
  if (slot === null) {
    return Uint8Array.of(0);
  }
  const b = new Uint8Array(9);
  b[0] = 1;
  new DataView(b.buffer).setBigUint64(1, slot, true);
  return b;
}

interface FakeOptions {
  genesis?: string;
  rate?: bigint;
  features?: Record<string, bigint | null>;
  loaderExecutable?: boolean;
}

/** Minimal read-only RPC for the preflight. */
function fakeRpc(o: FakeOptions = {}): RegistryRpc {
  const rate = o.rate ?? 2_575n;
  const featureByAddress = new Map<string, Uint8Array>();
  for (const [name, id] of Object.entries(FEATURES)) {
    const slot = o.features?.[name];
    featureByAddress.set(id, featureAccount(slot === undefined ? 1n : slot));
  }
  const account = (data: Uint8Array, executable = false) => ({
    lamports: 1n,
    owner: address('11111111111111111111111111111111'),
    executable,
    data,
  });
  return {
    getGenesisHash: () => Promise.resolve(o.genesis ?? DEVNET_GENESIS_HASH),
    getMultipleAccounts: (ids: readonly Address[]) =>
      Promise.resolve({
        contextSlot: 10n,
        accounts: ids.map((id) => {
          const data = featureByAddress.get(id);
          return data === undefined ? null : account(data);
        }),
      }),
    getAccountInfo: (id: Address) =>
      Promise.resolve(
        id === LOADER_V3 ? account(new Uint8Array(0), o.loaderExecutable ?? true) : null,
      ),
    getMinimumBalanceForRentExemption: (bytes: number) =>
      Promise.resolve((128n + BigInt(bytes)) * rate),
  } as unknown as RegistryRpc;
}

// The sBPF builds exist only after experiments/sbf/registry-v3/build.sh (not in the npm-only CI
// job). Without them, tests that need the real binaries are skipped and the others use a
// synthetic sBPF v3 header of the same size (it fails only the pinned-hash check).
const DEVNET_SO = join(REPO, 'target/local-sbf/registry-v3-devnet.so');
const LOCALNET_SO = join(REPO, 'target/local-sbf/registry-v3-localnet.so');
const BUILT = existsSync(DEVNET_SO) && existsSync(LOCALNET_SO);
const program = BUILT ? readFileSync(DEVNET_SO) : elf(247, 3, 95_280);
const roles = {
  deployer: address('8ju8GHmXs21t8QJ9HP9ebxvMNunPCJsQYD5CCrMRvcGU'),
  'owner-a': address('FK4VTzqLAKa3hx7X8upWdgTycxbThuZBKpqUTRFgYTPS'),
  relayer: address('9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin'),
  'owner-b': address('EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v'),
};
const PROGRAM = address('9j38hY6g8iQALtuTMRQEvjv6UA1iXJxKxPMpycj6SkZh');
const deps = (rpc: RegistryRpc, balance = 10_000_000_000n) => ({
  rpc,
  getVersion: () => Promise.resolve('4.4.2'),
  getBalance: () => Promise.resolve(balance),
});

describe('Mainnet rejection and endpoint rules', () => {
  it.each([
    'https://api.mainnet.solana.com',
    'https://api.mainnet-beta.solana.com',
    'https://MAINNET.example.com/rpc',
    'https://rpc.example.com/?cluster=mainnet-beta',
  ])('rejects %s', (url) => {
    expect(() => assertDevnetEndpoint(url)).toThrow(/Mainnet/i);
    expect(() => assertDevnetEndpoint(url, true)).toThrow(/Mainnet/i);
  });
  it('requires https on Devnet and refuses credentials', () => {
    expect(() => assertDevnetEndpoint('http://api.devnet.solana.com')).toThrow(/https/);
    expect(() => assertDevnetEndpoint('https://u:p@rpc.example.com')).toThrow(/credential/i);
    expect(assertDevnetEndpoint('https://api.devnet.solana.com').host).toBe(
      'api.devnet.solana.com',
    );
  });
  it('allows plain http only to loopback, only in rehearsal', () => {
    expect(() => assertDevnetEndpoint('http://127.0.0.1:8899')).toThrow();
    expect(assertDevnetEndpoint('http://127.0.0.1:8899', true).hostname).toBe('127.0.0.1');
    expect(() => assertDevnetEndpoint('http://10.0.0.5:8899', true)).toThrow();
  });
  it.each([
    ['Mainnet', MAINNET_GENESIS_HASH],
    ['testnet', TESTNET_GENESIS],
    ['an unknown cluster', 'GH7ome3EiwEr7tu9JuTh2dpYWBJK3z69Xm1ZE3MEE6JD'],
  ])('preflight refuses a Devnet URL that serves %s', async (_name, genesis) => {
    const r = await runPreflight(
      {
        url: 'https://api.devnet.solana.com',
        mode: 'devnet',
        purpose: 'deploy',
        programId: PROGRAM,
        program,
        roles,
      },
      deps(fakeRpc({ genesis })),
    );
    expect(r.status).toBe('not-ready');
    expect(r.checks.at(-1)?.id).toBe('genesis-hash');
    expect(r.checks.at(-1)?.status).toBe('fail');
    expect(r.estimate).toBeNull();
  });
  it('preflight stops at the endpoint check for a Mainnet URL without any RPC call', async () => {
    const rpc = new Proxy(
      {},
      {
        get: () => {
          throw new Error('RPC used');
        },
      },
    ) as RegistryRpc;
    const r = await runPreflight(
      {
        url: 'https://api.mainnet-beta.solana.com',
        mode: 'devnet',
        purpose: 'deploy',
        programId: PROGRAM,
        program,
        roles,
      },
      deps(rpc),
    );
    expect(r.checks.map((c) => [c.id, c.status])).toEqual([['endpoint', 'fail']]);
    expect(r.status).toBe('not-ready');
  });
});

describe('binary integrity', () => {
  it.skipIf(!BUILT)('accepts the reproducible Devnet build', () => {
    const c = checkDevnetElf(program);
    expect(c).toMatchObject({ ok: true, sha256: DEVNET_BINARY_SHA256, bytes: 95_280 });
  });
  it.skipIf(!BUILT)('refuses the localnet build', () => {
    const local = readFileSync(LOCALNET_SO);
    const c = checkDevnetElf(local);
    expect(c.sha256).toBe(LOCALNET_BINARY_SHA256);
    expect(c.ok).toBe(false);
  });
  it.skipIf(!BUILT)('refuses a modified Devnet build', () => {
    const tampered = Uint8Array.from(program);
    const last = tampered.length - 1;
    tampered[last] = (tampered[last] ?? 0) ^ 1;
    expect(checkDevnetElf(tampered).ok).toBe(false);
  });
  it.each([
    ['not sBPF', elf(62, 3)],
    ['sBPF v0', elf(247, 0)],
    ['sBPF v2', elf(247, 2)],
    ['not an ELF', new Uint8Array(256)],
  ])('refuses %s', (_name, bytes) => {
    expect(checkDevnetElf(bytes).ok).toBe(false);
  });
});

describe('feature accounts', () => {
  it('decodes active, pending and missing features', () => {
    expect(decodeFeature(featureAccount(123n))).toEqual({ active: true, slot: 123n });
    expect(decodeFeature(featureAccount(null))).toEqual({ active: false, slot: null });
    expect(decodeFeature(null)).toEqual({ active: false, slot: null });
  });
});

describe('exact SOL estimate', () => {
  it('matches the published table at the current Devnet rate (2,575 lamports/byte)', () => {
    const e = estimateAtRate(2_575n, 95_280);
    expect(e.writeTransactions).toBe(105);
    expect(sol(e.totalPeak)).toBe('0.635705025');
    expect(sol(e.totalSpent)).toBe('0.249995775');
    expect(sol(e.totalRecommended)).toBe('0.810000000');
    expect(sol(e.roles.deployer.peak)).toBe('0.493059650');
    expect(sol(e.roles['owner-a'].peak)).toBe('0.117502725');
    expect(sol(e.roles.relayer.peak)).toBe('0.009289125');
    expect(sol(e.roles['owner-b'].peak)).toBe('0.015853525');
    expect(e.roles.deployer.signatures).toBe(215);
    expect(e.roles['owner-a'].signatures).toBe(15);
    expect(e.roles.relayer.signatures).toBe(27);
    expect(e.roles['owner-b'].signatures).toBe(5);
  });
  it('matches the published table at the pre-SIMD-0437 rate (6,960 lamports/byte)', () => {
    const e = estimateAtRate(6_960n, 95_280);
    expect(sol(e.totalPeak)).toBe('1.716024320');
    expect(sol(e.totalRecommended)).toBe('2.170000000');
  });
  it('equals, per role, the spend measured in the local rehearsal (6,960 lamports/byte)', () => {
    // Balance deltas of the delivered rehearsal (results/p5-rehearsal): deployment and scenario.
    const e = estimateAtRate(6_960n, 95_280);
    expect(sol(e.roles.deployer.spent)).toBe('0.666569320');
    expect(sol(e.roles['owner-a'].spent)).toBe('0.004083960');
    expect(sol(e.roles.relayer.spent)).toBe('0.000135000');
    expect(sol(e.roles['owner-b'].spent)).toBe('0.002697640');
  });
  it('without landed failures, owner A and the relayer each sign one transaction less', () => {
    const a = estimateAtRate(2_575n, 95_280, true);
    const b = estimateAtRate(2_575n, 95_280, false);
    expect(a.totalSpent - b.totalSpent).toBe(10_000n);
  });
  it('uses the SIMD-0437 formula (128 + bytes) × rate', () => {
    expect(rentAtRate(2_575n)(0)).toBe(329_600n);
    expect(rentAtRate(6_960n)(0)).toBe(890_880n);
  });
});

describe('read-only preflight', () => {
  it.skipIf(!BUILT)('is ready on a Devnet-like cluster with funded roles', async () => {
    const r = await runPreflight(
      {
        url: 'https://api.devnet.solana.com',
        mode: 'devnet',
        purpose: 'deploy',
        programId: PROGRAM,
        program,
        roles,
      },
      deps(fakeRpc()),
    );
    expect(r.status).toBe('ready');
    expect(r.lamportsPerByte).toBe(2_575n);
    const by = Object.fromEntries(r.checks.map((c) => [c.id, c.status]));
    expect(by).toMatchObject({
      endpoint: 'pass',
      'genesis-hash': 'pass',
      'cluster-version': 'pass',
      'feature-simd-0500': 'pass',
      'transaction-format': 'pass',
      'program-elf': 'pass',
      'loader-v3': 'pass',
      rent: 'pass',
      'balance-deployer': 'pass',
      'balance-owner-a': 'pass',
    });
  });
  it.skipIf(!BUILT)('warns, without failing, when SIMD-0500 is not active', async () => {
    const r = await runPreflight(
      {
        url: 'https://api.devnet.solana.com',
        mode: 'devnet',
        purpose: 'deploy',
        programId: PROGRAM,
        program,
        roles,
      },
      deps(fakeRpc({ features: { 'SIMD-0500 (sBPF v0-v2 deployment disabled)': null } })),
    );
    expect(r.checks.find((c) => c.id === 'feature-simd-0500')?.status).toBe('warn');
    expect(r.status).toBe('ready');
  });
  it('is not ready when a role is underfunded', async () => {
    const r = await runPreflight(
      {
        url: 'https://api.devnet.solana.com',
        mode: 'devnet',
        purpose: 'deploy',
        programId: PROGRAM,
        program,
        roles,
      },
      deps(fakeRpc(), 1_000_000n),
    );
    expect(r.status).toBe('not-ready');
    expect(r.checks.find((c) => c.id === 'balance-deployer')?.status).toBe('fail');
  });
  it.skipIf(!BUILT)('is not ready for the localnet build or a missing loader', async () => {
    const local = readFileSync(LOCALNET_SO);
    const a = await runPreflight(
      {
        url: 'https://api.devnet.solana.com',
        mode: 'devnet',
        purpose: 'deploy',
        programId: PROGRAM,
        program: local,
        roles,
      },
      deps(fakeRpc()),
    );
    expect(a.status).toBe('not-ready');
    const b = await runPreflight(
      {
        url: 'https://api.devnet.solana.com',
        mode: 'devnet',
        purpose: 'deploy',
        programId: PROGRAM,
        program,
        roles,
      },
      deps(fakeRpc({ loaderExecutable: false })),
    );
    expect(b.status).toBe('not-ready');
  });
  it('derives rent from the live RPC, not from constants', async () => {
    const r = await runPreflight(
      { url: 'https://api.devnet.solana.com', mode: 'devnet', purpose: 'info', program, roles: {} },
      deps(fakeRpc({ rate: 5_080n })),
    );
    expect(r.lamportsPerByte).toBe(5_080n);
    expect(r.estimate?.totalPeak).toBe(estimateAtRate(5_080n, 95_280).totalPeak);
  });
  it('marks rehearsals and keeps informational runs informational', async () => {
    const r = await runPreflight(
      {
        url: 'http://127.0.0.1:8899',
        mode: 'rehearsal-devnet-elf',
        purpose: 'info',
        program,
        roles: {},
      },
      deps(fakeRpc({ genesis: 'GH7ome3EiwEr7tu9JuTh2dpYWBJK3z69Xm1ZE3MEE6JD' })),
    );
    expect(r.rehearsal).toBe(true);
    expect(r.status).toBe('informational');
    expect(r.ready).toBe(false);
  });
});

describe('finalized evidence re-verification', () => {
  const tx = (over: Partial<RecordedTx> = {}): RecordedTx => ({
    signature: SIG,
    slot: '100',
    feeLamports: '5000',
    computeUnits: '1234',
    bytes: 300,
    error: null,
    explorer: explorerTx(SIG),
    ...over,
  });
  const chain = (meta: ChainTx | null) => () => Promise.resolve(meta);
  const ok: ChainTx = {
    slot: 100n,
    fee: 5000n,
    computeUnits: 1234n,
    err: null,
    bytes: 300,
    accountKeys: [],
  };

  it('accepts matching evidence', async () => {
    expect(await verifyTransactions(chain(ok), [tx()], true)).toEqual([]);
  });
  it.each([
    ['missing at finalized', null, tx(), /not found/],
    ['slot', { ...ok, slot: 101n }, tx(), /slot/],
    ['fee', { ...ok, fee: 10000n }, tx(), /fee/],
    ['compute units', { ...ok, computeUnits: 1n }, tx(), /compute/],
    ['size', { ...ok, bytes: 301 }, tx(), /size/],
    ['result', { ...ok, err: { InstructionError: [0, { Custom: 65 }] } }, tx(), /result/],
    ['Explorer link', ok, tx({ explorer: 'https://explorer.solana.com/tx/x' }), /Explorer/],
  ])('reports a %s mismatch', async (_name, meta, recorded, reason) => {
    const m = await verifyTransactions(chain(meta), [recorded], true);
    expect(m).toHaveLength(1);
    expect(m[0]?.reason).toMatch(reason);
  });
  it('refuses duplicate signatures', async () => {
    const m = await verifyTransactions(chain(ok), [tx(), tx()], true);
    expect(m.some((x) => x.reason.includes('duplicate'))).toBe(true);
  });
  it('uses canonical Devnet Explorer links', () => {
    expect(explorerTx(SIG)).toBe(`https://explorer.solana.com/tx/${SIG}?cluster=devnet`);
    expect(explorerAddress('11111111111111111111111111111111')).toBe(
      'https://explorer.solana.com/address/11111111111111111111111111111111?cluster=devnet',
    );
  });
});

describe('public report', () => {
  // A rehearsal-labelled fragment: rendered with its assessment; real Devnet evidence must be
  // complete (devnet-revision1.test.ts).
  const evidence = {
    mode: 'rehearsal-devnet-elf',
    cluster: 'rehearsal-devnet-elf',
    network: 'devnet',
    programId: '11111111111111111111111111111111',
    programExplorer: explorerAddress('11111111111111111111111111111111'),
    programSha256: DEVNET_BINARY_SHA256,
    genesisHash: DEVNET_GENESIS_HASH,
    backend: 'native',
    gates: { 'D1 cluster': { pass: true } },
    transactions: [
      {
        step: 'D3 enrollment',
        label: 'begin',
        signature: SIG,
        slot: '100',
        bytes: 900,
        computeUnits: '1234',
        feeLamports: '5000',
        error: null,
        explorer: explorerTx(SIG),
      },
    ],
    simulations: [],
    roles: { 'owner-a': { address: roles['owner-a'] } },
  };
  it('contains Explorer links and no secret-shaped material', () => {
    const md = renderReport(evidence);
    expect(md).toContain(explorerTx(SIG));
    expect(md).not.toMatch(/\[\s*(?:\d{1,3}\s*,\s*){63}\d{1,3}\s*\]/);
  });
  it('refuses to render incomplete real Devnet evidence', () => {
    expect(() => renderReport({ ...evidence, mode: 'devnet', cluster: 'devnet' })).toThrow(
      /incomplete or inconsistent Devnet evidence/,
    );
  });
  it('refuses evidence that carries a keypair array or a recovery phrase', () => {
    const keyArray = `[${Array.from({ length: 64 }, () => '7').join(',')}]`;
    expect(() => renderReport({ ...evidence, backend: keyArray })).toThrow(/refused/);
    expect(() => renderReport({ ...evidence, backend: 'recovery phrase' })).toThrow(/refused/);
  });
});

describe('keypair loading on the owner machine', () => {
  const dir = mkdtempSync(join(tmpdir(), 'sq-devnet-test-'));
  const file = join(dir, 'k.json');
  const write = (mode: number) => {
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const d = Buffer.from(privateKey.export({ format: 'jwk' }).d ?? '', 'base64url');
    const x = Buffer.from(publicKey.export({ format: 'jwk' }).x ?? '', 'base64url');
    writeFileSync(file, JSON.stringify([...d, ...x]));
    chmodSync(file, mode);
  };
  it.skipIf(process.platform === 'win32')('refuses group- or world-readable files', async () => {
    write(0o644);
    await expect(loadKeypairSigner(file, REPO)).rejects.toThrow(/permissions/);
  });
  it('loads a mode-600 keypair outside the repository', async () => {
    write(0o600);
    const signer = await loadKeypairSigner(file, REPO);
    expect(typeof signer.address).toBe('string');
  });
  it('refuses keypair paths inside the repository, also relative ones', async () => {
    await expect(loadKeypairSigner(join(REPO, 'k.json'), REPO)).rejects.toThrow(/outside/);
    await expect(loadKeypairSigner('k.json', process.cwd())).rejects.toThrow(/outside/);
  });
  it('refuses files that are not keypairs', async () => {
    writeFileSync(file, '[1,2,3]');
    chmodSync(file, 0o600);
    await expect(loadKeypairSigner(file, REPO)).rejects.toThrow(/not a Solana keypair/);
    rmSync(dir, { recursive: true, force: true });
  });
});
