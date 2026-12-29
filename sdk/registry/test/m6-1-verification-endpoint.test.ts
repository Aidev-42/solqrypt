// M6.1: endpoint policy and entrypoint only. No public RPC calls.
import { spawnSync } from 'node:child_process';
import { join, resolve } from 'node:path';

import { describe, expect, it } from 'vitest';

import { assertProfileEndpoint, profileFor, type RunMode } from '../devnet/common.ts';
import { verificationEndpointArg } from '../devnet/verify-evidence.ts';

const REG = resolve(import.meta.dirname, '..');
const HTTPS = 'https://rpc.example.invalid/v2/fixture';
const LOOPBACK = 'http://127.0.0.1:18999';

describe('M6.1 verification endpoint policy', () => {
  it.each([HTTPS, LOOPBACK, 'http://localhost:18999', 'http://[::1]:18999'])(
    'accepts the early URL syntax of a supported profile without choosing a profile: %s',
    (url) => {
      expect(verificationEndpointArg(['--url', url])).toBe(url);
    },
  );

  it('distinguishes an omitted URL from a malformed explicit argument', () => {
    expect(verificationEndpointArg([])).toBeUndefined();
    expect(() => verificationEndpointArg(['--url'])).toThrow(/exactly one value/);
    expect(() => verificationEndpointArg(['--url', '--evidence'])).toThrow(/exactly one value/);
    expect(() => verificationEndpointArg(['--url', HTTPS, '--url', LOOPBACK])).toThrow(
      /exactly one value/,
    );
  });

  it.each([
    'not-a-url',
    'ftp://rpc.example.invalid',
    'http://rpc.example.invalid',
    'https://user:fixture@rpc.example.invalid',
    'https://mainnet.example.invalid',
  ])('refuses disallowed URL syntax before evidence access: %s', (url) => {
    expect(() => verificationEndpointArg(['--url', url])).toThrow();
  });

  it.each([
    ['devnet', HTTPS, LOOPBACK],
    ['rehearsal-devnet-elf', LOOPBACK, HTTPS],
    ['rehearsal-localnet', LOOPBACK, HTTPS],
  ] as const)(
    'retains the exact endpoint policy of the evidence profile %s',
    (mode: RunMode, accepted, refused) => {
      const profile = profileFor(mode);
      expect(() => assertProfileEndpoint(accepted, profile)).not.toThrow();
      expect(() => assertProfileEndpoint(refused, profile)).toThrow();
    },
  );

  it('HTTPS entrypoint reaches missing-evidence check without RPC', () => {
    const result = spawnSync(
      process.execPath,
      [join(REG, 'devnet', 'verify-evidence.ts'), '--url', HTTPS],
      {
        cwd: REG,
        encoding: 'utf8',
        timeout: 8000,
      },
    );
    expect(result.error).toBeUndefined();
    expect(result.status).toBe(2);
    expect(result.stderr).toMatch(/REFUSED INVALID_ARGUMENT: missing --evidence/);
  });
});
