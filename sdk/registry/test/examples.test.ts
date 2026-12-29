/** The usage examples run as written (example 3 needs the test helpers, so it runs here). */
import { describe, expect, it } from 'vitest';

import { main as mockWorkflow } from '../examples/mock-workflow.js';
import { main as offline } from '../examples/offline.js';
import { main as sdkAuthorizer } from '../examples/sdk-authorizer.js';

async function run(example: (log: (line: string) => void) => Promise<void>): Promise<string[]> {
  const lines: string[] = [];
  await example((line) => lines.push(line));
  return lines;
}

describe('usage examples', () => {
  it('offline.ts', async () => {
    const lines = await run(offline);
    expect(lines).toContain('message bytes 162');
    expect(lines).toContain('fragments 943, 943, 943, 480');
    expect(lines.filter((l) => l === 'rejected: MAINNET_REJECTED').length).toBe(2);
  });

  it('sdk-authorizer.ts', async () => {
    const lines = await run(sdkAuthorizer);
    expect(lines[0]).toBe('public key 1952 bytes, signature 3309 bytes, verified');
    expect(lines[1]).toBe(
      'authorizer as JSON: {"type":"RegistryAuthorizer","algorithm":"ML-DSA-65"}',
    );
  });

  it('mock-workflow.ts', async () => {
    const lines = await run(mockWorkflow);
    expect(lines).toContain('increment: confirmed');
    expect(lines).toContain('held back: ambiguous');
    expect(lines).toContain('resolved: confirmed');
    expect(lines).toContain('revoke: confirmed');
    expect(lines.at(-1)).toBe('counter 2');
  });
});
