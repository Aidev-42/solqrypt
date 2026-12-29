// M6.2: observed outcome records and J1 compatibility, with disposable local files.
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { getBase58Decoder, type Signature } from '@solana/kit';
import { describe, expect, it } from 'vitest';

import { readJournal, reserveEvidence } from '../devnet/evidence-io.ts';
import { rawTerminalJournalEntry } from '../devnet/raw-outcome-journal.ts';
import { recordSchemaProblem } from '../devnet/recover-signatures.ts';
import type { RawResult } from '../integration/raw.ts';

const b58 = getBase58Decoder();
const sig = (n: number) =>
  b58.decode(Uint8Array.from({ length: 64 }, (_, i) => (n + i) & 255)) as Signature;
const result = (overrides: Partial<RawResult> = {}): RawResult => ({
  label: 'local fixture',
  signature: sig(1),
  slot: 42n,
  bytes: 100,
  computeUnits: 200n,
  feeLamports: 5000n,
  error: null,
  ...overrides,
});

describe('M6.2 raw observed terminal events', () => {
  it('binds a confirmed event to the identity and observed slot', () => {
    expect(rawTerminalJournalEntry(result())).toEqual({
      event: 'confirmed',
      label: 'local fixture',
      signature: sig(1),
      slot: 42n,
    });
  });

  it('records an observed failed outcome without adding fields to the J1 record', () => {
    const entry = rawTerminalJournalEntry(
      result({
        signature: sig(2),
        error: { code: 'PROGRAM_RUNTIME_ERROR', description: 'local fixture failure' },
      }),
    );
    expect(entry).toEqual({
      event: 'failed',
      label: 'local fixture',
      signature: sig(2),
      slot: 42n,
    });
  });

  it('does not claim a terminal observation without a known slot', () => {
    expect(rawTerminalJournalEntry(result({ slot: null }))).toBeNull();
    expect(
      rawTerminalJournalEntry(
        result({
          slot: null,
          error: { code: 'PROGRAM_RUNTIME_ERROR', description: 'local fixture failure' },
        }),
      ),
    ).toBeNull();
  });

  it('appends existing-schema terminal entries that the unchanged reader can read', () => {
    const dir = mkdtempSync(join(tmpdir(), 'sq-m6-journal-'));
    const output = join(dir, 'evidence.json');
    try {
      const reservation = reserveEvidence(
        output,
        {
          tool: 'solqrypt-devnet-acceptance',
          version: 2,
          mode: 'rehearsal-localnet',
          programId: '11111111111111111111111111111111',
        },
        { journal: true },
      );
      try {
        for (const r of [
          result(),
          result({
            signature: sig(2),
            error: { code: 'PROGRAM_RUNTIME_ERROR', description: 'local fixture failure' },
          }),
        ]) {
          reservation.append({ event: 'sent', label: r.label, signature: r.signature });
          const entry = rawTerminalJournalEntry(r);
          if (entry === null) {
            throw new Error('test fixture must have an observed result');
          }
          reservation.append(entry);
        }
      } finally {
        reservation.close();
      }
      const journal = readJournal(`${output}.journal`);
      expect(journal.invalidLines).toEqual([]);
      const events = journal.records.slice(1);
      expect(events.map((e) => e['event'])).toEqual(['sent', 'confirmed', 'sent', 'failed']);
      expect(events.map(recordSchemaProblem)).toEqual([null, null, null, null]);
      expect(events[1]).toMatchObject({ signature: sig(1), slot: '42' });
      expect(events[3]).toMatchObject({ signature: sig(2), slot: '42' });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
