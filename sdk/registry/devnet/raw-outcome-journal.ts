import type { RawResult } from '../integration/raw.ts';

export interface RawTerminalJournalEntry extends Record<string, unknown> {
  readonly event: 'confirmed' | 'failed';
  readonly label: string;
  readonly signature: string;
  readonly slot: bigint;
}

/**
 * For an observed raw result at the acceptance tool's requested commitment.
 * A missing slot is not a terminal observation. Keep the existing J1 event
 * schema; the receipt's full error detail belongs in the evidence snapshot.
 */
export function rawTerminalJournalEntry(
  result: Pick<RawResult, 'label' | 'signature' | 'slot' | 'error'>,
): RawTerminalJournalEntry | null {
  if (result.slot === null) {
    return null;
  }
  return {
    event: result.error === null ? 'confirmed' : 'failed',
    label: result.label,
    signature: result.signature,
    slot: result.slot,
  };
}
