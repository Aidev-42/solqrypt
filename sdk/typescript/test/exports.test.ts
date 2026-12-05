import { describe, expect, it } from 'vitest';

import * as sdk from '../src/index.js';

describe('public runtime surface', () => {
  it('exposes metadata and validation only, no cryptographic operations', () => {
    expect(Object.keys(sdk).sort()).toEqual([
      'ALGORITHMS',
      'MAX_CONTEXT_LENGTH',
      'SolQryptError',
      'assertContext',
      'assertLength',
      'expectedLength',
      'isAlgorithmName',
      'parseAlgorithmName',
    ]);
  });
});
