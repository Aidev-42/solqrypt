import { describe, expect, it } from 'vitest';

import { assertContext, assertLength, SolQryptError } from '../src/index.js';

describe('assertLength', () => {
  it('accepts the exact length', () => {
    expect(() => {
      assertLength('ML-DSA-65', 'signature', new Uint8Array(3309));
    }).not.toThrow();
  });

  it.each([0, 3308, 3310])('rejects %i bytes', (length) => {
    expect(() => {
      assertLength('ML-DSA-65', 'signature', new Uint8Array(length));
    }).toThrow(expect.objectContaining({ code: 'INVALID_LENGTH' }));
  });

  it('treats the ML-KEM-768 private key as the 64-byte seed', () => {
    expect(() => {
      assertLength('ML-KEM-768', 'privateKey', new Uint8Array(64));
    }).not.toThrow();
    expect(() => {
      assertLength('ML-KEM-768', 'privateKey', new Uint8Array(2400));
    }).toThrow(expect.objectContaining({ code: 'INVALID_LENGTH' }));
  });

  it('keeps the expanded ML-KEM-768 decapsulation key separate and informational', () => {
    expect(() => {
      assertLength('ML-KEM-768', 'expandedPrivateKey', new Uint8Array(2400));
    }).not.toThrow();
    expect(() => {
      assertLength('ML-KEM-768', 'expandedPrivateKey', new Uint8Array(64));
    }).toThrow(expect.objectContaining({ code: 'INVALID_LENGTH' }));
    expect(() => {
      assertLength('ML-DSA-65', 'expandedPrivateKey', new Uint8Array(0));
    }).toThrow(expect.objectContaining({ code: 'UNSUPPORTED_OBJECT' }));
  });

  it('rejects objects the algorithm does not have', () => {
    expect(() => {
      assertLength('ML-KEM-768', 'signature', new Uint8Array());
    }).toThrow(expect.objectContaining({ code: 'UNSUPPORTED_OBJECT' }));
  });
});

describe('assertContext', () => {
  it('enforces the 255-byte limit', () => {
    expect(() => {
      assertContext(new Uint8Array(255));
    }).not.toThrow();
    expect(() => {
      assertContext(new Uint8Array(256));
    }).toThrow(SolQryptError);
  });
});
