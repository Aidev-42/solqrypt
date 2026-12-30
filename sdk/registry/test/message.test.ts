/** S2: 162-byte message vectors (8 M5.5 + 8 M5.6), round trips and strict decoding. */
import { address } from '@solana/kit';
import { describe, expect, it } from 'vitest';

import { bytesToAddress, fromHex, toHex } from '../src/bytes.js';
import { MESSAGE_BYTES, MessageKind } from '../src/constants.js';
import {
  decodeRegistryMessage,
  encodeRegistryMessage,
  type RegistryMessageFields,
} from '../src/message.js';
import { fixture, repoFile } from './helpers/common.js';

interface Vector {
  name: string;
  kind: number;
  network: string;
  program: string;
  owner: string;
  keyDigest: string;
  generation: string;
  nonce: string;
  expiry: string;
  encoded: string;
}
interface VectorDocument {
  format: string;
  vectors: Vector[];
}

const m55 = repoFile('experiments/sbf/registry/vectors/message-vectors.json') as VectorDocument;
const m56 = fixture('message-vectors-m56.json') as VectorDocument;

function fields(v: Vector): RegistryMessageFields {
  return {
    kind: v.kind as MessageKind,
    networkId: fromHex(v.network),
    programId: bytesToAddress(fromHex(v.program)),
    owner: bytesToAddress(fromHex(v.owner)),
    keyDigest: fromHex(v.keyDigest),
    generation: BigInt(v.generation),
    nonce: BigInt(v.nonce),
    expirySlot: BigInt(v.expiry),
  };
}

describe('registry message vectors', () => {
  it('has at least 8 M5.5 and 8 M5.6 vectors in the shared format', () => {
    expect(m55.format).toBe('solqrypt-m55-message-vectors/1');
    expect(m56.format).toBe('solqrypt-m55-message-vectors/1');
    expect(m55.vectors.length).toBe(8);
    expect(m56.vectors.length).toBe(8);
  });

  for (const [source, doc] of [
    ['M5.5', m55],
    ['M5.6', m56],
  ] as const) {
    for (const v of doc.vectors) {
      it(`${source} ${v.name}: encodes byte for byte and decodes back`, () => {
        const encoded = encodeRegistryMessage(fields(v));
        expect(encoded.length).toBe(MESSAGE_BYTES);
        expect(toHex(encoded)).toBe(v.encoded);
        const decoded = decodeRegistryMessage(fromHex(v.encoded));
        expect(decoded.kind).toBe(v.kind);
        expect(toHex(decoded.networkId)).toBe(v.network);
        expect(decoded.programId).toBe(bytesToAddress(fromHex(v.program)));
        expect(decoded.owner).toBe(bytesToAddress(fromHex(v.owner)));
        expect(toHex(decoded.keyDigest)).toBe(v.keyDigest);
        expect(decoded.generation).toBe(BigInt(v.generation));
        expect(decoded.nonce).toBe(BigInt(v.nonce));
        expect(decoded.expirySlot).toBe(BigInt(v.expiry));
      });
    }
  }
});

describe('message encoding rejects out-of-domain input', () => {
  const base: RegistryMessageFields = {
    kind: MessageKind.CounterIncrement,
    networkId: new Uint8Array(32).fill(1),
    programId: address('8qbHbw2BbbTHBW1sbeqakYXVKRQM8Ne7pLK7m6CVfeR'),
    owner: address('8qbHbw2BbbTHBW1sbeqakYXVKRQM8Ne7pLK7m6CVfeR'),
    keyDigest: new Uint8Array(32).fill(7),
    generation: 0n,
    nonce: 1n,
    expirySlot: 10n,
  };

  it.each([
    ['negative nonce', { nonce: -1n }],
    ['nonce above u64', { nonce: 1n << 64n }],
    ['generation above u64', { generation: 1n << 64n }],
    ['expiry above u64', { expirySlot: 1n << 64n }],
    ['short network id', { networkId: new Uint8Array(31) }],
    ['long key digest', { keyDigest: new Uint8Array(33) }],
    ['kind 0', { kind: 0 as MessageKind }],
    ['kind 4', { kind: 4 as MessageKind }],
  ])('%s', (_name, patch) => {
    expect(() => encodeRegistryMessage({ ...base, ...patch })).toThrow(RangeError);
  });

  it('decoder rejects wrong length, domain, version and kind', () => {
    const good = encodeRegistryMessage(base);
    expect(() => decodeRegistryMessage(good.subarray(0, 161))).toThrow(RangeError);
    expect(() => decodeRegistryMessage(new Uint8Array(163))).toThrow(RangeError);
    for (const [offset, value] of [
      [0, 0x73],
      [7, 0x75],
      [9, 2],
      [8, 0],
      [8, 4],
    ] as const) {
      const bad = good.slice();
      bad[offset] = value;
      expect(() => decodeRegistryMessage(bad), `offset ${String(offset)}`).toThrow(RangeError);
    }
  });
});
