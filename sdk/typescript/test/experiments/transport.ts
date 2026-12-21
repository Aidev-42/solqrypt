// Fixed offline fixture only. No RPC, real blockhash, persistent account or deployable program.
import { Buffer } from 'node:buffer';
import { generateKeyPairSync, sign, verify } from 'node:crypto';
import type { Binding } from './counter.js';

const limit = 1232;
const signatureBytes = 3309;
const headerBytes = 19; // Write/finalize, u16 offset, u64 nonce, u64 expiry.
function short(value: number) {
  if (value < 0 || value >= 16384) throw new RangeError('Outside fixture length range');
  return value < 128 ? Buffer.of(value) : Buffer.of((value & 127) | 128, value >> 7);
}

export function transport(binding: Binding, nonce: bigint, expiry: bigint) {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const payer = Buffer.from(publicKey.export({ format: 'jwk' }).x ?? '', 'base64url');
  const stage = Buffer.alloc(32, 5);
  const hash = Buffer.alloc(32, 6);
  const accounts = [payer, stage, binding.counterAccount, binding.keyAccount, binding.program];
  if (
    accounts.some((a) => a.length !== 32) ||
    new Set(accounts.map((a) => Buffer.from(a).toString('hex'))).size !== 5
  )
    throw new Error('Invalid fixture accounts');
  // One writable signer, two readonly unsigned accounts, one instruction.
  const prefix = Buffer.concat([
    Buffer.of(1, 0, 2, 5),
    ...accounts,
    hash,
    Buffer.of(1, 4, 4, 0, 1, 2, 3),
  ]);
  const meta = Buffer.alloc(headerBytes);
  meta.writeBigUInt64LE(nonce, 3);
  meta.writeBigUInt64LE(expiry, 11);
  // Both chunk lengths use two bytes for the compact data size in this fixture.
  const capacity = limit - 65 - prefix.length - 2 - headerBytes;
  function pack(signature: Uint8Array) {
    if (signature.length !== signatureBytes) throw new Error('Invalid signature length');
    const packets: Buffer[] = [];
    for (let offset = 0; offset < signatureBytes; offset += capacity) {
      const chunk = signature.subarray(offset, offset + capacity);
      const header = Buffer.from(meta);
      header[0] = offset + chunk.length === signatureBytes ? 1 : 0;
      header.writeUInt16LE(offset, 1);
      const message = Buffer.concat([prefix, short(headerBytes + chunk.length), header, chunk]);
      const wire = Buffer.concat([Buffer.of(1), sign(null, message, privateKey), message]);
      if (wire.length > limit) throw new Error('Oversized packet');
      packets.push(wire);
    }
    return packets;
  }
  // Only accept the exact layout produced for this session, in contiguous order.
  function unpack(packets: readonly Uint8Array[]) {
    const result = Buffer.alloc(signatureBytes);
    let offset = 0;
    for (const packet of packets) {
      const wire = Buffer.from(packet);
      const message = wire.subarray(65);
      const size = Math.min(capacity, signatureBytes - offset);
      const expected = Buffer.from(meta);
      expected[0] = offset + size === signatureBytes ? 1 : 0;
      expected.writeUInt16LE(offset, 1);
      const start = Buffer.concat([prefix, short(headerBytes + size), expected]);
      if (
        size === 0 ||
        wire.length > limit ||
        wire[0] !== 1 ||
        message.length !== start.length + size ||
        !message.subarray(0, start.length).equals(start) ||
        !verify(null, message, publicKey, wire.subarray(1, 65))
      )
        throw new Error('Invalid packet');
      message.copy(result, offset, start.length);
      offset += size;
    }
    if (offset !== signatureBytes) throw new Error('Incomplete upload');
    return result;
  }
  return { pack, unpack, capacity };
}
