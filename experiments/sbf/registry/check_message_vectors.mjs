// Third, independent implementation of the 162-byte registry message encoding
// (JavaScript, Node built-ins only). Re-encodes every vector and compares byte for byte.
// Usage: node experiments/sbf/registry/check_message_vectors.mjs [vectors.json]
import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { log } from 'node:console';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import process from 'node:process';

const path = process.argv[2] ?? join(import.meta.dirname, 'vectors', 'message-vectors.json');
const doc = JSON.parse(await readFile(path, 'utf8'));
assert.equal(doc.format, 'solqrypt-m55-message-vectors/1');

function encode(v) {
  const m = Buffer.alloc(162);
  m.write('SolQrypt', 0, 'ascii');
  m[8] = v.kind;
  m[9] = 1;
  for (const [field, offset] of [
    ['network', 10],
    ['program', 42],
    ['owner', 74],
    ['keyDigest', 106],
  ]) {
    const bytes = Buffer.from(v[field], 'hex');
    assert.equal(bytes.length, 32);
    bytes.copy(m, offset);
  }
  m.writeBigUInt64LE(BigInt(v.generation), 138);
  m.writeBigUInt64LE(BigInt(v.nonce), 146);
  m.writeBigUInt64LE(BigInt(v.expiry), 154);
  return m;
}

for (const v of doc.vectors) {
  assert.equal(encode(v).toString('hex'), v.encoded, v.name);
}
log(JSON.stringify({ vectors: doc.vectors.length, matched: doc.vectors.length }));
