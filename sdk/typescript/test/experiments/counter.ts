import type { PublicKey, SignatureScheme } from '../../src/index.js';

const max = (1n << 64n) - 1n;
function u64(value: bigint): bigint {
  if (typeof value !== 'bigint' || value < 0n || value > max) throw new RangeError('Expected u64');
  return value;
}

export interface Binding {
  genesis: Uint8Array;
  program: Uint8Array;
  keyAccount: Uint8Array;
  counterAccount: Uint8Array;
}

export function intent(binding: Binding, nonce: bigint, expiry: bigint): Uint8Array {
  const message = new Uint8Array(162);
  message.set(new TextEncoder().encode('SolQrypt/counter'));
  message[16] = 1;
  let offset = 17;
  for (const id of [binding.genesis, binding.program, binding.keyAccount, binding.counterAccount]) {
    if (!(id instanceof Uint8Array) || id.length !== 32)
      throw new RangeError('Expected a 32-byte identifier');
    message.set(id, offset);
    offset += 32;
  }
  message[145] = 1;
  return stamp(message, nonce, expiry);
}

function stamp(message: Uint8Array, nonce: bigint, expiry: bigint) {
  const view = new DataView(message.buffer, message.byteOffset, message.byteLength);
  view.setBigUint64(146, u64(nonce), true);
  view.setBigUint64(154, u64(expiry), true);
  return message;
}

// Single-process experiment. The host supplies trusted registration data and a clock.
// Restarting loses replay protection. Never use this for assets or persistent authorization.
export function localCounter(
  scheme: SignatureScheme<'ML-DSA-65'>,
  registered: PublicKey<'ML-DSA-65'>,
  binding: Binding,
  initial: bigint,
  readSlot: () => bigint,
) {
  let current = u64(initial);
  const template = intent(binding, 0n, 0n);
  const key = { algorithm: registered.algorithm, bytes: new Uint8Array(registered.bytes) };
  return {
    value: () => current,
    async submit(nonce: bigint, expiry: bigint, signature: Uint8Array) {
      const message = stamp(template.slice(), nonce, expiry);
      await scheme.verify(key, message, new Uint8Array(signature));
      // Read the clock after verification. No await between comparison and commit.
      if (u64(readSlot()) > expiry) throw new Error('Expired');
      if (current !== nonce) throw new Error('Unexpected nonce');
      if (current === max) throw new Error('Counter exhausted');
      current += 1n;
      return current;
    },
  };
}
