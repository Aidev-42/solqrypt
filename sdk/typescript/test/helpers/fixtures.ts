import { readFileSync } from 'node:fs';

/** Directory of the Keystore v1 fixtures written by the pre-Milestone-2 code. */
const FIXTURE_DIRECTORY = new URL(
  '../../../../packages/keystore/tests/fixtures/keystore-v1/',
  import.meta.url,
);

/** Password protecting the Keystore v1 test vectors. They are not secrets. */
export const V1_FIXTURE_PASSWORD = new TextEncoder().encode(
  'solqrypt-keystore-v1-test-vector-password',
);

export const V1_MESSAGE = new TextEncoder().encode('SolQrypt keystore v1 regression vector');
export const V1_CONTEXT = new TextEncoder().encode('keystore-v1-fixture');

export function fromHex(text: string): Uint8Array {
  const digits = text.trim();
  if (digits.length % 2 !== 0 || /[^0-9a-f]/.test(digits)) {
    throw new Error('fixture is not lowercase hexadecimal');
  }
  const bytes = new Uint8Array(digits.length / 2);
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = Number.parseInt(digits.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
}

export type V1Fixture =
  | 'ml-kem-768.sqk'
  | 'ml-kem-768.seed'
  | 'ml-kem-768.ciphertext'
  | 'ml-kem-768.shared-secret'
  | 'ml-dsa-65.sqk'
  | 'ml-dsa-65.public'
  | 'ml-dsa-65.signature';

export function loadV1Fixture(name: V1Fixture): Uint8Array {
  return fromHex(readFileSync(new URL(`${name}.hex`, FIXTURE_DIRECTORY), 'utf8'));
}
