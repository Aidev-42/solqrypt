import type { V1Vectors } from '../conformance/cases.js';
import { V1_CONTEXT, V1_FIXTURE_PASSWORD, V1_MESSAGE, loadV1Fixture } from './fixtures.js';

/** The Keystore v1 test vectors, loaded from the repository fixtures. */
export function loadVectors(): V1Vectors {
  return {
    password: V1_FIXTURE_PASSWORD,
    message: V1_MESSAGE,
    context: V1_CONTEXT,
    mlKem768: {
      keystore: loadV1Fixture('ml-kem-768.sqk'),
      ciphertext: loadV1Fixture('ml-kem-768.ciphertext'),
      sharedSecret: loadV1Fixture('ml-kem-768.shared-secret'),
    },
    mlDsa65: {
      keystore: loadV1Fixture('ml-dsa-65.sqk'),
      publicKey: loadV1Fixture('ml-dsa-65.public'),
      signature: loadV1Fixture('ml-dsa-65.signature'),
    },
  };
}
