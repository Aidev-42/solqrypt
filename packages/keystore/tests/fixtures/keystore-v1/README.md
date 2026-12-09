# Keystore v1 test fixtures

These files are **test-only vectors**. They are not secrets and they are not suitable for
production use.

- The keys were generated once with throwaway randomness, only for the regression tests.
  They protect nothing.
- The password of every fixture is the published test password
  `solqrypt-keystore-v1-test-vector-password`. Anyone can decrypt them.
- Never use these files, this password or any key derived from them for real funds,
  signatures or data. Never reuse them as templates for real key material.

## Files

| Files                          | Content                                                       |
| ------------------------------ | ------------------------------------------------------------- |
| `ml-kem-768.*`, `ml-dsa-65.*`  | Fixtures written by the code as it existed before Milestone 2 |
| `slh-dsa-<variant>.sqk.hex`    | A sealed Keystore v1 file holding one SLH-DSA private key     |
| `slh-dsa-<variant>.public.hex` | The matching public key, as hex                               |

There is one `slh-dsa-*` pair for each of the 12 FIPS 205 variants (24 files, 5,364 bytes
in total). They contain no signatures, because SLH-DSA signing in SolQrypt is randomized
(hedged) and a stored signature would add up to about 100 KB of hex per variant. The tests
instead open each file, sign with the restored key and verify with the stored public key.

The fixtures do not change the Keystore v1 format. If a test that reads them fails, the
on-disk format changed in a way that would lock users out of their existing files.
