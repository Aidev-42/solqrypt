# Local counter experiment

This is a test vector, not a transaction or an on-chain verifier. No wallet,
cluster access or real account data is needed. The SDK test signs the 162 bytes
below with ML-DSA-65 and an empty context. The hex file is a representation,
not the text to sign.

| Offset          | Bytes   | Meaning                                                                                                     |
| --------------- | ------- | ----------------------------------------------------------------------------------------------------------- |
| 0               | 16      | ASCII `SolQrypt/counter`                                                                                    |
| 16              | 1       | Version 1                                                                                                   |
| 17, 49, 81, 113 | 32 each | Synthetic genesis hash, program, key account and counter account filled with 01, 02, 03 and 04 respectively |
| 145             | 1       | Increment (01)                                                                                              |
| 146             | 8       | Expected counter, unsigned little endian                                                                    |
| 154             | 8       | Last valid slot, unsigned little endian                                                                     |

The current counter doubles as a nonce. Accept only the expected nonce and
reject overflow. This assumes a persistent counter that cannot be reset. A
real verifier must also reconstruct the intent from trusted account data,
authenticate the registered key, check account ownership and update state
atomically. None of those guarantees follows from this experiment.

## Reproduce

After building both SDK backends, run `npm test --workspace @solqrypt/sdk -- test/counter.test.ts`
from the repository root. The test compares the independent TypeScript encoding
to the fixture before signing. It checks WASM alone and both native/WASM directions.

The optional Rattle model takes a verification result as an input. It implements
no cryptography. It emits the fixture and asserts state transitions. The initial
fixture was generated with rustc 1.85.1 after removing the Rust dialect directive.
This does not establish Rattle compatibility or a formal proof.

For an isolated Linux x86-64 experiment, follow the
[Rattle bootstrap instructions](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md)
at that revision. From the upstream rattle/ directory, with SQ set to the absolute
SolQrypt root, use Bash:

```bash
set -eu
src="$SQ/experiments/rattle"
bazel build --output_groups=code //library/{core,os,access,heap,global,alloc,std}
build/rattle build --unproved --crate-name counter --output build/counter \
  --library-crates core,os,access,heap,global,alloc,std \
  $(for c in core os access heap global alloc std; do echo "$c=bazel-bin/library/$c/$c.rti"; done) \
  "counter=$src/counter.rt,core,std"
build/counter > build/counter.hex
diff -u "$src/counter.hex" build/counter.hex
```

This optional command skips proofs. Keep the research compiler out of
production builds and use only trusted source. No Rattle build is required
for the Windows SDK or its CI.

## Run the offline demo

From the repository root with Node 24 or 26 and the workspace Rust/WASM
build prerequisites installed, run each command after the previous one succeeds.

```powershell
npm ci
npm run build:wasm
npm run build
node experiments/rattle/demo.mjs
```

The demo uses Node's built-in TypeScript stripping and the local WASM backend.
It prints raw object lengths, rejects a changed expiry, submits the same
authorization twice concurrently, then checks replay and expiry. The final
counter must be 1. No RPC, wallet, native addon or Rattle compiler is needed
to run it. The model snapshots the registered key and account IDs and reads
the simulated slot after signature verification. Replay protection lasts only
for the lifetime of that counter instance.

## Legacy packet sizing

The offline demo serializes four [legacy transactions](https://solana.com/docs/core/transactions)
with ephemeral Ed25519 payer signatures and a synthetic blockhash. It assumes
an existing key registration and a preallocated staging account. Each packet
uses five keys (payer, staging, counter, key account, program) and one instruction.
The instruction carries a write/finalize byte, a little-endian u16 offset,
little-endian u64 nonce and expiry, then signature bytes. The last write also
requests verification. The program would reconstruct the intent from trusted
accounts and these fields. The public key and 162-byte intent are not uploaded.

| Packet | Offset | Signature bytes | Serialized bytes |
| ------ | ------ | --------------- | ---------------- |
| 1      | 0      | 943             | 1232             |
| 2      | 943    | 943             | 1232             |
| 3      | 1886   | 943             | 1232             |
| 4      | 2829   | 480             | 769              |

The first three packets have zero space left. Extra accounts, signers or compute
budget instructions require resizing. These counts exclude account setup, key
registration and cleanup. The local decoder checks the fixed session layout and
payer signatures before the counter verifies ML-DSA-65. This is a batch model,
not persistent staging. A deployed version would still need ownership checks,
upload isolation, sealing, expiry, cancellation and rent recovery. No program
was executed on Solana and no compute units were measured.
