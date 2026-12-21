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

## Receiver and Rattle checks

The receiver accepts four ordered writes from a single authenticated signer
before or at expiry. It checks all 19 header bytes and the exact fragment length
before changing its buffer. Sealing only makes the bytes available to the verifier.
It grants no authority. The model tests 4 accepted writes and 112 rejected writes,
including mutations, wrong signers, expiry, out-of-order writes and writes after
sealing. Payload integrity still requires the final ML-DSA verification.

For the native Rattle path use a dedicated Linux x86-64 checkout of
[the pinned upstream revision](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md)
with Bazel and a bootstrapped compiler. From the SolQrypt root run

```bash
RATTLE_ROOT=/absolute/path/to/rattle/rattle bash experiments/rattle/check-rattle.sh
```

This stages two temporary Bazel targets inside the trusted checkout. It runs
counter.rt and receiver.rt with receiver.rs and compares both outputs. Missing
tools, build failures or mismatches fail the script. It never substitutes rustc.
A successful execution would check these examples, not prove the protocol,
ML-DSA implementation or Solana runtime behavior. The native Rattle path is
experimental and has not been validated here.

## Run the offline demo

From the repository root with Node 24 or 26 and the workspace Rust/WASM
build prerequisites installed, run each command after the previous one succeeds.

```powershell
npm ci
npm run build:wasm
npm run build
node experiments/rattle/demo.mjs
node experiments/rattle/demo.mjs --rust
```

The second invocation also compiles both models with rustc after removing
their dialect directives in a temporary directory. This compatibility check
is separate from Rattle. It feeds the authenticated fixture instructions and
payer to the Rust receiver, compares the reassembled signature with TypeScript,
and passes the Rust result to WASM. The bridge fixes nonce 0 and expiry 100.
It assumes a trusted host for account binding and signer authentication.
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
