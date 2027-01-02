# @solqrypt/registry (experimental)

TypeScript client for the SolQrypt ML-DSA-65 key registry program (milestone M5.6, phases P3–P4).
Experimental private Preview 2 preparation, version 0.1.0-preview.2. Not published.

> **Status.** Experimental. Not independently security-audited, not formally verified,
> not production ready. Supported client profiles: a local `solana-test-validator`
> (`localnet`) and Devnet (`devnet`). Mainnet is rejected and no Mainnet program build
> exists. P3 tested the client against a mock ledger and LiteSVM fixtures; P4 exercised
> it on a real local Agave validator. The Rev8 native Devnet Alpha (M5.6) was closed on
> 2026-12-26 after acceptance and independent evidence review. M6.1/M6.2 were accepted
> locally; the corrected M6 source was not deployed or exercised on public Devnet.
> M6.6 accepted offline preview packaging and installed-consumer validation
> on Linux and Windows. This is not a new public Devnet acceptance.
> HOLD DEVNET remains active: no public RPC, deployment, funding or acceptance run.
> Do not use real wallets or assets.

## What it does

- Typed queries of the registry accounts with strict decoding and address re-derivation.
- The canonical 162-byte registry message (encoder and strict decoder).
- Program-derived addresses of identity, key, stage, counter and precomputation accounts.
- One builder per instruction, byte-identical to the M5.5 Python reference.
- Resumable enrollment: key upload, public-key precomputation, proof of possession, activation.
- ML-DSA-65-authorized operations (counter increment, revocation) with explicit outcomes.
- Resumable signature staging that resumes only a byte-identical prefix.
- Rent recovery (stage, cancelled enrollment, revoked key material).
- Legacy transactions only: construction, size and compute-unit checks, simulation, sending with
  rebroadcast, confirmation.
- Structured errors (`RegistryError`) with redacted external text.

## What it does not do

- It implements no cryptographic primitive. ML-DSA-65 signing and verification run in the Rust
  core through `@solqrypt/sdk` (native addon or WebAssembly). Addresses, PDAs, transaction
  encoding, Ed25519 transaction signing and RPC come from `@solana/kit`. SHA-256 comes from
  WebCrypto.
- It never sees private keys. ML-DSA keys stay in Rust-owned handles behind a
  `RegistryAuthorizer`; Solana keys stay behind `@solana/kit` `TransactionSigner` objects.
- It does not deploy programs, request airdrops, or talk to Mainnet.

## Build and test

For restricted offline validation, use the approved checkout and cached
dependencies; the existing general build commands below do not authorize
network downloads. Node.js `^22.13 || ^24 || >=26`. From the repository root:

```bash
npm ci
npm run build:node     # native addon (needs the Rust toolchain)
npm run build:wasm     # WebAssembly (needs wasm32-unknown-unknown and wasm-bindgen 0.2.130)
npm run build          # @solqrypt/sdk, then @solqrypt/registry
npm test --workspace @solqrypt/registry
```

The interoperability tests need both the native addon and the WebAssembly module; like the SDK's
own tests, they fail rather than skip when either is missing.

### Windows (PowerShell)

The client and its tests can run natively on Windows (no WSL needed). These are
general repository commands for native Windows development:

```powershell
cd C:\path\to\solqrypt
npm ci
npm run build:node
npm run build:wasm
npm run build
npm test --workspace @solqrypt/registry
node sdk\registry\examples\offline.ts
node sdk\registry\examples\sdk-authorizer.ts
npm run example:mock --workspace @solqrypt/registry
```

Building and deploying the sBPF program and running `solana-test-validator` need WSL2
(see `experiments/sbf/registry-v3/README.md`).

## Quick start

Start with the repository's [Developer Quick Start](../../docs/developer-quickstart.md)
and [Registry API guide](../../docs/registry-api.md). The default development path
is offline SDK use, followed by a disposable local validator. M6.6 accepted
offline installed-consumer validation using native and WASM-on-Node backends.

Only after separately authorized Preview 2 publication, install the exact Registry version:

    npm install @solqrypt/registry@0.1.0-preview.2

This command requires the preview to be available from the npm registry.
Offline evaluation uses the reviewed local packages. Publication and network
execution require separate authorization.

Use `RegistryClient.create` with an explicit loopback endpoint, `cluster: 'localnet'`,
a disposable local program ID and the expected SHA-256 of that local program's ELF.
Use a fresh local-only owner and payer, and bind `backendAuthorizer` to the client's
network ID, program ID and the owner address. The registry client does not provision
a validator, program or test funds. Do not use a real wallet or a public endpoint.

Check `EnrollmentResult.activation` and coherent identity state before continuing.
Inspect every operation outcome; if ambiguous, stop state-changing actions and use
the read-only `resolve` path. Never treat `consumed-externally` as proof that your
transaction succeeded. Destroy the SDK private-key handle in a `finally` block
when the application has finished using it.

Runnable examples (`examples/`): `offline.ts` (messages, addresses, instructions, Mainnet
rejection), `sdk-authorizer.ts` (an authorizer on the native backend) and `mock-workflow.ts` (the
whole workflow on the test ledger with real ML-DSA-65). The first two run with
`node sdk/registry/examples/<name>.ts` after `npm run build`; the third runs with
`npm run example:mock --workspace @solqrypt/registry`.

## Cluster and program checks

`RegistryClient.create` checks, before anything is signed:

| Check    | Rule                                                                                                                                                                                                                                                                                             |
| -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Endpoint | http(s) only; no credentials in the URL; any URL naming Mainnet → `MAINNET_REJECTED`; `localnet` requires a loopback host; `devnet` requires HTTPS (or loopback)                                                                                                                                 |
| Cluster  | `getGenesisHash` decoded to 32 bytes and compared in full: Mainnet → `MAINNET_REJECTED`, testnet → `UNSUPPORTED_CLUSTER`; `devnet` must equal the Devnet genesis hash; `localnet` must be none of the public clusters                                                                            |
| Program  | executable, owned by the upgradeable loader (loader-v3), ProgramData owned by loader-v3; `expectedProgramDataSha256` (mandatory for `devnet`, type-level and at run time) must equal the SHA-256 of the ProgramData bytes after the 45-byte metadata, which is what `solana program dump` writes |

The checks run again before each signing session and before each submission batch
(`client.recheck()`); a change aborts with `UNSUPPORTED_CLUSTER`, `MAINNET_REJECTED` or
`PROGRAM_MISMATCH`. An optional `crossCheckRpc` must agree on genesis hash and program hash.

**Residual trust.** The client trusts its RPC for reads (genesis hash, program bytes, accounts,
slots, simulations, statuses). A malicious RPC can lie consistently; it cannot forge ML-DSA
authorizations or bypass the program's checks, which do not depend on the RPC. Use a second RPC
(`crossCheckRpc`) where that matters.

The network id that messages bind is a build-time constant of the program (`01..01` for the
localnet build, the 32 Devnet genesis-hash bytes for the Devnet build). It separates builds; it
does not authenticate the cluster at run time.

## Operation outcomes

`increment`, `revoke`, `submitPrepared` and `resolve` return an `OperationOutcome`; `enroll`
reports its activation the same way (`EnrollmentResult.activation`).

| Kind                  | Meaning                                                                      | What to do                                                                                                                            |
| --------------------- | ---------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| `confirmed`           | one of **our** signatures is confirmed with status success                   | done; see `receipt`, `nonce` and `observation`                                                                                        |
| `consumed-externally` | the nonce was consumed and none of our signatures is confirmed as successful | decide whether a new authorization is needed (a competing client, a replay, or our own transaction whose status the RPC never showed) |
| `ambiguous`           | one of our transactions may still land, or the RPC cannot tell yet           | call `resolve(outcome)` (now or later); never re-sign                                                                                 |
| `rejected`            | the program or the client refused (`error`)                                  | depends on `error.code`                                                                                                               |

### Confirmed outcomes and post-transaction state

A confirmed outcome rests on the transaction alone: `signature`, `slot` and `receipt` (the
`SentTransaction`: label, size, and compute units, fee and logs when the RPC returned them), and
`nonce`, the nonce the operation consumed (on success the program sets the identity sequence to
`nonce + 1`). Reading account state afterwards is optional and never changes the outcome.

The observation is **one** `getMultipleAccounts` request: the identity, plus the counter for an
increment. The RPC node evaluates it against one bank, so both accounts come from the same slot
(`contextSlot`). Values are reported only when all of the following hold:

1. `contextSlot` is not before the slot of the confirmed transaction;
2. the accounts decode and validate (owner, layout, PDA, identity binding);
3. they are consistent with the confirmed transaction and with each other under the registry
   state machine (`assessObservation`): the identity is ACTIVE or REVOKED with
   `sequence > nonce`; a revocation leaves it REVOKED with `sequence = nonce + 1`; after a
   confirmed activation or increment a REVOKED identity needs `sequence >= nonce + 2`; for an
   increment the counter's last counted nonce is `sequence - 1` (ACTIVE) or `sequence - 2`
   (REVOKED, the revocation being the last operation), at least `nonce`, and the counter value
   equals that last nonce. (The program creates identities with sequence 0 and advances it only
   by activation, increment and revocation; activation consumes nonce 0; the counter can be
   created only while ACTIVE, is never closed and is required by every increment, so it counts
   every nonce from 1 on.)

| `observation.status` | Meaning                                                                                                                                           | Values                                                                                                                              |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| `observed`           | a coherent snapshot at or after the confirmed transaction                                                                                         | `contextSlot`, `identityStatus`, `sequence`, `counter` (increments), `includesLaterOperations` (other operations landed after ours) |
| `stale`              | the RPC context precedes the confirmed slot, the snapshot predates the confirmed transaction, or identity and counter are not mutually consistent | none (`reason` only)                                                                                                                |
| `unavailable`        | the read failed, or an account in it failed validation                                                                                            | none (`error` only)                                                                                                                 |

Stale, inconsistent or failed reads are never presented as post-transaction values, and nothing
is inferred to fill them in. `EnrollmentResult.identity` after a confirmed activation is the
identity from that coherent snapshot, or `null` when the observation is stale or unavailable;
call `getIdentity` later.

A custom `RegistryRpc` must implement `getMultipleAccounts` (`fromKitRpc` maps it to the RPC
method of the same name and reports `context.slot`).

Rules:

- Success is never inferred from a higher identity sequence alone, and a confirmed status of our
  own signature is never undone by a failed or stale read.
- An authorizer is asked to sign **once** per operation call. An ambiguous operation is never
  re-signed automatically, and `resolve` never signs or sends.
- A confirmed operation is never submitted again: once a signature is confirmed the call returns.
- A transaction whose blockhash expired without landing is rebuilt with the **same** staged
  signature (a resubmission, not a new signature). After `resolve` reports
  `BLOCKHASH_EXPIRED`, `submitPrepared` with the same prepared authorization and signature
  finishes the operation without re-signing while the authorization is valid.
- Any error after a transaction has been sent (for example an unavailable RPC) yields
  `ambiguous`, never `rejected`.
- Before each upload and before submission the identity is re-read; a consumed nonce, a
  non-active identity or an authorization within 20 slots of expiry stops the operation
  without sending (`STALE_AUTHORIZATION`).
- Operations on one identity are serialized per client (`OPERATION_IN_PROGRESS`).

## Interrupted workflows

`enroll` derives its next step from validated chain state, so it resumes after any
interruption: begin (and the payer's stage), key chunk 1, key chunk 2, precomputation (the
remaining grows and derivations from the stored cursor; tasks 0–6, 7–21, 22–36, then finalize),
proof staging, activation.

Signature staging (proof and operations) resumes a stage only if the stage belongs to the same
identity and payer, holds the same nonce and expiry, has not expired, **and** its staged bytes
equal the same prefix of the intended signature. Otherwise it restarts at offset 0, which the
program treats as a fresh upload. Fragments of a new signature are never appended to an
existing prefix. A key upload resumes only if the uploaded prefix equals the intended key;
otherwise `ENROLLMENT_KEY_MISMATCH` (cancel with `cancelEnrollment`).

## Account validation

Decoders check the owner program, exact size, discriminator, version, algorithm, parameter set,
state, reserved bytes and field consistency exactly as the Rust parsers do, plus invariants the
program maintains (no bytes past an uploaded or staged prefix, references present while
enrolling). Every account is then re-derived from its seeds and must sit at that address with
its stored bump, and identity, key, precomputation, stage and counter must reference each other.
Values the program binds itself (sequence, nonce, expiry, slots, counter value, signature bytes,
commitment) are not second-guessed by the client.

## Transactions

Legacy transactions only (decision E10), at most 1,232 bytes, checked before signing.
Verification and precomputation transactions carry `SetComputeUnitLimit(1,400,000)` as their
first instruction. An optional compute-unit price is added where it fits; key chunks and
signature fragments fill a legacy transaction and are sent without it. Every transaction is
simulated first (advisory), sent with `skipPreflight` and `maxRetries: 0`, rebroadcast with the
same signature, and confirmed through `getSignatureStatuses` (full history).

## Errors

`RegistryError` has a stable `code`, a fixed message, and optional `programErrorCode`,
`instructionIndex`, `signature`, `logs`, `detail` and `simulated`. On-chain codes map as follows:
0x60–0x6e registry errors (`INVALID_IDENTITY` … `PRECOMPUTE_MISMATCH`), 0x50–0x5c precomputation
errors (`PRECOMPUTE_ERROR`), 65 `INVALID_SIGNATURE`; unknown codes keep their number in
`programErrorCode` with code `PROGRAM_RUNTIME_ERROR`.

## Secrets and logs

- `backendAuthorizer` keeps the private-key handle in a closure: it is not a property, and
  `JSON.stringify` and `util.inspect` show only the algorithm. It signs only well-formed 162-byte
  registry messages, never for the Mainnet network id, and only for the bound network, program
  and owner.
- Errors carry no `cause` chain. External text (RPC errors, program and simulation logs) is
  redacted before it is stored or passed to `onEvent`: runs of 12 or more short lowercase words
  (recovery-phrase shaped), 64-number arrays (keypair files), long base58, hexadecimal and base64
  strings, PEM private keys and text after "seed phrase", "mnemonic" or "private key" are replaced.
  Redaction over-redacts by design.
- Events carry labels, addresses, signatures and numbers only.
- Keep keypair files outside the repository (`.gitignore` covers `*-keypair.json` and `id.json`)
  and never print them.

## Testing (P3, P4)

| Suite                           | Covers                                                                                                                                                                                                                                                         |
| ------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `message.test.ts`               | 8 M5.5 + 8 M5.6 message vectors; strict decoding                                                                                                                                                                                                               |
| `pda-instructions.test.ts`      | 300 PDA vectors from solders; 22 instruction vectors from the Python builders                                                                                                                                                                                  |
| `layouts.test.ts`               | every LiteSVM snapshot of the v3 program decodes; every header byte mutated and classified                                                                                                                                                                     |
| `errors-network.test.ts`        | error mapping; Mainnet and cluster rejection; program checks                                                                                                                                                                                                   |
| `planners-redaction.test.ts`    | staging and precomputation planners; redaction; authorizer handle hiding                                                                                                                                                                                       |
| `client-flows.test.ts`          | model parity with LiteSVM; enrollment; resumption from every intermediate state                                                                                                                                                                                |
| `post-confirmation.test.ts`     | confirmed outcomes independent of later reads (F1–F4 of the P3 review), stale and concurrent reads, activation                                                                                                                                                 |
| `observation-coherence.test.ts` | coherent single-request observations (F5–F7): `assessObservation` against an independent model of the program's transitions (exhaustive grids for activation, increment, revocation), mixed snapshots, competing increment and revocation, lagging RPC context |
| `outcomes.test.ts`              | amendment 2 outcomes, dropped responses, stale RPC, expiry, concurrency, RPC failures, log redaction                                                                                                                                                           |
| `transactions.test.ts`          | sizes at maximum values; compute-unit limit placement; `@solana/kit` adapter                                                                                                                                                                                   |
| `interop.test.ts`               | fips204 (m55-signer) ↔ SDK native ↔ SDK WASM; full workflow with real ML-DSA-65                                                                                                                                                                                |
| `integration-harness.test.ts`   | P4 harness: loopback-only arguments, evidence guard against secret material, fault wrapper                                                                                                                                                                     |
| `examples.test.ts`              | the three usage examples                                                                                                                                                                                                                                       |

The mock ledger (`test/helpers/`) decodes every wire transaction with `@solana/kit`, verifies its
Ed25519 signatures and executes a TypeScript model of the program. The model is checked against
the real program: run through the client, it reproduces the LiteSVM account bytes of the
reference scenario (`model parity`). It is a test device, not the program.

Fixtures are generated by `experiments/sbf/registry-v3/make_client_vectors.py` from the M5.5
Python reference and from LiteSVM running `registry-v3-localnet.so`.

## Local validator integration (P4)

`integration/` runs the client against a real `solana-test-validator` (Agave v4.4.2) with the
sBPF v3 localnet program, through the real `@solana/kit` adapter (`fromKitRpc`):

| File            | Purpose                                                                                                                                                                                                                                 |
| --------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `run-local.sh`  | starts a fresh validator (temporary ledger), deploys `registry-v3-localnet.so` (raw CLI output is never stored), checks the dumped program against the build, runs the scripts, stops the validator and deletes the ledger and keypairs |
| `acceptance.ts` | acceptance run: 13 scenarios, each check labelled `real`, `client-interruption` or `injected-fault`; `--backend native                                                                                                                  | wasm` selects the @solqrypt/sdk backend; writes JSON evidence |
| `interop.ts`    | native/WASM interoperability: the same ML-DSA key in both backends (keystore), proofs and operations signed alternately, one deployed program                                                                                           |
| `demo.ts`       | developer demonstration (either backend): enrollment, counter, three relayed increments, revocation, rent recovery                                                                                                                      |
| `harness.ts`    | shared harness: argument checks (loopback only), local faucet, metered and fault-injecting RPC wrappers, synthetic identities, evidence guard                                                                                           |
| `raw.ts`        | low-level sender used to show that the program itself rejects replays, expired authorizations and operations on revoked identities                                                                                                      |
| `report.ts`     | builds the performance report from the evidence                                                                                                                                                                                         |

```bash
# Linux or WSL2, from the repository root, after building (see "Build and test", including the
# WebAssembly module for the WASM modes) and experiments/sbf/registry-v3/build.sh:
# Modes: acceptance (native), acceptance-wasm, interop, demo, demo-wasm, all.
AGAVE_BIN=/path/to/solana-release/bin bash sdk/registry/integration/run-local.sh /tmp/p4-evidence all
node sdk/registry/integration/report.ts /tmp/p4-evidence/acceptance.json \
  /tmp/p4-evidence/acceptance-wasm.json /tmp/p4-evidence/interop.json > /tmp/p4-performance.md
```

Test identities, owners and relayers are generated fresh on every run and funded by the local
validator's faucet. Ed25519 keys are non-extractable WebCrypto keys; ML-DSA-65 private keys stay
in @solqrypt/sdk handles. The evidence holds addresses, signatures, slots and measurements; the
harness refuses to write anything shaped like a keypair, a recovery phrase or a private key.
Results of the delivered run: `experiments/sbf/registry-v3/REPORT-P4.md`.

## Devnet tooling (P5)

The following describes the existing owner-run tooling, not authorization to
execute it. The historical Rev8 native Alpha is closed. Its acceptance recorded
47 scenario transactions and verification of the full 154-transaction evidence
set through two RPC providers, with a derived read-only D8 correction. M6.1/M6.2
subsequently corrected the verifier entry policy and journal records locally;
the historical evidence remains unchanged. The developer preview neither reopens the Alpha nor authorizes another public run.

`devnet/` holds the owner-run Devnet procedure: prerequisite checks (PowerShell and WSL2),
disposable identities created on the owner's machine, a read-only preflight with separate
informational, deployment and acceptance readiness (endpoint, complete genesis hash, cluster
version, SIMD-0500, transaction formats, program compatibility, live rent, fees, roles and
balances), the gated and resumable deployment of the reproducible Devnet build with a recovery
intent written first, the D1–D8 acceptance scenario at `finalized` (stopping before any write if
D1, D2 or the network binding of the ML-DSA keys fails), strict re-verification of the evidence,
the public report with Solana Explorer links, and cleanup and upgrade-authority procedures.
Mainnet is refused by URL, by genesis hash, by the authorizers and by build. No tool requests
airdrops on Devnet or moves funds. The P4 integration scripts carry the authorization
network explicitly (`--network localnet|devnet`, validated; `localnet` when omitted, as in P4). See [`devnet/README.md`](devnet/README.md); readiness assessment and
exact SOL requirements in `experiments/sbf/registry-v3/DEVNET-READINESS.md`.

## Limitations

- The native Rev8 Devnet Alpha is historical evidence only. P4 and subsequent
  M6 local results are not public-network performance guarantees; latency, rent
  and available features can differ. The corrected M6 source has no new public
  Devnet acceptance. The original A9 full-suite condition remains unfulfilled.
- Trust-on-first-use enrollment, no key rotation or recovery, classical transaction layer:
  unchanged from M5.5.
- A malicious RPC can mislead the client about state (see residual trust).
- Program upgradeability on Devnet is a trust assumption on the upgrade-authority key.
