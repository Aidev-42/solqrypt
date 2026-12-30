# M5.6 P2 — sBPF v3 registry: adversarial validation and local validator report

Baseline `60ddbb1b28556659244d0b69d5208164b5eac393`, local branch `milestone-5.6-devnet-sdk`
(not committed). Scope: P2 only (full sBPF v3 adversarial validation harness, distinct host
corpus, M5.4.1 and M5.5 regressions, local validator deployment under SIMD-0500). The
program sources and the five binaries are unchanged from P1. All on-chain results come from
LiteSVM (solders 0.29.0) or from a disposable single-node `solana-test-validator` on
`127.0.0.1`, with synthetic identities and local test SOL. Nothing was deployed to Devnet,
Testnet or Mainnet; nothing was funded, committed or pushed.

Labels: **[M]** measured in this run, **[D]** derived from measured values, **[S]** statement
of design or source inspection.

## 1. P2 requirements

| #   | Requirement                                                                   | Result   | Evidence                                                                                                      |
| --- | ----------------------------------------------------------------------------- | -------- | ------------------------------------------------------------------------------------------------------------- |
| 1   | Reproducible full v3 adversarial validation harness                           | **PASS** | `run_adversarial_v3.py`: 362/362, two runs byte-identical [M]                                                 |
| 2   | All 127 existing adversarial cases and strengthened replay tests              | **PASS** | suite 127/127; replay 100/100 (25 identities × 4) [M]                                                         |
| 3   | Heap boundary, guard-region, account-validation and malformed-input tests     | **PASS** | heap 17/17, account 72/72, input 46/46 [M]                                                                    |
| 4   | M5.4.1 and M5.5 regressions; historical files and results preserved           | **PASS** | both rebuilds and reruns identical to the delivered results; `git diff 60ddbb1` empty [M]                     |
| 5   | Local validator deployment with a pinned Agave release; SIMD-0500 enforcement | **PASS** | Agave v4.4.2: v1 and v2 rejected, v3 deployed, dumped program = local build, 235 transactions as expected [M] |
| 6   | If blocked, document the blocker (no PASS for validator acceptance)           | n/a      | not blocked; the limits of this evidence are in section 8                                                     |
| 7   | P3 not started                                                                | **PASS** | no client SDK, TypeScript or Devnet code added [S]                                                            |
| 8   | No Devnet, funding, airdrop, commit, push or Mainnet operations               | **PASS** | loopback RPC only; airdrops only from the local test validator's faucet [S]                                   |

P1 correction (requested in the P1 review): see section 2.

## 2. Host corpora (correction)

The P1 report described "450 inputs (corpora A and B)". That was wrong: the M5.4.0 files
`corpus-a.json` and `corpus-b.json` are byte-identical (SHA-256 `38888fa3…3fb8`), so P1 ran
one corpus of 225 distinct inputs twice. `REPORT.md`, `PORT.md` and `README.md` are
corrected; the P1 result files are kept unchanged and are repeated runs
(`results/p1-host-corpus-a.json`, `results/p1-host-corpus-b.json`).

P2 adds corpus C with `host/make_corpus.py`. The M5.4.0 generator derives vector i from fixed
labels and i alone, so `m540-vectors generate 25` reproduces corpus A exactly and is the first
25 vectors of `generate 50`. Corpus C is vectors 25..49 of `generate 50` (ids `m540-v25` to
`m540-v49`); the script refuses to write it unless corpus A reproduces and no key, message or
signature of C appears in A. Two generations are byte-identical [M].

| Corpus | SHA-256                                                            | Distinct inputs | Host ASan + UBSan result [M]                                              |
| ------ | ------------------------------------------------------------------ | --------------- | ------------------------------------------------------------------------- |
| A      | `38888fa3af4349a1c758db65af503309c1f3fa3f5f573889b454a0031ad83fb8` | 225             | v3 = M5.4.1 = fips204 for every input; no report; run twice               |
| C      | `b7f7c2e2769095608e9fb4f64b03ac9bbe1ef8eac9aeef186dc8e44e0d31bc2d` | 225             | v3 = M5.4.1 = fips204 for every input; no report (25 valid, 200 rejected) |

Together: 450 distinct inputs (50 valid vectors, 400 negative or malformed). The sanitizer
negative control (one write past an exact-size scratch) is reported in every run [M].

## 3. Adversarial validation (LiteSVM)

`run_adversarial_v3.py` gives every case an exact expected outcome and fails on any
difference. Results: `results/p2-adversarial.json` (one row per case: expected, observed,
CU, bytes). Two runs produced byte-identical output [M].

| Group   | Cases | Content                                                                                                                                                                                                                                                          |
| ------- | ----- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| suite   | 127   | the M5.5 adversarial suite (`../registry/run_registry.py`, `Suite`, unchanged) against `registry-v3-localnet.so` and `registry-v3-altnet.so`                                                                                                                     |
| replay  | 100   | per identity (25): consumed stage resubmitted → `StageIncomplete` (105); the previously accepted authorization uploaded again byte for byte → `NonceMismatch` (103); the same signature staged under the current nonce → 65; counter 1 and sequence 2 afterwards |
| heap    | 17    | heap bound probe and scratch guard build (section 4)                                                                                                                                                                                                             |
| account | 72    | 69 account-data mutations of an Increment (identity 20, key 13, counter 7, stage 12, precomputation 17), harness-injected; positive control with the unmodified accounts; 2 checks: counter unchanged by every rejection, counter 1 after the control            |
| input   | 46    | malformed instruction data (empty, short or misaligned fragments, unknown tags, trailing bytes, short payloads), missing and extra accounts, out-of-range Derive requests, early Finalize                                                                        |
| total   | 362   | **362 passed** [M]                                                                                                                                                                                                                                               |

The replay group separates the two rejection causes required by amendment 5: a consumed stage
is rejected before any nonce check (105), and a fresh re-upload of an accepted authorization
is rejected by the nonce binding (103).

Account mutations are of two kinds, both with an exact expected error:

- **Structurally invalid** (length, discriminator, format version, algorithm, parameter set,
  state value, reserved or padding bytes, inconsistent counts, owner): rejected by layout
  validation (`InvalidIdentity`, `InvalidKeyAccount`, `InvalidCounter`, `InvalidStage`,
  `PreInvalidAccount`).
- **Structurally valid but inconsistent** (stored bump, owner or payer field, key digest,
  key copy, sequence, nonce, expiry, committed precomputation fields, derived bytes, one
  public-key byte, one signature byte): rejected by the PDA, key, nonce, expiry, integrity or
  ML-DSA bindings (`AddressMismatch`, `PreAddressMismatch`, `InvalidState`, `NonceMismatch`,
  `Expired`, `PreKeyMismatch`, `PreIntegrity`, 65).

As amendment 5 requires, the harness does not assume that every byte change is invalid: each
mutation names the field and the check that must catch it. A counter value of 2^64 − 1 is
rejected after verification (overflow) and the transaction is reverted [M].

Two input results follow the M5.5 design and are recorded as observed: an instruction with an
extra account is rejected as `NotEnoughAccountKeys`, because account lists must have the exact
arity; a fragment flag value of 2 is read as an unknown tag (109) [M].

**Limits** [M]: every transaction is legacy and asserted at send time to be ≤ 1,232 bytes
(largest 1,217: the oversized key-upload chunk case). In the acceptance builds the highest CU
is 910,566 (verification; margin 489,434). The heap group's bound probe consumes the full
1,400,000 CU by design (section 4); the guard build reaches 1,108,913 CU because of its
diagnostic fill and check.

## 4. Heap boundary and scratch guard

| Case                                                                                  | Result [M]                                                                       |
| ------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------- |
| `registry-v3-boundprobe.so`, default 32 KiB heap: read at `HEAP_START + 32,768`       | access violation in the heap section at exactly `0x300008000`; transaction fails |
| Same build with `RequestHeapFrame(65,536)`                                            | no fault (the read is inside the mapping); verification succeeds (908,954 CU)    |
| `registry-v3-guard.so`: 8 malformed proof kinds and one context-signed proof          | all rejected with 65; guard pattern intact and scratch zeroized after every call |
| `registry-v3-guard.so` with a 64 KiB heap frame: activation, 3 increments, revocation | all succeed; guard intact, scratch zeroized                                      |

The scratch (16 KiB at heap offset 0, 9,216 bytes used) therefore lies inside the mapped
32 KiB default heap, and a read one byte past the default heap faults rather than reading
other memory. The acceptance builds request no heap frame [S].

## 5. Regressions

| Check                                                       | Result [M]                                        |
| ----------------------------------------------------------- | ------------------------------------------------- |
| M5.5 rebuild: 4 binaries = SHA-256 in `m5.5-results.json`   | identical                                         |
| M5.5 LiteSVM run (25 identities, 127-case suite)            | output = delivered `m5.5-results.json`            |
| M5.4.1 rebuild: binaries = SHA-256 in `m5.4.1-results.json` | identical                                         |
| M5.4.1 LiteSVM run (corpus A)                               | output = delivered `m5.4.1-results.json`          |
| P1 LiteSVM run (`run_registry_v3.py`, 25 identities), twice | two identical runs; numbers as in `REPORT.md`     |
| `git diff 60ddbb1`; tracked files                           | empty; only `experiments/sbf/registry-v3/` is new |

## 6. Local validator (SIMD-0500)

**Release** [M]: Agave v4.4.2 prebuilt release from the GitHub release page, archive SHA-256
`165d29fa81f8a0bce57c647124e38b3e0f1a03fedbb29c2d197df1a780467b1b`; its `version.yml` commit
`1def29ed73e3b6ab84dae0a0df02658b412ae67a` equals the commit of tag v4.4.2
(`git ls-remote`). `solana-test-validator 4.4.2 (src:1def29ed; feat:9fd5a0b5)`. The script
refuses any other version.

**Procedure**: `validator/run_local_validator.sh` starts a fresh validator with a temporary
ledger, creates disposable keys, then runs every step below and stops the validator.
`validator/validator_workflow.py` refuses a non-loopback RPC URL and the Devnet, Testnet and
Mainnet genesis hashes. Raw evidence: `results/p2-validator/`.

| Step                                          | Result [M]                                                                                                                                                                  |
| --------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Feature status                                | SIMD-0500 (`B8JJXCy5…o83g`, disable deployment of sBPF v0, v1, v2) and SIMD-0385 (`txv1aq4p…GLL`) active since epoch 0                                                      |
| Deploy M5.5 `registry-reference.so` (sBPF v1) | rejected: "Detected sbpf_version required by the executable which are not enabled"; upgradeable loader: invalid account data                                                |
| Deploy M5.5 `registry-candidate.so` (sBPF v2) | rejected, same message                                                                                                                                                      |
| Buffers left by the two rejected deployments  | listed by address (exactly 2), closed by address to the deployer, none left                                                                                                 |
| Deploy `registry-v3-localnet.so`              | deployed (upgradeable loader; disposable upgrade authority; data length 95,232)                                                                                             |
| `solana program dump` of the deployed program | SHA-256 `66a4c1b2…a6bc` = local build                                                                                                                                       |
| Unsupported instruction tag 0x2e              | rejected with 108 (24 CU)                                                                                                                                                   |
| Registry workflow over JSON-RPC, 2 identities | M5.5 `identity_run` unchanged: enrollment, 8 malformed and 1 context-signed proof each, relayer staging, 3 increments, replay, revocation, post-revocation and close checks |
| P1 replay gates over JSON-RPC, 2 identities   | consumed stage 105, re-uploaded accepted authorization 103, same signature under the current nonce 65; counter 1, sequence 2                                                |
| Totals                                        | 235 transactions: 200 succeeded, 35 failed with exactly the expected code; every outcome read from `getTransaction` after confirmation                                      |

Measured on the validator [M]: increment verification 910,433–910,670 CU (6 increments;
LiteSVM in P1: 910,430 median), heaviest transaction 1,046,395 CU (precomputation; margin
353,605), largest transaction 1,216 bytes, enrollment of one identity 3,492,649 CU in 11
transactions, 5,000 lamports per signature (no priority fee), 1,225,000 lamports in total.
The CU vary by a few hundred between runs because each signed message carries an expiry
derived from the current slot [S].

**Workflow adapter** [S]: `validator_workflow.py` replaces LiteSVM in `registry_client` by
JSON-RPC (`sendTransaction` with `skipPreflight`, confirmation by `getSignatureStatuses`,
outcome, compute units and fee from `getTransaction`), so expected failures land on chain and
are checked like successes. The workflow and suite code is unchanged.

## 7. Validation run

`validate-p2.sh` (outside the repository; logs in the delivery) runs every P1 check and the
P2 checks; all exit 0: toolchain, rustfmt, host clippy (5 cfg combinations), precompute diff,
two builds plus a build from another path (identical SHA-256), no stack diagnostics, ELF
checks, host ASan/UBSan on corpus A (twice) and corpus C, corpus C generated twice
(identical), corpus A and B identical, adversarial harness twice (identical), local validator
evidence, P1 LiteSVM run twice (identical), M5.5 and M5.4.1 rebuilds and reruns, existing
files unchanged, `unsafe` only in the `ffi` module of `program.rs` (3 blocks),
`cargo fmt --all --check`, `npm run format:check`, `npm run lint`.
After that run, the validator script gained a final step that removes trailing whitespace
from the evidence files (`.editorconfig`); the delivered evidence was normalized the same way,
and the final script was run once more (1 identity): PASS [M].

Not run: workspace and npm tests (no file in their scope changed), standard WASM build (CI
evidence, E12), Rattle (separate procedure, E11), Devnet (P5; separate approval).

## 8. Limitations

- The local validator is a single-node `solana-test-validator` with its default feature set,
  not a real cluster: no network RPC, no leader rotation, no fee market. It shows that the
  v3 program deploys and runs under SIMD-0500 and that legacy formats are refused; it does
  not show Devnet acceptance. Devnet requires separate approval (E8, E14).
- The Devnet network identity (`registry-v3-devnet.so`) must still be confirmed against
  `solana genesis-hash -u devnet` during the Devnet preflight.
- LiteSVM (solders 0.29.0) does not enforce SIMD-0500; SIMD-0500 evidence comes only from the
  validator.
- The validator CU figures come from one release (v4.4.2) and one feature set.
- Harness-injected account cases write account data directly; they test validation, not
  reachability of those states through the program.
- Ordinary Rust and these tests are not Rattle validation or formal verification. Nothing
  here is audited, FIPS validated or certified, or production ready.

## 9. Reproduce

Linux or WSL2 (Ubuntu 24.04); prerequisites as in `README.md`, plus the Agave v4.4.2 release
archive for step 4.

```bash
python experiments/sbf/registry-v3/host/make_corpus.py m540-vectors corpus-c.json
python experiments/sbf/registry-v3/host/run_host_tests.py corpus-c.json m540-vectors ml.tar.gz host-c.json
python experiments/sbf/registry-v3/run_adversarial_v3.py m55-signer adversarial.json
AGAVE_BIN=/path/to/solana-release/bin SIGNER=m55-signer \
  bash experiments/sbf/registry-v3/validator/run_local_validator.sh evidence/ 2
```

The validator step needs about 2 minutes and the RPC port 8899 free (`RPC_PORT` changes it).

## Evidence handling revision

The two validator runs predate the logging revision. Their deployment logs retain only fixed
status messages. Recovery material from temporary buffer accounts has been removed. Exit
codes, transaction records, program hashes and the program source are unchanged. The local
runner now filters CLI output before writing deployment logs. Use a fresh evidence directory.
