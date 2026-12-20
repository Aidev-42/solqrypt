# Milestone 5 proposal — Solana verification experiments

**Status** — Proposed. No verifier has been deployed. This plan covers a local
validator and, after review, Devnet. It excludes mainnet, funds and real keys.

## Question

Can a program verify an ML-DSA-65 signature before incrementing a test counter
within the measured limits of a Solana transaction? The existing Ed25519
transaction signature still applies. See [integration constraints](solana-integration.md).

## 1. Define the experiment

- Document the upgrade authority, key registration, account ownership and
  every instruction that can change the counter. Require verification on all paths.
- Specify a versioned, domain-separated encoding that binds the cluster,
  program ID, key account, counter account, operation, nonce and expiry.
  Commit synthetic fixtures with exact message bytes and expected results.
- Run the fixtures through the native and WebAssembly SDKs. Require agreement
  on valid signatures, altered messages, wrong keys and malformed inputs.

## 2. Measure locally

- Pin the validator and toolchain versions. Record the active features, build
  commands and runtime limits alongside the results.
- Serialize the complete transaction before choosing a transport. If staging
  is necessary, bind each upload to its owner and operation, prevent mutation
  after sealing, and define cancellation, expiry and recovery of rent.
- Measure transaction bytes, compute units, heap, stack, account space, fees
  and transaction count. Include rejected inputs and the largest accepted case.
- Test duplicate submissions, stale nonces, expired requests, substituted
  accounts, cross-cluster replay and incomplete uploads. A valid request must
  increment exactly once. Rejected requests must leave the counter and nonce intact.

## 3. Decide whether to proceed

Publish a reproducible local report with logs and measured headroom. Stop if
any safety test fails or verification exceeds the available budget. Record
the limitation even when the outcome is negative.

Only after explicit approval, repeat the same suite on Devnet with disposable
keys and test SOL. Record the cluster, build hash, program ID, transaction
signatures and observed differences. Close temporary accounts and document
any residual state. Keep private keys out of logs and version control.
