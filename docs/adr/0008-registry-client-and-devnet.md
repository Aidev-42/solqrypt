# ADR 0008: Registry client and Devnet preparation (M5.6)

Date: 2026-12-22. Status: accepted for M5.6 (experimental).

## Context

The M5.5 key registry ran only in LiteSVM, built as sBPF v1/v2. SIMD-0500 allows only sBPF v3
for deployment, and the registry had no client outside the Python test harness.

## Decision

- **Program.** An isolated sBPF v3 port in `experiments/sbf/registry-v3/` (Pinocchio 0.10.2,
  exact, archive SHA-256 pinned; heap scratch for the verifier, no new `unsafe` outside `mod ffi`).
  M5.4.1 and M5.5 files stay unchanged. Builds: `localnet` (network id `01..01`) and `devnet`
  (the Devnet genesis hash); no Mainnet build.
- **Client.** A private workspace `sdk/registry` (`@solqrypt/registry`) on `@solana/kit` 8.7.0
  (exact pin) and `@solqrypt/sdk`. `@solqrypt/sdk` keeps no Solana dependency. No cryptographic
  primitive is implemented in TypeScript (ADR 0002, 0003).
- **Transactions.** Legacy only (1,232 bytes); verification and precomputation steps request
  1,400,000 compute units.
- **Outcomes.** Success only from a confirmed status of the client's own signature; uncertain
  operations are reported as ambiguous and never re-signed automatically; staged prefixes are
  resumed only when byte-identical to the intended signature. A confirmed outcome rests on the
  transaction receipt alone; account state read afterwards is an optional observation, reported
  as stale or unavailable rather than inferred, and never changes the outcome. The observation is
  one `getMultipleAccounts` snapshot whose context slot is not before the confirmed slot and whose
  accounts are consistent under the registry state machine.
- **Clusters.** `localnet` and `devnet` only; Mainnet rejected by endpoint name and by the full
  32-byte genesis hash. The expected ProgramData SHA-256 is mandatory for Devnet; cluster and
  program are rechecked before signing and before submitting.
- **Devnet operations** are owner-run with disposable keys; no automatic program closure or
  finalization; only explicitly identified test buffers are closed; evidence is kept until review.
- **Local validation** uses a pinned Agave release (`solana-test-validator`), whose output is
  filtered before logging (no recovery phrases in evidence).

## Consequences

One new runtime npm package family (`@solana/*`, MIT), checked with `npm audit` and registry
signatures. The client trusts its RPC for reads; the program's checks do not. Program
upgradeability on Devnet is a trust assumption on the upgrade-authority key.
