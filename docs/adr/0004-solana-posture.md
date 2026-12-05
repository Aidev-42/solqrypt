# ADR 0004: Solana integration posture

Date: 2026-12-04. Status: accepted.

## Decision

- No Solana SDK dependency and no program in Milestone 1.
- Treat post-quantum checks as additional, program-level authorization, never as
  a replacement for Solana transaction signatures.
- Design against transaction v1 limits while documenting legacy and v0.
- No mainnet deployment without an independent audit and explicit approval.

## Consequences

Recorded limits are constants that must be re-checked when features activate.
