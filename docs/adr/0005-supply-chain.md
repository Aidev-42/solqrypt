# ADR 0005: Supply chain and CI

Date: 2026-12-04. Status: accepted.

## Decision

- Few dependencies. Rust runtime dependencies: `thiserror`, `zeroize`.
- `cargo-deny` checks advisories, licenses, bans and sources. It covers the
  advisory check `cargo audit` would perform.
- Allowed licenses are listed explicitly in `deny.toml`.
- npm dev dependencies pinned exactly; CI uses `npm ci`, `npm audit` and
  `npm audit signatures`.
- Actions pinned to commit SHAs with read-only token permissions. Dependabot proposes updates.

## Consequences

A new advisory can fail CI without a code change; the weekly run surfaces it.
