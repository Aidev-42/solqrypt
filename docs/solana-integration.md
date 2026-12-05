# Solana integration: constraints and preparation

Facts checked against public sources on **2026-12-04**. Solana changes through
feature activations and roadmaps move, so re-check before designing against them.
Nothing described here is implemented or deployed.

## 1. What a program can and cannot protect

Solana transactions are authorized with Ed25519 signatures, which a sufficiently
large quantum computer could forge. An application cannot replace them.

A program can require an **additional** post-quantum signature before changing
state it controls. That gives a narrow property, and only under conditions:

- Assets must be controlled by the program (for example through PDAs). Funds held
  directly by a wallet keypair remain protected by Ed25519 alone.
- The program's upgrade authority is an Ed25519 key. Whoever forges it can
  replace the program, so upgradeability has to be part of the threat model.
- No alternative instruction path may skip the post-quantum check.
- Consensus and validator signatures are outside an application's control.

SolQrypt must never describe such a design as making Solana, a wallet or a
transaction quantum-safe.

## 2. Program architecture (proposed, not built)

```text
client (off-chain)                     quantum-verifier program (on-chain)
  generate PQ key                        key account: algorithm, public key, policy
  sign a domain-separated message  ──▶   buffer account: signature uploaded in parts
  submit, possibly over several txs      state account: verification progress, nonce
```

The signed message must bind at least: cluster, program ID, key account, the
exact action and its accounts, a nonce, and an expiry. Without this, signatures
can be replayed. Staged flows must also handle front-running, partial or
abandoned uploads, mutation between steps, and rent recovery.

## 3. Transaction size limitations

| Format        | Maximum size | Note                               |
| ------------- | ------------ | ---------------------------------- |
| Legacy and v0 | 1,232 bytes  | Unchanged                          |
| v1            | 4,096 bytes  | Active on mainnet since 2026-09-15 |

| Object                  | Bytes | Legacy / v0 | v1                          |
| ----------------------- | ----- | ----------- | --------------------------- |
| ML-DSA-65 signature     | 3309  | Too large   | 787 bytes left for the rest |
| ML-DSA-65 signature+key | 5261  | Too large   | Too large                   |
| SLH-DSA-128s signature  | 7856  | Too large   | Too large                   |

Consequences: ML-DSA-65 public keys should live in accounts. Whether a complete
v1 transaction carrying the signature fits must be measured with real
serialization. SLH-DSA signatures need at least two transactions.

v1 is opt-in. Senders must set the compute unit limit and loaded accounts data
size explicitly (ComputeBudget instructions are ignored), readers must pass
`maxSupportedTransactionVersion: 1`, and SDK and wallet support has to be checked.

## 4. On-chain verification challenges

- Lattice and hash-based verification are heavy for SBF. This analysis assumes
  that no native precompile or syscall verifies these schemes, so a program must
  do the work itself.
- Stack frames are 4 KiB. The heap is 32 KiB by default and 256 KiB at most.
  ML-DSA works on large polynomial vectors and matrices, so memory layout matters.
- Standards-compliant libraries written for hosts may not compile or fit on SBF.
- Splitting verification across transactions adds state and attack surface.

## 5. Compute units

The limit is 1,400,000 CU per transaction; the default is 200,000 per instruction.

A third-party reference, [blueshift-gg/solana-ml-dsa](https://github.com/blueshift-gg/solana-ml-dsa),
reports these figures for **ML-DSA-44** with SHAKE. It states it is not
independently audited, and SolQrypt has not reproduced the figures.

| Operation                  | Reported CU |
| -------------------------- | ----------- |
| Prepare a key              | 1,089,630   |
| Verify with a prepared key | 261,344     |
| Verify with a compact key  | 1,330,684   |

The prepared key is 20,544 bytes. ML-DSA-65 uses a 6×5 matrix against 4×4 for
ML-DSA-44, so it should be expected to cost more; it has **not been measured**.
SLH-DSA on-chain cost has not been measured either.

## 6. Account storage

- One account holds at most 10 MiB. Growth through a CPI is limited to 10 KiB
  per instruction, so large accounts need a deliberate allocation strategy.
- Rent-exempt balance is `(128 + data_size) * lamports_per_byte`. The per-byte
  value is being reduced in stages (SIMD-0437), so query
  `getMinimumBalanceForRentExemption` instead of hard-coding it.
- Plan for: public key accounts, signature buffers, any prepared-key cache, and
  closing temporary accounts.

## 7. Ecosystem roadmap to track

Solana's [post-quantum announcement](https://solana.com/news/solana-is-going-post-quantum)
sets **targets**: a native recovery-key program and a Keccak permutation syscall
(SIMD-0579) in Q1 2027, and post-quantum consensus by the end of 2027. The
recovery-key schemes it lists are Falcon-512, ML-DSA-44 and SLH-DSA-128s. It does
not list ML-DSA-65. This affects what SolQrypt should build and when.

## 8. Rules for future work

Local validator first, then devnet. No mainnet deployment without an independent
audit and explicit approval.

## Sources

- [Larger transaction sizes](https://solana.com/upgrades/larger-transaction-sizes)
- [Runtime constants](https://solana.com/docs/core/constants-reference)
- [Compute budget](https://solana.com/docs/core/fees/compute-budget)
- [Rent reduction](https://solana.com/upgrades/reduced-rent)
- [Solana is going post-quantum](https://solana.com/news/solana-is-going-post-quantum)
- [solana-ml-dsa](https://github.com/blueshift-gg/solana-ml-dsa)
