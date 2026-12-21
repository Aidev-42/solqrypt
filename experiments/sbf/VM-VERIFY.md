# Optional local ML-DSA-65 experiment

Apply this patch to aaf9c4941fdfeb0fe7388429785ae5ec37129125.
Follow the setup in README.md, including the original staging build. From the
repository root, with PLATFORM_TOOLS set as documented, run on Linux x86-64

```bash
bash experiments/sbf/build.sh
bash experiments/sbf/build.sh --verify
node experiments/sbf/demo.mjs --vm-verify
```

The optional sBPF v1 binary links the verification API of mldsa-native v2.1.0,
compiled with MLD_CONFIG_REDUCE_RAM. The isolated C binding reads fixed-size
public inputs only. The runtime validates account relationships before the
program reconstructs the signed intent. The synthetic genesis identifier and
injected accounts restrict this to a lab demonstration. No key registration,
account initialization, ownership lifecycle or funds are supported.

The first run uses the staging-only binary. The optional runs add a separate
verification instruction (tag 2) after the fourth write. The ordinary
1,400,000 CU budget is exhausted and the counter remains zero. Diagnostic
runs override the local VM budget to 5,000,000 CU. On the tested inputs
verification used roughly 3.17 million CU. A valid signature advances the
counter once using the shared Rattle policy. A replay and a modified signature
must leave state unchanged. Outputs vary by input. This is not a deployable
configuration and does not establish support on any cluster. No Rattle
compiler or formal proof is part of this test.

## M5.3 paired local benchmark

Use the staging and verification builds above, then run

```bash
bash experiments/sbf/build.sh --candidate
node experiments/sbf/compare.mjs
```

The candidate uses sBPF v2 and the library's serial FIPS 202 option in
place of the reduced-RAM profile. The underlying ML-DSA-65 algorithm is
unchanged. Memory usage and support on a live cluster are unverified.
The script checks five fresh key pairs and uses identical signed inputs
for the two programs in each pair. A comparison runs 50 isolated LiteSVM
fixtures. Each program gets a valid signature, three negative cases (changed
signature, wrong key and different signed expiry) and an ordinary-budget
attempt per key pair. Valid diagnostic runs must also reject replays.

The build installs candidate.so separately only after passing these tests
and improving the median. A lower median does not mean the transaction fits.
Two experimental compiler profiles failed negative tests and are excluded.
Keep all builds local. No native Rattle proof has been run.

| Diagnostic sample | Reference CU | Candidate CU |
| ----------------- | -----------: | -----------: |
| 1                 |      3165978 |      2967520 |
| 2                 |      3166201 |      2967683 |
| 3                 |      3165958 |      2967517 |
| 4                 |      3166128 |      2967636 |
| 5                 |      3166115 |      2967654 |
| Median            |      3166115 |      2967636 |

This run saved 6.27 percent on the verification transaction. It still exceeded
the ordinary limit by 1567636 CU at the median. Ordinary-budget failures
left the counter unchanged. The four upload transactions are separate.

Optional offline build input: set SQ_ARCHIVES to an absolute directory
containing pin.crate and ml.tar.gz from the URLs in build.sh. The same
digest checks apply. No dependency archives or executables are bundled.
