# M5.6 P1: sBPF v3 port of the key registry

Why the port exists, what changed, and the memory-safety argument for the verification
scratch area (mandatory amendment 1 of the M5.6 Phase 0 review).

## 1. Why

SIMD-0500 makes sBPF v3 the only format a cluster accepts for program deployment, upgrade and
finalization. M5.5 builds sBPF v1 and v2 only. sBPF v3:

- links syscalls statically (Pinocchio 0.8.4 declares them dynamically; Pinocchio ≥ 0.10 is
  the documented minimum);
- removes dynamic stack frames: every function frame is limited to 4,096 bytes. The M5.4.1
  `sqk_verify` needs about 10.7 KB (`clang -mcpu=v3`: "estimated function frame size: 10688
  bytes");
- removes the v2 PQR instructions, so only one configuration exists (no v2 "candidate").

## 2. What changed

| File                            | Change                                                                                                                                                                                                                                        |
| ------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `program.rs`                    | the M5.5 program with: Pinocchio 0.10.2 imports and a `compat` module (safe code) that keeps the M5.5 call sites unchanged; per-build network identity; the scratch argument of `sqk_verify`; `set_lamports`, `resize`, `try_minimum_balance` |
| `precompute_v3.c`               | `precompute.c` with the five polynomial locals of `sqk_verify` moved to a caller-provided scratch struct; the verification body is textually identical (macros map the five names)                                                            |
| `build.sh`                      | sBPF v3 build of Pinocchio 0.10.2 and its six dependency crates (exact versions, SHA-256 checked), five outputs                                                                                                                               |
| unchanged, reused via `#[path]` | `../registry/registry_lifecycle.rs`, `../registry/registry_policy.rs`, `../precompute/lifecycle.rs`, `../../rattle/receiver.rs`                                                                                                               |

Instructions, accounts, PDAs, layouts, messages, error codes and the state machine are those of
M5.5. `program.rs` differs from `../registry/program.rs` in 214 changed lines (`diff | grep -c '^[<>]'`),
almost all in the module header, imports, the `compat` module, the scratch constants and the
`ffi::verify` call.

**Network identity.** `localnet` and the diagnostic builds use `01..01` (as M5.5, from
`registry_lifecycle::NETWORK_ID`); `devnet` (`--cfg sq_network_devnet`) uses the 32 bytes of the
Devnet genesis hash `EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG`
(`ce59db50…894c03ab`). There is no Mainnet identity. The constant is still a build-time value:
the program cannot read the genesis hash. The Devnet preflight must compare the complete
decoded 32-byte value with `solana genesis-hash -u devnet` before any deployment (one of
Solana's documentation pages shows a different value in an example response; the value used
here is the one RPC providers list for Devnet and must be confirmed by the owner).

## 3. Verification scratch area

### 3.1 Region

| Property        | Value                                                                                                                      |
| --------------- | -------------------------------------------------------------------------------------------------------------------------- |
| Location        | program heap, `MM_HEAP_START` = `0x3_0000_0000` (`pinocchio::entrypoint::HEAP_START_ADDRESS`), offset `SCRATCH_OFFSET` = 0 |
| Reserved length | `SCRATCH_LEN` = 16,384 bytes (`program.rs`); `SQK_VERIFY_SCRATCH_CAPACITY` = 16,384 (`precompute_v3.c`)                    |
| Used length     | `sizeof(struct sqk_verify_scratch)` = 9,216 bytes (9 polynomials of 1,024 bytes)                                           |
| Alignment       | 32 bytes (`_Alignof(mld_poly)`), the heap start is 4 GiB aligned                                                           |
| Heap available  | 32,768 bytes by default; a transaction can request more (up to 256 KiB), never less (`MIN_HEAP_FRAME_BYTES`)               |
| Layout          | `z` 0–5,119 (5 polynomials), `cp` 5,120, `w1` 6,144, `tmp` 7,168, `cur` 8,192–9,215; no padding                            |

### 3.2 Validity under the sBPF v3 runtime

- **Mapping.** `solana-sbpf` 0.32.0 defines `MM_HEAP_START = MM_REGION_SIZE * 3` for every sBPF
  version (v3 only moves read-only data to address 0). `solana-program-runtime` 4.5.1 maps
  `MemoryRegion::new(heap, MM_HEAP_START)` writable for each program invocation, with
  `heap_size` from the compute budget (default `MIN_HEAP_FRAME_BYTES` = 32 KiB).
- **Measured end of the region.** The `registry-v3-boundprobe.so` diagnostic build reads the
  byte at `HEAP_START + 32,768` inside `sqk_verify`. LiteSVM stops the program with "Access
  violation in heap section at address 0x300008000 of size 1": the heap is mapped up to and
  excluding 32 KiB, so the 16 KiB reservation is inside it.
- **Lifetime.** One region per invocation. Our program performs CPIs only to the System
  Program (a builtin); a callee program would get its own VM and heap. `sqk_verify` is not
  called across a CPI.

### 3.3 No overlap

- `pinocchio::no_allocator!()` installs a global allocator that refuses every allocation;
  the program has no other heap user. Pinocchio documents this exact pattern: with
  `no_allocator!`, "the 32kb memory region reserved for the heap remains unused" and may be
  reserved manually at fixed offsets.
- The C code (mldsa-native, freestanding) uses no allocator; its other buffers are stack
  locals or the account data passed in.
- The scratch is never referenced from Rust: the address is computed only to be passed to
  `sqk_verify` inside the existing `ffi::verify` unsafe block.
- Account data (input region `0x4_0000_0000`) and the stack (`0x2_0000_0000`) are separate
  regions, so `region`, `m`, `sig` and the scratch cannot overlap.

### 3.4 Checks

- **Compile time (C).** `_Static_assert` on every member offset, on the struct size (no
  padding), on `sizeof ≤ SQK_VERIFY_SCRATCH_CAPACITY` and on the 32-byte alignment.
- **Compile time (Rust).** `SCRATCH_OFFSET + SCRATCH_LEN ≤ 32 KiB` and 32-byte alignment of
  the start address.
- **Run time (C).** `sqk_verify` returns `SQK_BAD_ARGUMENT` before touching memory if the
  pointer is NULL, the length is below `sizeof(struct sqk_verify_scratch)` or the address is
  not 32-byte aligned. A mismatch between the two constants can only fail closed.

### 3.5 Initialization

No initial content is required: every scratch member is fully written before it is read
(`z` by `polyvecl_unpack_z`, `cp` by `poly_challenge`, `w1`, `cur` and `tmp` by loads from the
derived region or by `sig_unpack_hints`). The runtime zero-fills heaps on reuse
(`VmMemoryPool::put_heap`), but this is not relied on: the guard build and the host harness
fill the struct with `0x5a` before each call and results are unchanged. The M5.4.1 cleanup
sequence zeroizes all five members before return, on every path.

### 3.6 Evidence

| Test                                                             | Result                                                                                        |
| ---------------------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| `check_precompute_diff.py`                                       | identical outside the two marked scratch blocks; moved lines = struct members                 |
| Host ASan + UBSan, 225 + 225 distinct inputs (corpora A and C)   | v3 result = M5.4.1 result = fips204 verdict for every input; no sanitizer report              |
| Host exact-size scratch (9,216-byte allocation)                  | no out-of-bounds access; zeroized after every call                                            |
| Host 32 KiB guard (0x5a inside, 0xa5 after)                      | guard bytes untouched, struct zeroized, result unchanged                                      |
| Host rejected arguments (NULL, 1 byte short, misaligned by 1–31) | `SQK_BAD_ARGUMENT`, no write                                                                  |
| Host sanitizer negative control                                  | one write past an exact-size allocation is reported (heap-buffer-overflow)                    |
| `registry-v3-guard.so` in LiteSVM                                | enrollment, 3 increments and revocation succeed (guard intact, zeroized); tampered proof → 65 |
| `registry-v3-boundprobe.so` in LiteSVM                           | access violation at `0x300008000`                                                             |

Cryptographic acceptance rules, range checks and the integrity commitment are unchanged.
