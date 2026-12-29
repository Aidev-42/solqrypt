# Evidence persistence: crash-safety design and residual risks

Scope: the evidence files written by the Devnet tools through `evidence-io.ts`. These are the
acceptance evidence and its signature journal, the verification record, the deployment record
(including recovery) and the preflight record. The P4 integration scripts keep
`harness.writeEvidence` unchanged.

## Requirements

1. A signature reported as recorded stays recoverable after a process kill, an exception, a
   failed or partial write, or a full disk.
2. No later write can destroy content that was durable before it.
3. An existing output is never overwritten. Two tools reserving the same path cannot both
   succeed.
4. A failure that leaves no recoverable information behind releases every resource. A failure
   that may have recorded something deletes nothing.

## Designs evaluated

| Design                                                                  | Kill or failure during an update                                                                                                                                                        | Verdict                    |
| ----------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------- |
| Rewrite in place: truncate, then write (revision 3)                     | After the truncate, the file is empty or partial; the earlier signatures are lost (F-R3-01, reproduced by fault injection and by random kills). Short writes went undetected (F-R3-03). | rejected                   |
| Atomic snapshot only: temporary file, `fsync`, `rename`                 | The old or the new snapshot survives, never a mix. But every event rewrites the whole evidence, and a disk-full or rename failure blocks every later record.                            | used for the evidence file |
| Append-only journal only                                                | Earlier records are never rewritten, and only the record being written can be damaged. The journal alone is not the evidence format that verification, the report and the binding read. | used for signatures        |
| **Selected: append-only signature journal + atomic evidence snapshots** | Signatures are made durable first, in the journal; the snapshot is a complete, readable view, replaced atomically. Losing a snapshot update never loses a signature.                    | **selected**               |

## Selected design

### Reservation (`reserveEvidence`)

- `assertOutputAbsent` refuses the request if the evidence path or its journal path exists, or
  if the parent directory is missing, not a directory or not writable.
- The evidence file is created with `O_CREAT|O_EXCL` (`wx`). Of several processes reserving the
  same path, exactly one succeeds; the others are refused because the file exists (tested with
  8 concurrent processes). The file receives a placeholder (`reserved`, `incomplete`; never
  valid evidence), written in full and flushed with `fsync`.
- With `journal: true` (the acceptance tool), `<evidence>.journal` is created with
  `O_CREAT|O_EXCL|O_APPEND` (`ax`). A header record is written and flushed.
- The directory is flushed (`fsync` on the directory, POSIX only), so both names are durable
  before the tool reads the network.
- If initialization fails, every descriptor is closed and only the files this call created
  (same inode) are removed. Nothing is leaked and nothing blocks a new attempt (tested).

### Signature journal (`append`)

- Each record is one line, `\nJ1 <sha256-hex> <json>`. The JSON is on one line; the SHA-256
  covers the JSON text. The leading newline ends any torn record left by an earlier failure, so
  a damaged record never absorbs the next one.
- `append` writes the whole line, looping over short writes. It then calls `fsync`, and returns
  only after that. **A record is durable once `append` returns.**
- Records are never rewritten or truncated. A crash or failed write can damage at most the
  record being written.
- `readJournal` keeps every record whose checksum and JSON are valid, in file order, and
  reports the line numbers of damaged records it skipped. A record written after a damaged one
  is still recovered (tested: records 1–3 and 5 recovered around a half-written record 4).

### Evidence snapshot (`write`)

1. The complete new content goes to `<evidence>.tmp-<pid>-<n>-<16 random hex>`, a new file
   created with `wx` in the same directory (an unpredictable name; a name that exists is never
   touched, only skipped, up to 5 attempts). It is written in full and flushed with `fsync`.
2. The tool checks that the evidence path still names its own file. The reservation keeps a
   descriptor open on that file, so its inode cannot be reused. If another file was substituted,
   the update is refused (`ESTALE`) and that file is left untouched.
3. `rename(temporary, evidence)`. This is atomic on POSIX file systems: a reader or a crash sees
   the old or the new file, never a mix or nothing.
4. Right after the rename, the old descriptor is closed and the temporary file's descriptor
   becomes the reservation's descriptor of the current file (ownership moves before anything
   else can fail, F-R4-01).
5. The directory is flushed (`fsync`, POSIX only), which makes the rename durable. If this flush
   fails, the error is reported; the new snapshot is in place and still owned by the
   reservation; no descriptor leaks (tested).

If any step before the rename fails, the evidence file is untouched and the temporary file is
removed, but only the file this update created: it is identified through its still-open
descriptor (same inode, still linked at that path), so a file created by anyone else, even at
the chosen name, is never deleted (F-R4-02, tested). A temporary file left by a kill never
carries the evidence name, and recovery ignores it.

### Write loop (`writeFully`)

- The byte count returned by each `write` is honoured: the loop continues until every byte is
  written.
- `EINTR` and `EAGAIN` are retried, and so are zero-byte writes, up to 8 times in a row. After
  that, or on any other error (`ENOSPC`, `EIO`, …), the call fails with `EvidenceIoError` and
  the error code.
- A failed `fsync` is reported the same way and is never ignored.

Every write goes either to a new temporary file or to the end of the journal, so no failure can
damage previously durable content.

### Failure cleanup (`abandon`, `close`)

- `abandon()` removes the reserved files only if no `append` or `write` was ever attempted, and
  only if the paths still name the reservation's own files. In that case they hold nothing but
  the placeholder and the journal header.
- After any attempted update, even a failed one (for example a record written whose `fsync`
  then failed), `abandon()` only closes descriptors and keeps every file (F-R3-04, tested).
- `close()` releases the descriptors and changes no file.
- `writeEvidenceExclusive` (one-shot files) removes its file only if the write itself failed;
  complete content whose flush failed is kept and the failure reported.

### The acceptance tool

- **Broadcast guard (`broadcast-guard.ts`, F-R4-03).** Every RPC transport the tool uses (the
  registry client's, the Devnet-ELF view, the raw sends' `@solana/kit` RPC) is wrapped. Before
  the first broadcast of each signed transaction, its signature and recent blockhash, decoded
  from the wire bytes, are appended to the journal and flushed (`broadcast` record). If that
  fails, or if any persistence failure happened before, the broadcast is refused. After the
  first persistence failure every further request through the transports is refused before it
  reaches the network: no broadcast, no rebroadcast, no read. The client swallows send errors
  but treats other errors from its reads as final, so an operation in progress stops at its next
  request. **Zero transactions are broadcast after the first persistence failure** (tested with
  the real client on the in-memory ledger, and live on the local validator: rehearsal Part H).
  The registry client is unchanged.
- Every signature event is also appended afterwards: sent, confirmed and failed. The snapshot is
  replaced after each journal append.
  M6.2 also records the observed terminal event for a raw acceptance result (success or failure)
  at the requested finalized commitment. It uses the same event schema, transaction identity
  and known slot, within the receipt retention path's existing deduplication and persistence
  guard. An unknown outcome is not assigned a terminal event. Earlier journals remain readable
  and are not rewritten to add events that were not recorded at the time.
- If an append fails, the signature is also printed to standard error as
  `UNPERSISTED <event> <signature> <label>`. Signatures are public, so this is a safe last
  resort.
- **D5 replay (Rev8, F-R7-01).** The third D4 authorization is prepared with a validity of
  1,200 slots, signed, consumed by D4, then restaged unchanged (same nonce, expiry slot and
  signature bytes, checked on the stage account) within a slot budget checked before each
  fragment; the staging stops at the first failure or insufficient budget, without retrying.
  Only an exact `NONCE_MISMATCH` (103) with the counter and sequence unchanged passes; the
  replay is not landed after an incomplete staging. Persistence is unchanged: every fragment and
  the replay are journaled before their broadcast through the guarded transports.
- **Run-start record (Rev6, F-R5-02).** Right after the genesis check and before the client is
  created, the tool reads the `finalized` slot and appends `{event: 'run-start', finalizedSlot}`
  durably; a failure stops the run before any transaction. Every transaction of the run lands
  after this slot. Since revision 7 recovery prints it as a diagnostic only (F-R6-01).
- **Recovery (`recover-signatures.ts`, F-R4-04/05, Rev6 F-R5-01..04, Rev7 F-R6-01).** Evidence completeness
  and signature reconciliation are separate results (outcomes and exit codes: `README.md`, "If
  the acceptance is interrupted").
  - _Completeness_ needs a journal whose first record is a valid header for this evidence file
    (journal tag, basename, and the acceptance placeholder: tool, evidence format version 2,
    valid mode, valid program address; no other field), with every record passing
    its checksum and its schema (signature events: `event`, `label`, `signature`, optional `slot`
    and `blockhash`, all valid; `stopped`; one `run-start`; nothing else), no second header,
    no snapshot signature absent from the journal, and a snapshot (if readable) that agrees with
    the header on tool, mode and program. A missing snapshot alone is not a problem.
  - _Reconciliation_ covers every readable signature: journal, snapshot-only, and candidate
    signatures extracted from damaged or schema-invalid records (reported as unverified,
    never counted as evidence). States: `finalized-succeeded`, `finalized-failed` (resolved,
    only by a finalized status); `expired-inclusion-unknown`, `pending-not-finalized`,
    `not-found-may-still-land`, `unknown-no-blockhash`, `rpc-response-invalid` (unresolved).
  - _RPC answers_ are validated: the status array must have exactly one entry per requested
    signature, each `null` or an object with a valid `confirmationStatus` and an `err` field;
    blockhash validity must be a boolean. Anything else is `rpc-response-invalid` and is
    retried; an omitted entry is never read as `null`.
  - _Historical non-inclusion is never concluded._ Revision 6 concluded it from four indicators
    of one node (not found with history search, blockhash invalid at `finalized`, first
    available block at or before the run-start slot, another signature of the run indexed);
    F-R6-01 showed that a node with an incomplete transaction-status index satisfies all four
    for a transaction that landed. Since revision 7 such a signature is
    `expired-inclusion-unknown` (unresolved): it can no longer land, and whether it landed is
    unknown. The indicators are printed on a `history diagnostics` line and never change a
    state or the outcome. Nothing is re-signed or rebroadcast.
  - A journal without a valid header and no readable snapshot leaves the network unknown:
    signatures are listed, nothing is contacted, outcome `EVIDENCE_INCOMPLETE`. Neither file:
    `EVIDENCE_MISSING`, nothing contacted. A valid header-only journal: `EMPTY_RUN`.
- **Execution status (F-R4-05).** A finalized transaction without metadata has an unknown
  execution status and fails verification; a failed loader transaction counts for nothing in
  the deployment check; finalization is never taken as successful execution.

## Durability guarantees by platform

The table gives the design intent per platform and what this delivery actually exercised. Only
the first row is a validated execution environment for state-changing acceptance operations.

| Platform                                            | Journal record (`append` returned)                                   | Snapshot replacement                                                                     | Directory entries                                             | Validated here                                                                                                                        |
| --------------------------------------------------- | -------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- | ------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| Linux file system (ext4, xfs, btrfs)                | durable after a process kill, kernel panic or power loss (`fsync`)   | atomic `rename`; durable after the directory `fsync`                                     | `fsync` on the directory after creation and after each rename | Yes, on Linux: tests, fault injection, process kills, local-validator rehearsals. Power loss itself is not tested.                    |
| WSL2, its own Linux file system (`~`, not `/mnt/*`) | as above (the WSL2 virtual disk is ext4)                             | as above                                                                                 | as above                                                      | Not run in WSL2 itself (no WSL2 host here); same kernel interfaces as the Linux row. Flushes reach the host through its virtual disk. |
| Process kill only (any OS)                          | durable as soon as `write` returns (page cache survives the process) | atomic                                                                                   | n/a                                                           | On Linux only.                                                                                                                        |
| Native Windows (Node on NTFS)                       | intended durable (`fsync` = `FlushFileBuffers`)                      | `rename` = `MoveFileExW` with replace, retried for about 1 s if a handle is briefly open | no directory flush available: skipped                         | **No.** Code paths reviewed, never executed. **Not a validated durable execution environment.**                                       |
| WSL2 with files under `/mnt/c` (9P/DrvFs to NTFS)   | not guaranteed                                                       | not guaranteed to be atomic across a host crash                                          | not guaranteed                                                | **No.** **Not a validated durable execution environment**; evidence must not be stored there.                                         |

**Proposed operational rule (for maintainer approval):** state-changing acceptance and
deployment operations run only on Linux or inside WSL2 with the repository, the keys and every
evidence output on the WSL2 Linux file system. Native Windows and `/mnt/c` are not used for
state-changing operations or evidence storage. The tools do not enforce this rule; the runbook,
the checklist and `WINDOWS-WSL2.md` state it.

## Risk register (open: maintainer decision required)

Nothing below is classified as accepted. Each entry needs an explicit maintainer decision
before any Devnet operation. Categories: **B** release blocker; **A** risk requiring explicit
maintainer acceptance; **R** operational restriction (a rule the procedure must follow);
**D** non-blocking improvement deferred to a later milestone. Release blockers are proposed as
such by the delivery; the maintainer decides whether each one blocks.

### B. Release blockers (proposed)

- **B1. Supply-chain signature verification.** `npm audit signatures` is BLOCKED in the
  delivery environment (the sigstore TUF host is refused by its proxy). The maintainer's
  independent validation of revision 7 (Ubuntu 24.04 WSL2) reported PASS: 180 verified registry
  signatures, 94 verified attestations, 0 vulnerabilities. Dependencies, manifests and lockfile
  are unchanged in revision 8. Whether that result closes B1 is the maintainer's decision.
- **B2. Standard WASM build.** BLOCKED in the delivery environment; reported PASS by the
  maintainer's validation of revision 7. The WASM sources and build are unchanged in revision 8.
  Whether that result closes B2 is the maintainer's decision.

### A. Risks requiring explicit maintainer acceptance

- **A1. Historical outcome of expired, unresolved transactions.** Recovery never concludes that
  a transaction did not land (F-R6-01). After an interruption, a signature can stay
  `expired-inclusion-unknown` indefinitely; the procedure then stops at `UNRESOLVED` (or
  `EVIDENCE_INCOMPLETE`) for a maintainer decision. A finalized status from any source settles
  inclusion; nothing settles non-inclusion. Never re-sign or rebroadcast.
- **A2. Single-node, unverified RPC answers.** Recovery and verification trust one RPC node; a
  wrong or malicious node can report wrong finalized statuses. No cross-checking (out of scope:
  no multi-provider infrastructure).
- **A3. Completeness is relative to the journal.** "Evidence completeness: VERIFIED" means that
  the journal is intact, consistent and contains every snapshot signature. A transaction
  broadcast outside the guarded transports, or by another process with the same keys, would not
  appear. Mitigation: static and dynamic broadcast-path tests; disposable, single-use identities.
- **A4. Storage that does not honour flushes.** Disks or virtual disks with volatile write
  caches that ignore `fsync` can lose recent records on power loss. No software mitigation.
- **A5. Path substitution race.** The identity check happens just before the rename; a process
  with write access to the evidence directory could substitute the file in between. Durable
  content is never lost. Mitigation: a single-user evidence directory.
- **A6. Snapshot replaced, directory flush failed.** The new snapshot is in place and the error
  is reported (the run stops); on POSIX a power loss before the next successful directory flush
  may revert to the previous snapshot. The journal keeps every signature either way.
- **A7. Blockhash validity at `finalized`.** It only says whether a transaction could still be
  accepted; a node that is behind may answer wrongly in either direction. Used only to separate
  "may still land" from "can no longer land", never as evidence about history.
- **A8. Durable but never broadcast.** A `broadcast` record is durable before the broadcast; if
  the broadcast is refused or the process dies, the signature is recorded but never lands. It
  stays `not-found-may-still-land`, then `expired-inclusion-unknown` (A1).
- **A9. Validation environment.** Power loss and native Windows were not exercised. WSL2 was
  exercised only by the maintainer's validation of revision 7 (Gate 12 failed on F-R7-01);
  revision 8 is validated on Linux in the delivery environment, not re-run on WSL2 (see the
  platform table). `shellcheck` results are reported in the delivery.
- **A10. Slot budgets of the client's own authorizations.** The acceptance steps that use the
  client's flows (D3 activation, the first two D4 increments, D6 revocation) sign with the
  client's default validity of 300 slots from a `finalized` slot read (client unchanged). With
  finalized transactions costing about 33 slots on a local validator they fit with a wide
  margin; above about 48 slots per finalized transaction they fail closed (stale or expired
  authorization; the gate fails, nothing is retried). The D5 replay authorization has its own
  validity of 1,200 slots (F-R7-01) and is checked before every replay fragment.

### R. Operational restrictions

- **R1.** State-changing operations run only on Linux, or in WSL2 on its Linux file system
  (repository, keys, evidence). Not on native Windows; nothing under `/mnt/c` (see the platform
  table: neither is a validated durable environment).
- **R2.** Every evidence output and its `<out>.journal` stay together on the same Linux file
  system, in a single-user directory; the journal is kept with the evidence.
- **R3.** After any interruption, `recover-signatures.ts` runs before anything else; only
  `COMPLETE` (exit 0) or `EMPTY_RUN` (exit 4) lets the procedure continue. Any other outcome
  stops it for a maintainer decision.
- **R4.** Unresolved transactions are never re-signed or rebroadcast; a new attempt uses new
  disposable identities and a new `--out` name.
- **R5.** `<out>.tmp-*` files left by a kill are never evidence and may be deleted after review.
- **R6.** HOLD DEVNET until the maintainer approves; no Mainnet.

### D. Deferred improvements (non-blocking, later milestones)

- **D1.** Optional enforcement of R1 in the tools (refuse `/mnt/*` and native Windows for
  state-changing modes).
- **D2.** Independent confirmation of `expired-inclusion-unknown` signatures from a second
  provider or an archival index (not in scope: no multi-provider infrastructure in this
  milestone).
- **D3.** Executing the native Windows writer paths and a WSL2 rehearsal in CI.
- **D4.** Power-loss testing of the journal on representative storage.

Removed since revision 4 (no longer residual): the window in which a transaction was broadcast
before its signature was journaled, and the client operation continuing after a persistence
failure; both are closed by the broadcast guard.
