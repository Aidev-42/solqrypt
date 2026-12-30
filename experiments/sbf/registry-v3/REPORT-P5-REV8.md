# M5.6 P5 Phase 0 revision 8 — D5 replay timing correction (report)

Baseline: P5 Phase 0 revision 7 (`M5.6-P1-P2-P3-P4-P5-phase0-rev7.patch`, SHA-256
`1563d62f206bb9fc8957fc7363171a6a554a28322c649bc3519a28414d264b3d`). The maintainer's
independent validation of revision 7 on Ubuntu 24.04 WSL2 failed Gate 12. Native acceptance
passed 7 of 8 gates: D5 replay fragment 4/4 was refused with `EXPIRED` (104) and the landed
replay with `STAGE_INCOMPLETE` (105) instead of `NONCE_MISMATCH` (103); the counter stayed
unchanged. This revision corrects that finding (F-R7-01) in the acceptance tool only.

- **Scope freeze respected.** Unchanged: the cryptographic backends, the on-chain program and
  its protocol semantics (expiry enforcement included), the registry client
  (`sdk/registry/src/`), the broadcast guard, the evidence writer, the recovery semantics
  (`recover-signatures.ts`), `integration/raw.ts`, dependencies, manifests and lockfile, and P4
  behaviour (validation step `p5r8-scope-vs-rev7`).
- **Not done:** no Devnet or Mainnet contact, no deployment, funding, public-network
  transaction, commit, push, merge or publication.

**HOLD DEVNET; STOP for maintainer review.**

## 1. Phase A: reproduction and investigation

### Cause

D5 replays the third D4 authorization unchanged: same nonce, expiry slot and signature bytes. Its
four fragments are staged again before the replayed increment is tested. The program refuses a
fragment whose clock slot is past the signed expiry (`EXPIRED`), and checks the stage before the
nonce at the increment (`STAGE_INCOMPLETE` before `NONCE_MISMATCH`). A replay fragment that
expires therefore turns the intended nonce refusal into `STAGE_INCOMPLETE`.

Revision 7 prepared that authorization with the client's default validity: 300 slots from a
slot read at `finalized`. After the preparation, D4 sends four fragments and the increment, and
D5 four replay fragments. All nine wait for `finalized`, each about 32–33 slots on a local
validator. The last replay fragment therefore lands about 293 slots after the preparation slot,
so the margin is a few slots.

The cause is not tied to native cryptography, Node.js 26 or WSL2: the budget depends only on
how many slots a finalized transaction takes. The maintainer's run shows 33-slot steps (D4
increment 1162, replay fragments 1197, 1230, 1263, 1296), which use up the margin.

### Measurements (local validator, unmodified revision 7, native backend)

The expiry slot was decoded from the fragment instruction data (bytes 11..19) of the D4 and D5
transactions.

| Run                             | Prepared at | Expiry | Slots per tx | Replay fragment 4/4                         | D5                                                                  |
| ------------------------------- | ----------- | ------ | ------------ | ------------------------------------------- | ------------------------------------------------------------------- |
| Natural (no delay)              | 956         | 1256   | 32–33        | slot 1249, **margin 7**                     | PASS                                                                |
| 2 s added per `sendTransaction` | 1063        | 1363   | 37–38        | fragment 3/4 at slot 1364 → `EXPIRED` (104) | FAIL: replay `STAGE_INCOMPLETE` (105), 7/8 gates, counter unchanged |

The 2 s delay is applied by a test-only preload (`slow-send-preload.mjs`). It reproduces the
maintainer's failure pattern deterministically. D3, D4 and D6 still pass at 38 slots per
transaction. Revision 7 also kept sending fragment 4/4 after 3/4 had expired.

### Deterministic fixture

`test/devnet-revision8.test.ts` reproduces F-R7-01 without a validator. It uses the real
registry client, the in-memory ledger and the registry program model (same fragment expiry
check and increment check order as the program), and a clock where every landed transaction
costs 33 slots and the client's slot read lags the tip by 32. With the default 300-slot validity
and the revision 7 sequence, a replay fragment returns `EXPIRED` (104), the replay returns
`STAGE_INCOMPLETE` (105), and the counter is unchanged.

## 2. Phase B: correction (`acceptance-devnet.ts`, new `replay-scenario.ts`)

- **Validity of the replay authorization.** The third D4 authorization is prepared with
  `expirySlots: REPLAY_EXPIRY_SLOTS` (1,200), a supported client option within its 9,000-slot
  maximum. The expiry slot is part of the signed message and is set before the authorization is
  signed. D4 consumes this authorization (gate D4: confirmed, counter 3, sequence 4), and D5
  replays it unchanged. No expiry of any signed authorization is changed, and the unsigned
  staging header carries the signed expiry.
- **Slot budget before each fragment.** `stageReplay` reads the tip slot (`processed`). It
  requires `fragments left × slots per transaction + 20` slots before the expiry. The cost per
  transaction is the largest of the D4 gaps and the tip-to-tip cost measured during the staging,
  so a slow-down after D4 is seen before the next fragment. An insufficient budget stops the
  staging before sending, with an explicit diagnostic.
- **No retry; stop at the first failure.** A failed fragment stops the staging. The diagnostic
  gives the code, the program error, the slot and the expiry.
- **The stage must hold the consumed authorization.** After the staging, the stage account must
  hold `used` 3,309, the same nonce, the same expiry slot and byte-identical signature bytes.
  Otherwise the replay test is not valid. A test shows that restaging with an extended expiry in
  the unsigned header is detected.
- **Exact verdict (`d5Verdict`).** The gate requires:
  - client resubmission `consumed-externally`;
  - complete staging;
  - replay simulation exactly `NONCE_MISMATCH` with program error 103;
  - classical-only revocation `STAGE_INCOMPLETE` (105);
  - with `--allow-landed-failures`, the same codes on the landed transactions;
  - counter and identity sequence unchanged.

  `EXPIRED` and `STAGE_INCOMPLETE` never substitute for the nonce refusal. Revision 7 recorded
  `counterUnchanged` but did not gate on it; it is now required, together with the sequence.

- **No meaningless landed replay.** After an incomplete staging, the replay is not landed: it
  could only be refused with `STAGE_INCOMPLETE`. The classical-only revocation is still landed.
- **Diagnostics in the evidence (gate D5 detail):**
  - the authorization: nonce, preparation slot, expiry slot, validity, and the D4 step that
    consumed it;
  - each replay fragment: tip slot, remaining and required budget, landed slot, margin at
    landing, error;
  - the stage read-back;
  - the failure reasons.
- **Persistence unchanged.** Every replay fragment and the landed replay and revocation go
  through `sendRaw` with the guarded transports and `journalSent`. They are durably journaled
  before their first broadcast, and nothing is broadcast after a persistence failure. The three
  raw-send call sites of the tool are unchanged in number.

## 3. Tests and live runs

`test/devnet-revision8.test.ts`, 15 deterministic tests:

- the F-R7-01 reproduction;
- revision 8 at the same timing with the default validity: the staging stops before the doomed
  fragment, and the gate fails;
- revision 8 with the replay validity: consumed, replayed unchanged, exactly `NONCE_MISMATCH`
  (simulated and landed), counter and sequence unchanged, gate passes;
- slow finalization, 0 to 120 slots per transaction from the replay authorization on: passes;
- a slow-down from 33 to 400 slots after D4: the staging stops on the re-measured budget before
  any fragment expires, and the gate fails explicitly;
- expiry enforcement unchanged: a late fragment and an unconsumed authorization used after its
  expiry are both refused with `EXPIRED`;
- an extended expiry in the unsigned header is detected;
- budget and verdict units: `EXPIRED`, `STAGE_INCOMPLETE`, a wrong program error code, a
  missing code, a changed counter or sequence, incomplete staging, or a non-consumed client
  result all fail;
- static wiring of the acceptance tool.

Live runs on a local validator (validation steps `p5-rev7-failures` and
`p5r8-slow-finalization`):

- unmodified revision 7 with 2 s per send reproduces F-R7-01;
- revision 8 with 2 s per send passes 8/8 gates on the native and WASM backends, with a
  complete replay staging and an exact `NONCE_MISMATCH`;
- the full rehearsal covers the natural timing.

## 4. Limits and open items

The client's own flows (D3 activation, the first two D4 increments, D6) still use the client's
default 300-slot validity (client unchanged). They fit up to about 48 slots per finalized
transaction and fail closed beyond (`CRASH-SAFETY.md`, A10). Revision 8 has not been re-run on
WSL2 here. The maintainer's revision 7 evidence (native evidence SHA-256 `fa026404…`,
verification record `9540a375…`) was reported, not provided; its reported facts and hashes are
recorded in the delivery.
