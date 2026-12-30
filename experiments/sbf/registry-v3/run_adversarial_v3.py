"""M5.6 P2 harness: full adversarial validation of the sBPF v3 registry (LiteSVM).

Experimental and local only: synthetic identities, no network, no funds, no deployment.
Every transaction is a legacy transaction asserted to be at most 1,232 bytes; precomputation
and verification transactions request 1,400,000 CU and are asserted to stay within it.

Groups (every case has an exact expected outcome; the run fails if any case differs):
  suite         the 127 cases of the M5.5 adversarial suite (../registry/run_registry.py,
                Suite, unchanged), against registry-v3-localnet.so and registry-v3-altnet.so;
  replay        per identity (25): consumed stage resubmitted (StageIncomplete), previously
                accepted authorization uploaded again byte for byte (NonceMismatch: nonce
                replay), same signature under the current nonce (Custom 65);
  heap          heap boundary and scratch guard: bound probe at the default 32 KiB heap
                (access violation) and with a 64 KiB heap frame (no fault); guard build with
                every malformed-proof kind, a context-signed proof, valid operations and a
                64 KiB heap frame;
  account       structurally invalid account data (harness-injected) for the identity, key,
                precomputation, stage and counter accounts of an Increment, plus structurally
                valid mutations that bindings must catch; positive control at the end;
  input         malformed instruction data and account lists.

Harness-injected cases write account data directly with LiteSVM.set_account; they test
validation only and are never used for measurements.

Usage: python run_adversarial_v3.py SIGNER_BIN OUTPUT.json
"""
import hashlib
import json
import struct
import sys
from collections import Counter
from pathlib import Path

from solders.account import Account
from solders.compute_budget import request_heap_frame
from solders.instruction import AccountMeta, Instruction
from solders.pubkey import Pubkey

if not __debug__:
    raise RuntimeError("Run without Python optimization")

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "registry"))
sys.path.insert(0, str(HERE.parent / "profile"))
import registry_client as rc  # noqa: E402
import run_registry as m55  # noqa: E402
import run_registry_v3 as p1  # noqa: E402

E = rc.E
SYSTEM = Pubkey(bytes(32))


class Cases:
    def __init__(self):
        self.rows = []

    def add(self, group, name, outcome, expected, note=""):
        observed = outcome if isinstance(outcome, str) else outcome.code
        want = E.get(expected, expected)
        row = {"group": group, "case": name, "expected": want, "observed": observed, "pass": observed == want}
        if not isinstance(outcome, str):
            row["cu"] = outcome.cu
            row["bytes"] = outcome.bytes
            if not outcome.ok:
                hint = [line for line in outcome.logs if "failed" in line or "violation" in line.lower()]
                if hint:
                    row["log"] = hint[-1][:160]
        if note:
            row["note"] = note
        self.rows.append(row)
        return row["pass"]

    def check(self, group, name, condition, note=""):
        self.rows.append({"group": group, "case": name, "expected": True, "observed": bool(condition),
                          "pass": bool(condition), **({"note": note} if note else {})})


# ---------------------------------------------------------------------------------------
# suite: the 127 M5.5 cases
# ---------------------------------------------------------------------------------------
def suite(cases, signer):
    m55.binaries = lambda config: {"program": p1.BINARIES["localnet"], "altnet": p1.BINARIES["altnet"]}
    for row in m55.Suite("v3", signer).run():
        cases.rows.append({"group": "suite", **row})


# ---------------------------------------------------------------------------------------
# replay
# ---------------------------------------------------------------------------------------
def replay(cases, signer):
    for row in p1.replay_gates(signer, 25):
        i = row["identity"]
        cases.add("replay", f"identity {i}: consumed stage resubmitted", row["consumedStage"], "StageIncomplete")
        cases.add("replay", f"identity {i}: accepted authorization uploaded again", row["nonceReplay"],
                  "NonceMismatch", "actual nonce replay")
        cases.add("replay", f"identity {i}: accepted signature under the current nonce",
                  row["signatureUnderCurrentNonce"], "InvalidSignature")
        cases.check("replay", f"identity {i}: counter 1, sequence 2",
                    row["counterAfter"] == 1 and row["sequenceAfter"] == 2)


# ---------------------------------------------------------------------------------------
# heap
# ---------------------------------------------------------------------------------------
def staged_activation(reg, party, signature=None, network=rc.NETWORK_ID):
    message, nonce, expiry = reg.message(party, rc.MSG_ENROLLMENT_PROOF, network=network)
    signature = signature or reg.sign(party, message)
    for upload in reg.stage_signature(party, reg.payer, signature, nonce, expiry, "proof"):
        assert upload.ok, upload.code
    return message, reg.ix_operation("activate", party, party.owner, reg.payer)


def heap(cases, signer):
    # Bound probe, default heap: the read at HEAP_START + 32 KiB faults.
    reg = rc.Registry(p1.BINARIES["boundprobe"], signer)
    party = rc.Party(signer, "p2-heap-bound", 0)
    reg.enroll(party, activate=False)
    _, ix = staged_activation(reg, party)
    out = reg.send("bound probe, 32 KiB heap", [ix], [party.owner], verifying=True)
    faulted = any("Access violation in heap section at address 0x300008000" in line for line in out.logs)
    cases.add("heap", "bound probe reads HEAP_START + 32,768 with the default heap", out, "ProgramFailedToComplete",
              "access violation at 0x300008000")
    cases.check("heap", "fault address is exactly HEAP_START + 32,768", faulted)
    # With a 64 KiB heap frame the same read is inside the mapping and verification succeeds.
    out = reg.send("bound probe, 64 KiB heap", [request_heap_frame(64 * 1024), ix], [party.owner], verifying=True)
    cases.add("heap", "bound probe with a 64 KiB heap frame (read inside the mapping)", out, "OK",
              "the fault follows the mapped heap size")

    # Guard build: every malformed-proof kind, a context-signed proof, then valid operations.
    reg = rc.Registry(p1.BINARIES["guard"], signer)
    party = rc.Party(signer, "p2-heap-guard", 0)
    other = rc.Party(signer, "p2-heap-guard-other", 0)
    reg.enroll(party, activate=False)
    message, nonce, expiry = reg.message(party, rc.MSG_ENROLLMENT_PROOF)
    valid = reg.sign(party, message)
    activate = reg.ix_operation("activate", party, party.owner, reg.payer)
    for kind in m55.MUTATIONS:
        staged_expiry, sig = expiry, valid
        if kind == "wrong_signer_key":
            sig = signer.sign(other.label, other.index, message)
        elif kind == "wrong_expiry":
            staged_expiry = expiry + 1
        else:
            sig = m55.malformed(valid, kind)
            if sig is None:
                continue
        for upload in reg.stage_signature(party, reg.payer, sig, nonce, staged_expiry, "proof"):
            assert upload.ok
        out = reg.send(f"guard build: {kind}", [activate], [party.owner], verifying=True)
        cases.add("heap", f"guard build rejects malformed proof {kind} (guard intact)", out, "InvalidSignature")
    sig = reg.sign(party, message, b"SolQrypt/context")
    for upload in reg.stage_signature(party, reg.payer, sig, nonce, expiry, "proof"):
        assert upload.ok
    cases.add("heap", "guard build rejects a context-signed proof (guard intact)",
              reg.send("guard: context", [activate], [party.owner], verifying=True), "InvalidSignature")
    for upload in reg.stage_signature(party, reg.payer, valid, nonce, expiry, "proof"):
        assert upload.ok
    cases.add("heap", "guard build activates with a 64 KiB heap frame (guard intact, scratch zeroized)",
              reg.send("guard: activate", [request_heap_frame(64 * 1024), activate], [party.owner], verifying=True),
              "OK")
    assert reg.send("counter", [reg.ix_create_counter(party)], [reg.payer]).ok
    for n in range(3):
        _, op = reg.authorize(party, rc.MSG_COUNTER_INCREMENT)
        cases.add("heap", f"guard build increment {n + 1} (guard intact, scratch zeroized)", op, "OK")
    _, op = reg.authorize(party, rc.MSG_REVOCATION)
    cases.add("heap", "guard build revocation (guard intact, scratch zeroized)", op, "OK")


# ---------------------------------------------------------------------------------------
# account validation
# ---------------------------------------------------------------------------------------
def inject(reg, address, data=None, owner=None):
    account = reg.vm.get_account(address)
    reg.vm.set_account(address, Account(account.lamports, bytes(account.data) if data is None else bytes(data),
                                        owner or account.owner, account.executable, account.rent_epoch))


def flip(data, offset, value=None):
    d = bytearray(data)
    d[offset] = (d[offset] ^ 0x01) if value is None else value
    return d


def account_validation(cases, signer):
    reg = rc.Registry(p1.BINARIES["localnet"], signer)
    party = rc.Party(signer, "p2-accounts", 0)
    reg.enroll(party)
    assert reg.send("counter", [reg.ix_create_counter(party)], [reg.payer]).ok
    assert reg.send("stage", [reg.ix_create_stage(party, reg.relayer)], [reg.relayer]).ok
    message, nonce, expiry = reg.message(party, rc.MSG_COUNTER_INCREMENT)
    for upload in reg.stage_signature(party, reg.relayer, reg.sign(party, message), nonce, expiry, "increment"):
        assert upload.ok
    ix = reg.ix_operation("increment", party, reg.relayer, reg.relayer)  # built before any mutation
    addresses = {"identity": party.identity, "key": reg.key_account(party), "precompute": reg.precompute_account(party),
                 "stage": rc.stage_pda(party.identity, reg.relayer.pubkey())[0],
                 "counter": rc.counter_pda(party.identity)[0]}
    original = {name: bytes(reg.data(addr)) for name, addr in addresses.items()}
    owners = {name: reg.vm.get_account(addr).owner for name, addr in addresses.items()}

    def u64(value):
        return struct.pack("<Q", value)

    def put(data, offset, raw):
        d = bytearray(data)
        d[offset:offset + len(raw)] = raw
        return d

    I, K, P, S, C = (original[n] for n in ("identity", "key", "precompute", "stage", "counter"))
    slot = reg.slot()
    mutations = [
        # identity: structurally invalid
        ("identity", "one byte longer", I + b"\0", None, "InvalidIdentity"),
        ("identity", "one byte shorter", I[:-1], None, "InvalidIdentity"),
        ("identity", "discriminator", flip(I, 0), None, "InvalidIdentity"),
        ("identity", "format version", flip(I, 8), None, "InvalidIdentity"),
        ("identity", "algorithm", flip(I, 10), None, "InvalidIdentity"),
        ("identity", "parameter set", flip(I, 11), None, "InvalidIdentity"),
        ("identity", "padding byte 14", flip(I, 14), None, "InvalidIdentity"),
        ("identity", "reserved byte", flip(I, 208), None, "InvalidIdentity"),
        ("identity", "state 0", flip(I, 12, 0), None, "InvalidIdentity"),
        ("identity", "state 6", flip(I, 12, 6), None, "InvalidIdentity"),
        ("identity", "program field", flip(I, 16), None, "InvalidIdentity"),
        ("identity", "owned by the System Program", None, SYSTEM, "InvalidIdentity"),
        # identity: structurally valid, caught by bindings
        ("identity", "owner field (PDA no longer matches)", flip(I, 48), None, "AddressMismatch"),
        ("identity", "stored bump", flip(I, 13, (I[13] - 1) % 256), None, "AddressMismatch"),
        ("identity", "state EMPTY", flip(I, 12, 1), None, "InvalidState"),
        ("identity", "key account field", flip(I, 96), None, "InvalidKeyAccount"),
        ("identity", "key digest field", flip(I, 128), None, "InvalidKeyAccount"),
        ("identity", "precomputation field", flip(I, 160), None, "PrecomputeMismatch"),
        ("identity", "sequence field (nonce no longer current)", put(I, 88, u64(nonce + 1)), None, "NonceMismatch"),
        ("identity", "generation field", put(I, 80, u64(1)), None, "InvalidKeyAccount"),
        # key account
        ("key", "one byte shorter", K[:-1], None, "InvalidKeyAccount"),
        ("key", "discriminator", flip(K, 0), None, "InvalidKeyAccount"),
        ("key", "format version", flip(K, 8), None, "InvalidKeyAccount"),
        ("key", "state 3", flip(K, 12, 3), None, "InvalidKeyAccount"),
        ("key", "state UPLOADING with a full key and digest", flip(K, 12, 1), None, "InvalidKeyAccount"),
        ("key", "received 1951 while sealed", put(K, 14, struct.pack("<H", 1951)), None, "InvalidKeyAccount"),
        ("key", "reserved byte", flip(K, 88), None, "InvalidKeyAccount"),
        ("key", "owned by the System Program", None, SYSTEM, "InvalidKeyAccount"),
        ("key", "identity field", flip(K, 16), None, "InvalidKeyAccount"),
        ("key", "generation field", put(K, 48, u64(1)), None, "InvalidKeyAccount"),
        ("key", "stored bump", flip(K, 13, (K[13] - 1) % 256), None, "AddressMismatch"),
        ("key", "digest field", flip(K, 56), None, "InvalidKeyAccount"),
        ("key", "public key byte (structurally valid; bound by the precomputation)", flip(K, 128 + 500), None,
         "PreKeyMismatch"),
        # counter
        ("counter", "one byte shorter", C[:-1], None, "InvalidCounter"),
        ("counter", "discriminator", flip(C, 0), None, "InvalidCounter"),
        ("counter", "reserved byte", flip(C, 57), None, "InvalidCounter"),
        ("counter", "owned by the System Program", None, SYSTEM, "InvalidCounter"),
        ("counter", "identity field", flip(C, 8), None, "InvalidCounter"),
        ("counter", "stored bump", flip(C, 56, (C[56] - 1) % 256), None, "AddressMismatch"),
        ("counter", "value 2^64 - 1 (overflow after verification; transaction reverted)", put(C, 40, u64(2**64 - 1)),
         None, "InvalidCounter"),
        # stage
        ("stage", "one byte shorter", S[:-1], None, "InvalidStage"),
        ("stage", "magic", flip(S, 0), None, "InvalidStage"),
        ("stage", "reserved byte", flip(S, 87), None, "InvalidStage"),
        ("stage", "used 3310", put(S, 84, struct.pack("<H", 3310)), None, "InvalidStage"),
        ("stage", "owned by the System Program", None, SYSTEM, "InvalidStage"),
        ("stage", "identity field", flip(S, 36), None, "InvalidStage"),
        ("stage", "payer field (PDA no longer matches)", flip(S, 4), None, "AddressMismatch"),
        ("stage", "stored bump", flip(S, 86, (S[86] - 1) % 256), None, "AddressMismatch"),
        ("stage", "used 3308", put(S, 84, struct.pack("<H", 3308)), None, "StageIncomplete"),
        ("stage", "nonce field", put(S, 68, u64(nonce + 1)), None, "NonceMismatch"),
        ("stage", "expiry in the past", put(S, 76, u64(slot - 1)), None, "Expired"),
        ("stage", "signature byte (structurally valid; ML-DSA rejects)", flip(S, 118 + 100), None, "InvalidSignature"),
        # precomputation
        ("precompute", "one byte shorter", P[:-1], None, "PreInvalidAccount"),
        ("precompute", "discriminator", flip(P, 0), None, "PreInvalidAccount"),
        ("precompute", "format version", flip(P, 8), None, "PreInvalidAccount"),
        ("precompute", "reserved byte", flip(P, 216), None, "PreInvalidAccount"),
        ("precompute", "state DERIVING with a commitment", flip(P, 12, 2), None, "PreInvalidAccount"),
        ("precompute", "cursor 36 while FINALIZED", put(P, 14, struct.pack("<H", 36)), None, "PreInvalidAccount"),
        ("precompute", "owned by the System Program", None, SYSTEM, "PreInvalidAccount"),
        ("precompute", "program field", flip(P, 16), None, "PreInvalidAccount"),
        ("precompute", "authority field", flip(P, 48), None, "PreInvalidAccount"),
        ("precompute", "key account field", flip(P, 80), None, "PreKeyMismatch"),
        ("precompute", "key digest field", flip(P, 112), None, "PreKeyMismatch"),
        ("precompute", "key copy byte", flip(P, 256 + 7), None, "PreKeyMismatch"),
        ("precompute", "stored bump", flip(P, 13, (P[13] - 1) % 256), None, "PreAddressMismatch"),
        ("precompute", "recipient field (committed)", flip(P, 144), None, "PreIntegrity"),
        ("precompute", "init slot (committed)", flip(P, 176), None, "PreIntegrity"),
        ("precompute", "commitment byte", flip(P, 184), None, "PreIntegrity"),
        ("precompute", "derived byte", flip(P, 2208 + 4000), None, "PreIntegrity"),
    ]
    for name, label, data, owner, expected in mutations:
        inject(reg, addresses[name], data, owner)
        out = reg.send(f"{name}: {label}", [ix], [reg.relayer], verifying=True)
        inject(reg, addresses[name], original[name], owners[name])
        cases.add("account", f"{name}: {label}", out, expected, "harness-injected")
        assert all(bytes(reg.data(a)) == original[n] and reg.vm.get_account(a).owner == owners[n]
                   for n, a in addresses.items()), "restore failed"
    counter = struct.unpack_from("<Q", reg.data(addresses["counter"]), 40)[0]
    cases.check("account", "counter unchanged by every rejected case", counter == 0)
    cases.add("account", "positive control: the unmodified accounts verify",
              reg.send("control", [ix], [reg.relayer], verifying=True), "OK")
    cases.check("account", "counter 1 after the positive control",
                struct.unpack_from("<Q", reg.data(addresses["counter"]), 40)[0] == 1)


# ---------------------------------------------------------------------------------------
# input: malformed instruction data and account lists
# ---------------------------------------------------------------------------------------
def malformed_input(cases, signer):
    reg = rc.Registry(p1.BINARIES["localnet"], signer)
    party = rc.Party(signer, "p2-input", 0)
    reg.enroll(party)
    assert reg.send("stage", [reg.ix_create_stage(party, reg.relayer)], [reg.relayer]).ok
    stage = rc.stage_pda(party.identity, reg.relayer.pubkey())[0]
    frag_accounts = [AccountMeta(reg.relayer.pubkey(), True, True), AccountMeta(stage, False, True),
                     AccountMeta(party.identity, False, False)]
    message, nonce, expiry = reg.message(party, rc.MSG_COUNTER_INCREMENT)
    sig = reg.sign(party, message)
    header = lambda flag, offset: struct.pack("<BHQQ", flag, offset, nonce, expiry)  # noqa: E731

    def raw(label, data, metas, signer_kp, expected, note=""):
        signers = signer_kp if isinstance(signer_kp, list) else [signer_kp]
        out = reg.send(label, [Instruction(rc.PROGRAM, bytes(data), metas)], signers)
        cases.add("input", label, out, expected, note)

    raw("empty data, no accounts", b"", [], reg.payer, "NotEnoughAccountKeys", "empty data is a fragment")
    raw("empty data with fragment accounts", b"", frag_accounts, reg.relayer, "InvalidUpload")
    raw("fragment header only (18 bytes)", header(0, 0)[:18], frag_accounts, reg.relayer, "InvalidUpload")
    raw("first fragment flagged last", header(1, 0) + sig[:943], frag_accounts, reg.relayer, "InvalidUpload")
    raw("first fragment with 944 payload bytes", header(0, 0) + sig[:943] + b"\0", frag_accounts, reg.relayer,
        "InvalidUpload")
    raw("first fragment with 942 payload bytes", header(0, 0) + sig[:942], frag_accounts, reg.relayer, "InvalidUpload")
    raw("fragment at offset 1", header(0, 1) + sig[:943], frag_accounts, reg.relayer, "InvalidUpload")
    raw("fragment flag value 2 (not a fragment, unknown tag)", bytes([2]) + header(0, 0)[1:] + sig[:943],
        frag_accounts, reg.relayer, "InvalidInstruction")
    for tag in (0x02, 0x10, 0x1f, 0x30, 0x7f, 0xff):
        raw(f"unknown tag 0x{tag:02x}", bytes([tag]), [], reg.payer, "InvalidInstruction")
    for tag in (0x20, 0x22, 0x23, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d):
        raw(f"tag 0x{tag:02x} with a trailing byte", bytes([tag, 0]), [], reg.payer, "InvalidInstruction")
    raw("UploadKey with a 1-byte payload", bytes([0x21, 0]), [], reg.payer, "InvalidInstruction")
    raw("Derive with 3 payload bytes", bytes([0x24, 0, 0, 1]), [], reg.payer, "InvalidInstruction")
    raw("Derive with 5 payload bytes", bytes([0x24, 0, 0, 1, 0, 0]), [], reg.payer, "InvalidInstruction")
    for tag, name in ((0x20, "Begin"), (0x2b, "Increment"), (0x2c, "Revoke"), (0x28, "Activate"), (0x29, "Cancel"),
                      (0x26, "CreateStage"), (0x2a, "CreateCounter"), (0x27, "CloseStage"), (0x22, "PrecomputeInit")):
        raw(f"{name} without accounts", bytes([tag]), [], reg.payer, "NotEnoughAccountKeys")
    begin = reg.ix_begin(party)
    raw("Begin with a sixth account", begin.data, list(begin.accounts) + [AccountMeta(reg.stranger.pubkey(), False,
                                                                                      False)],
        [reg.payer, party.owner], "NotEnoughAccountKeys", "exact arity required")
    # Derive ranges on a pending identity whose precomputation is DERIVING at cursor 7.
    pending = rc.Party(signer, "p2-input-derive", 0)
    reg.fund(pending)
    assert reg.send("begin", [reg.ix_begin(pending)], [reg.payer, pending.owner]).ok
    assert reg.send("k1", [reg.ix_upload_key(pending, 0, pending.pk[:976])], [pending.owner]).ok
    assert reg.send("k2", [reg.ix_upload_key(pending, 976, pending.pk[976:])], [pending.owner]).ok
    assert reg.send("T1", [reg.ix_pre_init(pending)] + [reg.ix_pre("pre_grow", pending)] * 3
                    + [reg.ix_pre("pre_derive", pending, struct.pack("<HH", 0, 7))], [reg.payer, pending.owner],
                    budget=True).ok
    for label, start, count in (("count 0", 7, 0), ("count 17 (above the maximum of 16)", 7, 17), ("start + count beyond 37", 30, 8),
                                ("start before the cursor", 6, 1), ("start after the cursor", 8, 1),
                                ("start 65535", 65535, 1)):
        out = reg.send(f"Derive {label}", [reg.ix_pre("pre_derive", pending, struct.pack("<HH", start, count))],
                       [pending.owner], budget=True)
        cases.add("input", f"Derive {label}", out, "PreTaskRange")
    out = reg.send("Finalize at cursor 7", [reg.ix_pre("pre_finalize", pending)], [pending.owner], budget=True)
    cases.add("input", "Finalize before every task is derived", out, "PreTransition")


def main():
    signer_bin, output = sys.argv[1:3]
    signer = rc.Signer(signer_bin)
    cases = Cases()
    suite(cases, signer)
    replay(cases, signer)
    heap(cases, signer)
    account_validation(cases, signer)
    malformed_input(cases, signer)
    signer.close()
    by_group = Counter(r["group"] for r in cases.rows)
    failed = [r for r in cases.rows if not r["pass"]]
    report = {
        "format": "solqrypt-m56-p2-adversarial/1",
        "vm": "LiteSVM() unmodified (litesvm via solders 0.29.0)",
        "binaries": {p.name: {"sha256": hashlib.sha256(p.read_bytes()).hexdigest(), "bytes": p.stat().st_size}
                     for p in p1.BINARIES.values()},
        "cases": len(cases.rows), "passed": len(cases.rows) - len(failed), "byGroup": dict(by_group),
        "failed": failed, "rows": cases.rows,
        "maxCu": max(r.get("cu", 0) for r in cases.rows),
        "maxBytes": max(r.get("bytes", 0) for r in cases.rows),
    }
    Path(output).write_text(json.dumps(report, indent=1) + "\n")
    print(json.dumps({k: report[k] for k in ("cases", "passed", "byGroup", "maxCu", "maxBytes")}))
    for r in failed:
        print("FAIL", r["group"], r["case"], "expected", r["expected"], "observed", r["observed"], r.get("log", ""))
    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
