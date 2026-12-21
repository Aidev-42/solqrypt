"""M5.5 end-to-end client demonstration (LiteSVM, synthetic identities). Experimental only.

Prints a deterministic transcript of the complete registry lifecycle:
  1. Alice enrolls an ML-DSA-65 key: identity and key PDAs, two key uploads, the
     authenticated precomputation, a proof of possession staged in four fragments, and
     activation by her classical owner signature plus the ML-DSA proof.
  2. A relayer increments Alice's counter three times with ML-DSA authorizations.
  3. Replays and classical-only replacement attempts are rejected.
  4. Bob starts an enrollment, retries a broken upload safely, cancels, and re-enrolls;
     the proof for the cancelled generation is rejected.
  5. Alice revokes her key with an ML-DSA authorization (no classical signature needed);
     every later use is rejected and she reclaims the rent of her key material. The
     identity remains as a REVOKED tombstone.

Every transaction is a legacy transaction of at most 1,232 bytes; every ML-DSA
verification stays within 1,400,000 CU. Nothing here is a real key or real funds.

Usage: python demo_registry.py SIGNER_BIN [reference|candidate]
"""
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import registry_client as rc  # noqa: E402

SBF = HERE.parents[2] / "target" / "local-sbf"


def line(outcome, note=""):
    status = "ok" if outcome.ok else f"rejected {outcome.code}"
    print(f"  {outcome.label:44s} {status:22s} {outcome.cu:>9,} CU {outcome.bytes:>5} B {note}".rstrip())
    return outcome


def expect(outcome, code):
    line(outcome)
    assert outcome.code == rc.E[code], (outcome.label, outcome.code, code)


def state(reg, party):
    s = reg.identity_state(party)
    counter = reg.data(rc.counter_pda(party.identity)[0])
    value = f", counter {struct.unpack_from('<Q', counter, 40)[0]}" if counter else ""
    detail = f" generation {s['generation']}, sequence {s['sequence']}" if "generation" in s else ""
    return f"[{s['state']}{detail}{value}]"


def main():
    signer = rc.Signer(sys.argv[1])
    config = sys.argv[2] if len(sys.argv) > 2 else "reference"
    reg = rc.Registry(SBF / f"registry-{config}.so", signer)
    alice, bob = rc.Party(signer, "demo-alice", 0), rc.Party(signer, "demo-bob", 0)
    print(f"SolQrypt M5.5 key registry demo ({config}). Synthetic identities; LiteSVM only.")
    print(f"Alice owner {alice.owner.pubkey()}  key digest {alice.digest.hex()[:16]}...")

    print("\n1. Enrollment with proof of possession")
    for outcome in reg.enroll(alice):
        line(outcome)
    print(f"  -> {state(reg, alice)}")
    line(reg.send("create counter", [reg.ix_create_counter(alice)], [reg.payer]))

    print("\n2. Recurring ML-DSA-authorized operations through a relayer")
    for _ in range(3):
        uploads, op = reg.authorize(alice, rc.MSG_COUNTER_INCREMENT, label="increment counter")
        line(op, f"(+4 uploads, {sum(u.cu for u in uploads):,} CU)")
    print(f"  -> {state(reg, alice)}")

    print("\n3. Replay and classical-only attempts")
    message, _, expiry = reg.message(alice, rc.MSG_COUNTER_INCREMENT, nonce=3)
    for upload in reg.stage_signature(alice, reg.relayer, reg.sign(alice, message), 3, expiry, "replay"):
        assert upload.ok
    expect(reg.send("replay of increment #3", [reg.ix_operation("increment", alice, reg.relayer, reg.relayer)],
                    [reg.relayer], verifying=True), "NonceMismatch")
    expect(reg.send("replace key (begin) with owner signature",
                    [reg.ix_begin(alice, key=rc.key_pda(alice.identity, 1)[0])], [reg.payer, alice.owner]),
           "InvalidState")
    expect(reg.send("cancel active key with owner signature", [reg.ix_owner_close("cancel", alice)], [alice.owner]),
           "InvalidState")
    expect(reg.send("revoke with owner signature only", [reg.ix_operation("revoke", alice, alice.owner, reg.payer)],
                    [alice.owner], verifying=True), "StageIncomplete")
    expect(reg.send("rotate key", [reg.ix("rotate", b"", [])], [reg.payer]), "Unsupported")
    print(f"  -> {state(reg, alice)}")

    print("\n4. Interrupted enrollment: safe retry, cancellation, re-enrollment")
    reg.fund(bob)
    line(reg.send("begin + create stage", [reg.ix_begin(bob), reg.ix_create_stage(bob)], [reg.payer, bob.owner]))
    expect(reg.send("upload key chunk 2 first", [reg.ix_upload_key(bob, rc.KEY_CHUNK, bob.pk[rc.KEY_CHUNK:])],
                    [bob.owner]), "InvalidUpload")
    line(reg.send("upload key 1/2", [reg.ix_upload_key(bob, 0, bob.pk[:rc.KEY_CHUNK])], [bob.owner]))
    line(reg.send("cancel (owner)", [reg.ix_owner_close("cancel", bob, with_precompute=False)], [bob.owner]))
    print(f"  -> {state(reg, bob)}")
    steps = reg.enroll(bob, activate=False)
    print(f"  re-enrollment: {len(steps)} transactions, {sum(o.cu for o in steps):,} CU -> {state(reg, bob)}")
    message, nonce, expiry = reg.message(bob, rc.MSG_ENROLLMENT_PROOF, generation=0)
    for upload in reg.stage_signature(bob, reg.payer, reg.sign(bob, message), nonce, expiry, "proof"):
        assert upload.ok
    expect(reg.send("activate with a generation-0 proof", [reg.ix_operation("activate", bob, bob.owner, reg.payer)],
                    [bob.owner], verifying=True), "InvalidSignature")
    message, nonce, expiry = reg.message(bob, rc.MSG_ENROLLMENT_PROOF)
    for upload in reg.stage_signature(bob, reg.payer, reg.sign(bob, message), nonce, expiry, "proof"):
        assert upload.ok
    line(reg.send("activate with a generation-1 proof", [reg.ix_operation("activate", bob, bob.owner, reg.payer)],
                  [bob.owner], verifying=True))
    print(f"  -> {state(reg, bob)}")

    print("\n5. Revocation (ML-DSA authorization) and terminal state")
    uploads, op = reg.authorize(alice, rc.MSG_REVOCATION, label="revoke")
    line(op, f"(+4 uploads, {sum(u.cu for u in uploads):,} CU)")
    print(f"  -> {state(reg, alice)}")
    message, nonce, expiry = reg.message(alice, rc.MSG_COUNTER_INCREMENT)
    expect(reg.send("upload after revocation", [reg.ix_fragment(alice, reg.relayer, 0, nonce, expiry,
                                                                reg.sign(alice, message))], [reg.relayer]),
           "InvalidState")
    expect(reg.send("increment after revocation", [reg.ix_operation("increment", alice, reg.relayer, reg.relayer)],
                    [reg.relayer], verifying=True), "InvalidState")
    expect(reg.send("re-enroll after revocation", [reg.ix_begin(alice, key=rc.key_pda(alice.identity, 1)[0])],
                    [reg.payer, alice.owner]), "InvalidState")
    before = reg.lamports(alice.owner.pubkey())
    line(reg.send("close revoked key material", [reg.ix_owner_close("close_revoked", alice)], [alice.owner]))
    print(f"  reclaimed {reg.lamports(alice.owner.pubkey()) - before + 5000:,} lamports (before the 5,000 fee); "
          f"identity kept: {state(reg, alice)}")
    largest = max(o.bytes for o in reg.log)
    heaviest = max(o.cu for o in reg.log)
    print(f"\n{len(reg.log)} transactions; largest {largest} bytes (limit 1,232); highest {heaviest:,} CU "
          f"(limit 1,400,000).")
    signer.close()


if __name__ == "__main__":
    main()
