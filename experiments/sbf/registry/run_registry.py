"""M5.5 key registry harness: enrollment workflow, recurring operations, malformed proofs,
adversarial lifecycle tests and regression checks (LiteSVM). Experimental and local only:
synthetic identities, no network, no funds, no deployment.

Acceptance measurements use an unmodified `LiteSVM()`. Every transaction is a legacy
transaction asserted to be at most 1,232 serialized bytes; every transaction that verifies
an ML-DSA signature or runs a precomputation step carries SetComputeUnitLimit(1,400,000)
and is asserted to stay within it. Uploads carry no compute-budget instruction. All
application accounts are created by the registry program itself through transactions; the
only accounts the harness writes directly are explicitly labelled `harness-injected`
negative tests (corruption and substitution checks) and are never used for measurements.

For each configuration (reference: sBPF v1; candidate: sBPF v2) it runs:
  A. N synthetic identities (default 25). For each: the complete enrollment workflow with
     per-transaction size and CU; eight malformed proofs of possession and one proof made
     with a non-empty ML-DSA context, each compared with the host verdict (fips204 0.5.1
     through m55-signer) before the valid activation; counter creation; three recurring
     increments through a relayer; replay; revocation; post-revocation checks; CloseRevoked.
  B. the adversarial suite: every case has an exact expected outcome.
  C. the alternate-network build (network id A5..A5): a 01..01 proof must be rejected.
Any disagreement in A or C stops the run; every case of B is recorded with its expected
and observed outcome.

Usage: python run_registry.py SIGNER_BIN OUTPUT.json [IDENTITIES]
"""
import hashlib
import json
import struct
import sys
from pathlib import Path

from solders.account import Account
from solders.pubkey import Pubkey
from solders.system_program import TransferParams, transfer

if not __debug__:
    raise RuntimeError("Run without Python optimization")

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SBF = ROOT / "target" / "local-sbf"
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "profile"))
import registry_client as rc  # noqa: E402
import run_profile as m540  # noqa: E402  (M5.4.0 constants for malformed signatures)

E = rc.E
FEE = 5000
MUTATIONS = ["tamper_ctilde", "tamper_z", "z_out_of_bound", "hint_count_over_omega", "hint_indices_unordered",
             "hint_nonzero_padding", "wrong_signer_key", "wrong_expiry"]


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def binaries(config):
    return {"program": SBF / f"registry-{config}.so", "altnet": SBF / f"registry-{config}-altnet.so"}


# ---------------------------------------------------------------------------------------
# Malformed proofs of possession (M5.4.0 mutation logic applied to registry signatures)
# ---------------------------------------------------------------------------------------
def malformed(sig: bytes, kind: str):
    """Return the mutated signature for byte-level mutations, or None if not applicable."""
    s = bytearray(sig)
    if kind == "tamper_ctilde":
        s[0] ^= 1
    elif kind == "tamper_z":
        s[48 + 1000] ^= 1
    elif kind == "z_out_of_bound":
        s[48] = 0
        s[49] = 0
        s[50] &= 0xF0
    elif kind == "hint_count_over_omega":
        s[m540.HINT_OFFSET + m540.OMEGA + m540.K - 1] = m540.OMEGA + 1
    elif kind == "hint_indices_unordered":
        previous = 0
        for end in m540.hint_counts(sig):
            if end - previous >= 2:
                a, b = m540.HINT_OFFSET + previous, m540.HINT_OFFSET + previous + 1
                s[a], s[b] = s[b], s[a]
                return bytes(s)
            previous = end
        return None
    elif kind == "hint_nonzero_padding":
        if m540.hint_counts(sig)[-1] >= m540.OMEGA:
            return None
        s[m540.HINT_OFFSET + m540.OMEGA - 1] = 1
    else:
        raise ValueError(kind)
    return bytes(s)


# ---------------------------------------------------------------------------------------
# A. Synthetic identities: workflow, malformed proofs, recurring operations
# ---------------------------------------------------------------------------------------
def must(outcome, expected="OK"):
    assert outcome.code == E[expected] if expected in E else outcome.code == expected, \
        (outcome.label, outcome.code, expected, outcome.logs[-4:])
    return outcome


def stage_and(reg, party, payer, signature, nonce, expiry, op_ix, signers, label, upload_label=None):
    uploads = reg.stage_signature(party, payer, signature, nonce, expiry, upload_label or label)
    for upload in uploads:
        must(upload)
    return uploads, reg.send(label, [op_ix], signers, verifying=True)


def identity_run(config, signer, count):
    reg = rc.Registry(binaries(config)["program"], signer)
    rows = []
    for index in range(count):
        party = rc.Party(signer, "bench", index)
        other = rc.Party(signer, "bench-other", index)
        steps = reg.enroll(party, activate=False)
        assert reg.identity_state(party)["state"] == "PENDING_PROOF"
        message, nonce, expiry = reg.message(party, rc.MSG_ENROLLMENT_PROOF)
        valid = reg.sign(party, message)
        assert signer.verify(party.pk, message, valid)
        activate = reg.ix_operation("activate", party, party.owner, reg.payer)
        negatives = []
        for kind in MUTATIONS:
            sig, staged_expiry = valid, expiry
            if kind == "wrong_signer_key":
                sig = signer.sign(other.label, other.index, message)
            elif kind == "wrong_expiry":
                staged_expiry = expiry + 1
            else:
                sig = malformed(valid, kind)
                if sig is None:
                    negatives.append({"kind": kind, "applicable": False})
                    continue
            program_message = message if kind != "wrong_expiry" else rc.encode_message(
                rc.MSG_ENROLLMENT_PROOF, rc.NETWORK_ID, bytes(rc.PROGRAM), bytes(party.owner.pubkey()), party.digest,
                reg.generation(party), nonce, staged_expiry)
            host = signer.verify(party.pk, program_message, sig)
            _, outcome = stage_and(reg, party, reg.payer, sig, nonce, staged_expiry, activate, [party.owner],
                                   f"malformed proof {kind}")
            assert host is False and not outcome.ok, (kind, host, outcome.code)
            negatives.append({"kind": kind, "applicable": True, "host": host, "onchain": outcome.code,
                              "cu": outcome.cu, "agree": host == outcome.ok})
        ctx_sig = reg.sign(party, message, b"SolQrypt/context")
        host_ctx = signer.verify(party.pk, message, ctx_sig)
        _, ctx_outcome = stage_and(reg, party, reg.payer, ctx_sig, nonce, expiry, activate, [party.owner],
                                   "context-signed proof")
        assert not host_ctx and ctx_outcome.code == E["InvalidSignature"]
        assert reg.identity_state(party)["state"] == "PENDING_PROOF", "failed proofs change nothing"
        uploads, outcome = stage_and(reg, party, reg.payer, valid, nonce, expiry, activate, [party.owner],
                                     "activate (proof of possession)", "proof")
        must(outcome)
        steps += uploads + [outcome]
        assert reg.identity_state(party)["state"] == "ACTIVE" and reg.sequence(party) == 1
        enrollment = [o.record() for o in steps]
        counter = must(reg.send("create counter", [reg.ix_create_counter(party)], [reg.payer]))
        stage_created = None
        increments = []
        for i in range(3):
            if not reg.data(rc.stage_pda(party.identity, reg.relayer.pubkey())[0]):
                stage_created = must(reg.send("create stage (relayer)", [reg.ix_create_stage(party, reg.relayer)],
                                              [reg.relayer]))
            uploads, op = reg.authorize(party, rc.MSG_COUNTER_INCREMENT, label="increment")
            must(op)
            value = struct.unpack_from("<Q", reg.data(rc.counter_pda(party.identity)[0]), 40)[0]
            assert value == i + 1 and reg.sequence(party) == i + 2
            increments.append({"uploads": [u.record() for u in uploads], "operation": op.record()})
        # Replay: restage the last increment signature (nonce 3) -> nonce mismatch.
        last_message, _, _ = reg.message(party, rc.MSG_COUNTER_INCREMENT, nonce=3,
                                         expiry=reg.slot() + 1000)
        replay_sig = reg.sign(party, last_message)
        for upload in reg.stage_signature(party, reg.relayer, replay_sig, 3, reg.slot() + 1000, "replay"):
            must(upload)
        replay = must(reg.send("replay increment", [reg.ix_operation("increment", party, reg.relayer, reg.relayer)],
                               [reg.relayer], verifying=True), "NonceMismatch")
        uploads, revoke = reg.authorize(party, rc.MSG_REVOCATION, label="revoke")
        must(revoke)
        state = reg.identity_state(party)
        assert state["state"] == "REVOKED" and state["sequence"] == 5
        post = []
        fresh, n, x = reg.message(party, rc.MSG_COUNTER_INCREMENT)
        sig = reg.sign(party, fresh)
        post.append(must(reg.send("post-revocation stage upload", [reg.ix_fragment(party, reg.relayer, 0, n, x, sig)],
                                  [reg.relayer]), "InvalidState").record())
        post.append(must(reg.send("post-revocation increment", [reg.ix_operation("increment", party, reg.relayer,
                                                                                 reg.relayer)],
                                  [reg.relayer], verifying=True), "InvalidState").record())
        post.append(must(reg.send("post-revocation begin", [reg.ix_begin(party, reg.payer,
                                                                         key=reg.key_account(party))],
                                  [reg.payer, party.owner]), "InvalidState").record())
        key_addr, pre_addr = reg.key_account(party), reg.precompute_account(party)
        reclaimable = reg.lamports(key_addr) + reg.lamports(pre_addr)
        owner_before = reg.lamports(party.owner.pubkey())
        closed = must(reg.send("close revoked", [reg.ix_owner_close("close_revoked", party)], [party.owner]))
        assert reg.lamports(party.owner.pubkey()) == owner_before + reclaimable - FEE
        assert not reg.data(key_addr) and not reg.data(pre_addr)
        assert reg.identity_state(party)["state"] == "REVOKED", "identity tombstone remains"
        post.append(must(reg.send("close revoked again", [reg.ix_owner_close("close_revoked", party)], [party.owner]),
                         "InvalidKeyAccount").record())
        rows.append({
            "identity": index, "owner": str(party.owner.pubkey()), "keyDigest": party.digest.hex(),
            "enrollment": enrollment,
            "enrollmentTotals": {"transactions": len(steps), "cu": sum(o.cu for o in steps),
                                 "bytes": sum(o.bytes for o in steps),
                                 "signatures": sum(o.signatures for o in steps),
                                 "baseFeeLamports": FEE * sum(o.signatures for o in steps)},
            "malformedProofs": negatives,
            "contextSigned": {"host": host_ctx, "onchain": ctx_outcome.code, "cu": ctx_outcome.cu},
            "counter": counter.record(), "relayerStage": stage_created.record() if stage_created else None,
            "increments": increments, "replay": replay.record(),
            "revocation": {"uploads": [u.record() for u in uploads], "operation": revoke.record()},
            "postRevocation": post, "closeRevoked": {**closed.record(), "reclaimedLamports": reclaimable},
        })
    return reg, rows


def rent(reg):
    sizes = {"identity": 256, "key": 2080, "precompute": 39136, "stage": 3427, "counter": 64}
    return {name: {"bytes": size, "rentExemptLamports": reg.vm.minimum_balance_for_rent_exemption(size)}
            for name, size in sizes.items()}


# ---------------------------------------------------------------------------------------
# B. Adversarial suite
# ---------------------------------------------------------------------------------------
class Suite:
    def __init__(self, config, signer):
        self.config, self.signer, self.cases = config, signer, []
        self.counter = 0

    def fresh(self, binary="program"):
        return rc.Registry(binaries(self.config)[binary], self.signer)

    def party(self, label="adv"):
        self.counter += 1
        return rc.Party(self.signer, label, self.counter)

    def case(self, name, outcome, expected, note=""):
        observed = outcome if isinstance(outcome, str) else outcome.code
        want = E.get(expected, expected)
        entry = {"case": name, "expected": want, "observed": observed, "pass": observed == want}
        if not isinstance(outcome, str):
            entry.update({"cu": outcome.cu, "bytes": outcome.bytes})
        if note:
            entry["note"] = note
        self.cases.append(entry)
        return entry["pass"]

    def check(self, name, condition, note=""):
        self.cases.append({"case": name, "expected": True, "observed": bool(condition), "pass": bool(condition),
                           **({"note": note} if note else {})})

    def proof(self, reg, party, payer=None, *, kind=rc.MSG_ENROLLMENT_PROOF, sign_kind=None, nonce=None,
              sign_nonce=None, expiry=None, sign_expiry=None, generation=None, network=rc.NETWORK_ID, digest=None,
              signer_party=None, raw=None, fragments=4):
        """Stage a signature and return (nonce, expiry). Every field can differ between the
        signed message and the staged header."""
        payer = payer or reg.payer
        nonce = reg.sequence(party) if nonce is None else nonce
        expiry = reg.slot() + 1000 if expiry is None else expiry
        message = rc.encode_message(sign_kind or kind, network, bytes(rc.PROGRAM), bytes(party.owner.pubkey()),
                                    digest or party.digest,
                                    reg.generation(party) if generation is None else generation,
                                    nonce if sign_nonce is None else sign_nonce,
                                    expiry if sign_expiry is None else sign_expiry)
        if raw is not None:
            message = raw(message)
        who = signer_party or party
        sig = self.signer.sign(who.label, who.index, message)
        if not reg.data(rc.stage_pda(party.identity, payer.pubkey())[0]):
            assert reg.send("create stage", [reg.ix_create_stage(party, payer)], [payer]).ok
        for i, offset in enumerate(range(0, rc.SIG_BYTES, rc.FRAGMENT)):
            if i >= fragments:
                break
            up = reg.send("fragment", [reg.ix_fragment(party, payer, offset, nonce, expiry, sig)], [payer])
            assert up.ok, up.code
        return sig, nonce, expiry

    def activate(self, reg, party, payer=None, signer=None, **kw):
        payer = payer or reg.payer
        signer = signer or party.owner
        return reg.send("activate", [reg.ix_operation("activate", party, signer, payer, **kw)], [signer],
                        verifying=True)

    def op(self, reg, tag, party, submitter=None, stage_payer=None, **kw):
        submitter = submitter or reg.relayer
        return reg.send(tag, [reg.ix_operation(tag, party, submitter, stage_payer or submitter, **kw)], [submitter],
                        verifying=True)

    def pending(self, reg, party, payer=None):
        reg.enroll(party, activate=False, payer=payer)
        return party

    def active(self, reg, party, counter=True):
        reg.enroll(party)
        if counter:
            assert reg.send("create counter", [reg.ix_create_counter(party)], [reg.payer]).ok
        return party

    def run(self):
        self.enrollment()
        self.key_upload()
        self.precomputation()
        self.proof_of_possession()
        self.message_binding()
        self.active_protection()
        self.counter_cases()
        self.staging()
        self.cancellation()
        self.revocation()
        self.aliasing()
        self.network()
        return self.cases

    # ---- enrollment and initialization ---------------------------------------------------
    def enrollment(self):
        reg = self.fresh()
        p = self.party()
        reg.fund(p)
        self.case("begin without owner signature", reg.send("x", [reg.ix_begin(p, owner_signs=False)], [reg.payer]),
                  "Unauthorized")
        fake = rc.Party(self.signer, "adv-fake", 0)
        fake.identity = p.identity
        fake.owner = reg.stranger
        self.case("begin: stranger claims another owner's identity PDA (absent)",
                  reg.send("x", [reg.ix_begin(fake, key=rc.key_pda(p.identity, 0)[0])], [reg.payer, reg.stranger]),
                  "AddressMismatch")
        self.case("begin: wrong key PDA (generation 1)",
                  reg.send("x", [reg.ix_begin(p, key=rc.key_pda(p.identity, 1)[0])], [reg.payer, p.owner]),
                  "AddressMismatch")
        # Prefunded identity and key PDAs (anyone can send lamports there).
        for address in (p.identity, rc.key_pda(p.identity, 0)[0]):
            assert reg.send("prefund", [transfer(TransferParams(from_pubkey=reg.stranger.pubkey(), to_pubkey=address,
                                                                lamports=1_000_000))], [reg.stranger]).ok
        self.case("begin with prefunded identity and key PDAs", reg.send("x", [reg.ix_begin(p)], [reg.payer, p.owner]),
                  "OK")
        self.case("begin: stranger as owner of an existing identity",
                  reg.send("x", [reg.ix_begin(fake, key=rc.key_pda(p.identity, 0)[0])], [reg.payer, reg.stranger]),
                  "Unauthorized")
        self.case("begin twice (ENROLLING)", reg.send("x", [reg.ix_begin(p, key=reg.key_account(p))],
                                                      [reg.payer, p.owner]), "InvalidState")
        self.case("begin twice with the next generation's key PDA",
                  reg.send("x", [reg.ix_begin(p, key=rc.key_pda(p.identity, 1)[0])], [reg.payer, p.owner]),
                  "InvalidState")
        q = self.party()
        reg.fund(q)
        self.case("self-paid enrollment (payer = owner)", reg.send("x", [reg.ix_begin(q, q.owner)], [q.owner]), "OK")
        self.case("unknown tag 0x30", reg.send("x", [rc.Instruction(rc.PROGRAM, bytes([0x30]), [])], [reg.payer]),
                  "InvalidInstruction")
        self.case("M5.x verify tag 0x02 is not accepted",
                  reg.send("x", [rc.Instruction(rc.PROGRAM, bytes([0x02]), [])], [reg.payer]), "InvalidInstruction")

    # ---- key upload -----------------------------------------------------------------------
    def key_upload(self):
        reg = self.fresh()
        p = self.party()
        q = self.party()
        for party in (p, q):
            reg.fund(party)
            assert reg.send("begin", [reg.ix_begin(party)], [reg.payer, party.owner]).ok
        K = rc.KEY_CHUNK
        self.case("key upload out of order (second chunk first)",
                  reg.send("x", [reg.ix_upload_key(p, K, p.pk[K:])], [p.owner]), "InvalidUpload")
        self.case("key upload short chunk (975 bytes)",
                  reg.send("x", [reg.ix_upload_key(p, 0, p.pk[:K - 1])], [p.owner]), "InvalidUpload")
        self.case("key upload oversized chunk (977 bytes)",
                  reg.send("x", [reg.ix_upload_key(p, 0, p.pk[:K + 1])], [p.owner]), "InvalidUpload")
        self.case("key upload by a stranger", reg.send("x", [reg.ix_upload_key(p, 0, p.pk[:K], owner=reg.stranger)],
                                                       [reg.stranger]), "Unauthorized")
        self.case("key upload into another identity's key account",
                  reg.send("x", [reg.ix_upload_key(p, 0, p.pk[:K], key=reg.key_account(q))], [p.owner]),
                  "InvalidKeyAccount")
        self.case("key upload chunk 1", reg.send("x", [reg.ix_upload_key(p, 0, p.pk[:K])], [p.owner]), "OK")
        self.case("key upload duplicate chunk 1", reg.send("x", [reg.ix_upload_key(p, 0, p.pk[:K])], [p.owner]),
                  "InvalidUpload")
        self.case("key upload chunk 2 seals", reg.send("x", [reg.ix_upload_key(p, K, p.pk[K:])], [p.owner]), "OK")
        self.check("sealed key digest equals SHA-256(domain || pk)",
                   reg.data(p.identity)[128:160] == p.digest and reg.data(reg.key_account(p))[56:88] == p.digest)
        self.case("key upload after seal", reg.send("x", [reg.ix_upload_key(p, 0, p.pk[:K])], [p.owner]),
                  "InvalidState")

    # ---- precomputation coupling ------------------------------------------------------------
    def precomputation(self):
        reg = self.fresh()
        p = self.party()
        reg.fund(p)
        assert reg.send("begin", [reg.ix_begin(p)], [reg.payer, p.owner]).ok
        self.case("precompute init before the key is sealed",
                  reg.send("x", [reg.ix_pre_init(p, precompute=rc.precompute_pda(p.identity, reg.key_account(p),
                                                                                 bytes(32))[0])],
                           [reg.payer, p.owner], budget=True), "InvalidState")
        assert reg.send("k1", [reg.ix_upload_key(p, 0, p.pk[:rc.KEY_CHUNK])], [p.owner]).ok
        assert reg.send("k2", [reg.ix_upload_key(p, rc.KEY_CHUNK, p.pk[rc.KEY_CHUNK:])], [p.owner]).ok
        assert reg.send("init", [reg.ix_pre_init(p)], [reg.payer, p.owner], budget=True).ok
        self.case("precompute init twice", reg.send("x", [reg.ix_pre_init(p)], [reg.payer, p.owner], budget=True),
                  "InvalidState")
        self.case("precompute grow by a stranger", reg.send("x", [reg.ix_pre("pre_grow", p, owner=reg.stranger)],
                                                            [reg.stranger], budget=True), "Unauthorized")
        for _ in range(3):
            assert reg.send("grow", [reg.ix_pre("pre_grow", p)], [p.owner], budget=True).ok
        assert reg.send("d", [reg.ix_pre("pre_derive", p, struct.pack("<HH", 0, 15))], [p.owner], budget=True).ok
        self.case("precompute derive out of order", reg.send("x", [reg.ix_pre("pre_derive", p,
                                                                              struct.pack("<HH", 16, 1))],
                                                             [p.owner], budget=True), "PreTaskRange")
        self.proof(reg, p)
        self.case("activate before precompute finalize", self.activate(reg, p), "PreTransition")
        assert reg.send("d", [reg.ix_pre("pre_derive", p, struct.pack("<HH", 15, 15))], [p.owner], budget=True).ok
        assert reg.send("d", [reg.ix_pre("pre_derive", p, struct.pack("<HH", 30, 7)), reg.ix_pre("pre_finalize", p)],
                        [p.owner], budget=True).ok
        q = self.party()
        reg.enroll(q, activate=False)
        self.case("activate with another identity's precomputation", self.activate(reg, p,
                                                                                   precompute=reg.precompute_account(q)),
                  "PrecomputeMismatch")
        self.case("activate with another identity's key account", self.activate(reg, p, key=reg.key_account(q)),
                  "InvalidKeyAccount")
        # Harness-injected corruption of one derived byte (integrity check only).
        address = reg.precompute_account(p)
        account = reg.vm.get_account(address)
        data = bytearray(account.data)
        data[4096] ^= 1
        reg.vm.set_account(address, Account(account.lamports, bytes(data), account.owner, False, account.rent_epoch))
        self.case("activate with corrupted precomputation (harness-injected)", self.activate(reg, p), "PreIntegrity",
                  "integrity commitment check; the account content was written by the harness")
        data[4096] ^= 1
        reg.vm.set_account(address, Account(account.lamports, bytes(data), account.owner, False, account.rent_epoch))
        self.case("activate after restoring the precomputation", self.activate(reg, p), "OK")

    # ---- proof of possession ------------------------------------------------------------------
    def proof_of_possession(self):
        reg = self.fresh()
        p = self.pending(reg, self.party())
        self.case("activate without a stage account (classical owner signature only)",
                  self.activate(reg, p, payer=reg.relayer), "InvalidStage", "the relayer has no stage")
        self.case("activate with an allocated but empty stage", self.activate(reg, p), "StageIncomplete")
        self.proof(reg, p, fragments=3)
        self.case("activate with 3 of 4 fragments", self.activate(reg, p), "StageIncomplete")
        self.proof(reg, p)
        self.case("activate submitted by a relayer (no owner signature)",
                  self.activate(reg, p, signer=reg.relayer), "Unauthorized")
        self.proof(reg, p, nonce=1)
        self.case("activate with staged nonce 1 (sequence 0)", self.activate(reg, p), "NonceMismatch")
        expiry = reg.slot() + 2
        self.proof(reg, p, expiry=expiry)
        reg.vm.warp_to_slot(expiry + 1)
        self.case("activate after expiry", self.activate(reg, p), "Expired")
        sig = reg.sign(p, reg.message(p, rc.MSG_ENROLLMENT_PROOF, expiry=reg.slot() - 1)[0])
        self.case("stage upload of an expired authorization",
                  reg.send("x", [reg.ix_fragment(p, reg.payer, 0, 0, reg.slot() - 1, sig)], [reg.payer]), "Expired")
        other = rc.Party(self.signer, "adv-other-key", 0)
        self.proof(reg, p, signer_party=other)
        self.case("activate with a proof signed by another ML-DSA key", self.activate(reg, p), "InvalidSignature")
        self.check("identity still PENDING_PROOF after every failed proof",
                   reg.identity_state(p)["state"] == "PENDING_PROOF" and reg.sequence(p) == 0)
        self.proof(reg, p, expiry=reg.slot() + 5)
        self.case("activate with a valid proof", self.activate(reg, p), "OK")
        self.case("activation replay (stage consumed)", self.activate(reg, p), "InvalidState")

    # ---- message binding: one field changed in the signed message -------------------------------
    def message_binding(self):
        reg = self.fresh()
        p = self.pending(reg, self.party())
        other_owner = bytes(reg.stranger.pubkey())
        variants = {
            "domain": dict(raw=lambda m: b"SolQrypX" + m[8:]),
            "message type (counter increment)": dict(sign_kind=rc.MSG_COUNTER_INCREMENT),
            "message type (revocation)": dict(sign_kind=rc.MSG_REVOCATION),
            "protocol version": dict(raw=lambda m: m[:9] + b"\x02" + m[10:]),
            "network identity (A5..A5)": dict(network=rc.ALT_NETWORK_ID),
            "program": dict(raw=lambda m: m[:42] + bytes([3]) * 32 + m[74:]),
            "owner": dict(raw=lambda m: m[:74] + other_owner + m[106:]),
            "key digest": dict(digest=bytes(32)),
            "generation": dict(generation=1),
            "nonce": dict(sign_nonce=1),
            "expiry": dict(sign_expiry=reg.slot() + 999),
        }
        for name, kw in variants.items():
            self.proof(reg, p, **kw)
            self.case(f"proof with a different signed {name}", self.activate(reg, p), "InvalidSignature")
        self.proof(reg, p)
        self.case("proof with every field bound correctly", self.activate(reg, p), "OK")

    # ---- an ACTIVE key cannot be replaced or revoked classically ----------------------------------
    def active_protection(self):
        reg = self.fresh()
        p = self.active(reg, self.party())
        next_key = rc.key_pda(p.identity, 0)[0]
        self.case("ACTIVE: begin (replacement) with owner signature", reg.send(
            "x", [reg.ix_begin(p, key=rc.key_pda(p.identity, 1)[0])], [reg.payer, p.owner]), "InvalidState")
        self.case("ACTIVE: begin reusing the current key PDA", reg.send(
            "x", [reg.ix_begin(p, key=next_key)], [reg.payer, p.owner]), "InvalidState")
        self.case("ACTIVE: key upload", reg.send("x", [reg.ix_upload_key(p, 0, p.pk[:rc.KEY_CHUNK])], [p.owner]),
                  "InvalidState")
        self.case("ACTIVE: precompute derive", reg.send("x", [reg.ix_pre("pre_derive", p, struct.pack("<HH", 0, 1))],
                                                        [p.owner], budget=True), "InvalidState")
        self.case("ACTIVE: cancel with owner signature", reg.send("x", [reg.ix_owner_close("cancel", p)], [p.owner]),
                  "InvalidState")
        self.case("ACTIVE: close-revoked with owner signature",
                  reg.send("x", [reg.ix_owner_close("close_revoked", p)], [p.owner]), "InvalidState")
        self.case("ACTIVE: revoke with an empty stage (classical signatures only)",
                  self.op(reg, "revoke", p, submitter=p.owner, stage_payer=reg.payer), "StageIncomplete")
        self.proof(reg, p, kind=rc.MSG_REVOCATION, sign_kind=rc.MSG_COUNTER_INCREMENT)
        self.case("ACTIVE: revoke with an increment signature", self.op(reg, "revoke", p, submitter=p.owner,
                                                                        stage_payer=reg.payer), "InvalidSignature")
        self.proof(reg, p, kind=rc.MSG_REVOCATION, sign_kind=rc.MSG_ENROLLMENT_PROOF)
        self.case("ACTIVE: activate again with a fresh enrollment proof", self.activate(reg, p), "InvalidState")
        for tag in ("rotate", "recover"):
            self.case(f"{tag} is unsupported", reg.send("x", [reg.ix(tag, b"", [])], [reg.payer]), "Unsupported")
        self.check("ACTIVE identity unchanged", reg.identity_state(p)["state"] == "ACTIVE" and reg.sequence(p) == 1)

    # ---- counter binding and replay --------------------------------------------------------------
    def counter_cases(self):
        reg = self.fresh()
        p = self.pending(reg, self.party())
        self.case("create counter before activation", reg.send("x", [reg.ix_create_counter(p)], [reg.payer]),
                  "InvalidState")
        self.proof(reg, p)
        assert self.activate(reg, p).ok
        self.case("create counter", reg.send("x", [reg.ix_create_counter(p)], [reg.payer]), "OK")
        self.case("create counter twice", reg.send("x", [reg.ix_create_counter(p)], [reg.payer]), "AddressMismatch")
        q = self.active(reg, self.party())
        value = lambda party: struct.unpack_from("<Q", reg.data(rc.counter_pda(party.identity)[0]), 40)[0]  # noqa
        self.proof(reg, p, reg.relayer, kind=rc.MSG_COUNTER_INCREMENT)
        ix = reg.ix_operation("increment", p, reg.relayer, reg.relayer, counter=False)
        ix_other = rc.Instruction(rc.PROGRAM, ix.data, list(ix.accounts) + [
            rc.AccountMeta(rc.counter_pda(q.identity)[0], False, True)])
        self.case("increment with another identity's counter", reg.send("x", [ix_other], [reg.relayer],
                                                                        verifying=True), "InvalidCounter")
        self.case("increment without a counter account", reg.send("x", [ix], [reg.relayer], verifying=True),
                  "NotEnoughAccountKeys")
        sig, nonce, expiry = self.proof(reg, p, reg.relayer, kind=rc.MSG_COUNTER_INCREMENT)
        # A second relayer holds the same signed authorization.
        second = rc.test_keypair("relayer-2")
        reg.vm.airdrop(second.pubkey(), rc.AIRDROP)
        assert reg.send("cs", [reg.ix_create_stage(p, second)], [second]).ok
        for offset in range(0, rc.SIG_BYTES, rc.FRAGMENT):
            assert reg.send("f", [reg.ix_fragment(p, second, offset, nonce, expiry, sig)], [second]).ok
        self.case("increment (first relayer)", self.op(reg, "increment", p), "OK")
        self.case("same authorization from a second relayer", self.op(reg, "increment", p, submitter=second),
                  "NonceMismatch")
        self.case("resubmit with the consumed stage", self.op(reg, "increment", p), "StageIncomplete")
        for offset in range(0, rc.SIG_BYTES, rc.FRAGMENT):
            assert reg.send("f", [reg.ix_fragment(p, reg.relayer, offset, nonce, expiry, sig)], [reg.relayer]).ok
        self.case("replay: restaged used signature", self.op(reg, "increment", p), "NonceMismatch")
        self.proof(reg, p, reg.relayer, kind=rc.MSG_COUNTER_INCREMENT, sign_kind=rc.MSG_REVOCATION)
        self.case("increment with a revocation signature", self.op(reg, "increment", p), "InvalidSignature")
        self.check("counter incremented exactly once; other counter untouched",
                   value(p) == 1 and value(q) == 0 and reg.sequence(p) == 2)
        data = reg.data(rc.counter_pda(p.identity)[0])
        self.check("counter records the consumed nonce", struct.unpack_from("<Q", data, 48)[0] == 1)

    # ---- staging --------------------------------------------------------------------------------
    def staging(self):
        reg = self.fresh()
        p = self.active(reg, self.party())
        q = self.active(reg, self.party())
        sig, nonce, expiry = self.proof(reg, p, reg.relayer, kind=rc.MSG_COUNTER_INCREMENT, fragments=1)
        relayer_stage = rc.stage_pda(p.identity, reg.relayer.pubkey())[0]
        self.case("stage write by a non-payer", reg.send("x", [reg.ix_fragment(p, reg.stranger, rc.FRAGMENT, nonce,
                                                                               expiry, sig, stage=relayer_stage)],
                                                         [reg.stranger]), "Unauthorized")
        self.case("duplicate fragment 1", reg.send("x", [reg.ix_fragment(p, reg.relayer, 0 + rc.FRAGMENT * 0 + 0,
                                                                         nonce, expiry, sig)], [reg.relayer]), "OK",
                  "offset 0 restarts the stage: a duplicate first fragment is an idempotent retry")
        self.case("fragment 3 before fragment 2", reg.send("x", [reg.ix_fragment(p, reg.relayer, 2 * rc.FRAGMENT, nonce,
                                                                                 expiry, sig)], [reg.relayer]),
                  "InvalidUpload")
        self.case("fragment 2", reg.send("x", [reg.ix_fragment(p, reg.relayer, rc.FRAGMENT, nonce, expiry, sig)],
                                         [reg.relayer]), "OK")
        self.case("duplicate fragment 2", reg.send("x", [reg.ix_fragment(p, reg.relayer, rc.FRAGMENT, nonce, expiry,
                                                                         sig)], [reg.relayer]), "InvalidUpload")
        self.case("fragment 3 with a different nonce", reg.send("x", [reg.ix_fragment(p, reg.relayer, 2 * rc.FRAGMENT,
                                                                                      nonce + 1, expiry, sig)],
                                                                [reg.relayer]), "InvalidUpload")
        self.case("fragment 3 with a different expiry", reg.send("x", [reg.ix_fragment(p, reg.relayer, 2 * rc.FRAGMENT,
                                                                                       nonce, expiry + 1, sig)],
                                                                 [reg.relayer]), "InvalidUpload")
        self.case("increment with a partial stage", self.op(reg, "increment", p), "StageIncomplete")
        # Safe retry: restart from offset 0 and complete.
        self.proof(reg, p, reg.relayer, kind=rc.MSG_COUNTER_INCREMENT)
        self.case("increment after restarting the stage", self.op(reg, "increment", p), "OK")
        # Substitution: p's stage used for q's operation.
        self.proof(reg, p, reg.relayer, kind=rc.MSG_COUNTER_INCREMENT)
        self.case("stage of another identity", self.op(reg, "increment", q, stage=relayer_stage), "InvalidStage")
        # Relayer withholds a valid authorization; the owner submits through its own payer.
        _, withheld_nonce, _ = self.proof(reg, p, reg.relayer, kind=rc.MSG_COUNTER_INCREMENT)
        self.proof(reg, p, reg.payer, kind=rc.MSG_COUNTER_INCREMENT, expiry=reg.slot() + 900)
        self.case("withheld relayer stage: owner submits through another payer",
                  self.op(reg, "increment", p, submitter=reg.payer), "OK")
        self.case("withheld relayer stage is now stale", self.op(reg, "increment", p), "NonceMismatch")
        # Harness-injected stage at a non-canonical address.
        fake = Pubkey(bytes([9]) * 32)
        account = reg.vm.get_account(relayer_stage)
        reg.vm.set_account(fake, Account(account.lamports, bytes(account.data), account.owner, False, 0))
        self.case("stage copied to a non-PDA address (harness-injected)", self.op(reg, "increment", p, stage=fake),
                  "AddressMismatch", "address check; the account content was written by the harness")
        before = reg.lamports(reg.relayer.pubkey())
        stage_lamports = reg.lamports(relayer_stage)
        self.case("close stage by a stranger", reg.send("x", [rc.Instruction(rc.PROGRAM, bytes([0x27]), [
            rc.AccountMeta(reg.stranger.pubkey(), True, True), rc.AccountMeta(relayer_stage, False, True)])],
            [reg.stranger]), "Unauthorized")
        self.case("close stage by its payer", reg.send("x", [reg.ix_close_stage(p, reg.relayer)], [reg.relayer]), "OK")
        self.check("stage rent returned to the payer",
                   reg.lamports(reg.relayer.pubkey()) == before + stage_lamports - FEE and not reg.data(relayer_stage))
        self.case("stage re-creation after closing", reg.send("x", [reg.ix_create_stage(p, reg.relayer)],
                                                              [reg.relayer]), "OK")
        self.check("identity sequence advanced only by successful operations", reg.sequence(p) == 3)

    # ---- cancellation -----------------------------------------------------------------------------
    def cancellation(self):
        reg = self.fresh()
        p = self.party()
        reg.fund(p)
        self.case("cancel before any enrollment", reg.send("x", [rc.Instruction(rc.PROGRAM, bytes([0x29]), [
            rc.AccountMeta(p.owner.pubkey(), True, True), rc.AccountMeta(p.identity, False, True),
            rc.AccountMeta(rc.key_pda(p.identity, 0)[0], False, True)])], [p.owner]), "InvalidIdentity")
        assert reg.send("begin", [reg.ix_begin(p)], [reg.payer, p.owner]).ok
        self.case("cancel by a stranger", reg.send("x", [reg.ix_owner_close("cancel", p, owner=reg.stranger,
                                                                            with_precompute=False)],
                                                   [reg.stranger]), "Unauthorized")
        key0 = reg.key_account(p)
        rent0 = reg.lamports(key0)
        owner_before = reg.lamports(p.owner.pubkey())
        self.case("cancel in ENROLLING", reg.send("x", [reg.ix_owner_close("cancel", p, with_precompute=False)],
                                                  [p.owner]), "OK")
        self.check("cancel: EMPTY, generation 1, sequence 0, key rent returned",
                   reg.identity_state(p)["state"] == "EMPTY" and reg.generation(p) == 1 and reg.sequence(p) == 0
                   and not reg.data(key0) and reg.lamports(p.owner.pubkey()) == owner_before + rent0 - FEE)
        self.case("cancel in EMPTY", reg.send("x", [rc.Instruction(rc.PROGRAM, bytes([0x29]), [
            rc.AccountMeta(p.owner.pubkey(), True, True), rc.AccountMeta(p.identity, False, True),
            rc.AccountMeta(key0, False, True)])], [p.owner]), "InvalidState")
        # Second attempt (generation 1) up to PENDING_PROOF with a precomputation; a proof made for it.
        reg.enroll(p, activate=False)
        stale_sig, _, stale_expiry = self.proof(reg, p)
        self.case("cancel without the existing precomputation account",
                  reg.send("x", [reg.ix_owner_close("cancel", p, with_precompute=False)], [p.owner]),
                  "PrecomputeMismatch")
        self.case("cancel in PENDING_PROOF", reg.send("x", [reg.ix_owner_close("cancel", p)], [p.owner]), "OK")
        self.check("cancel: generation 2, sequence unchanged", reg.generation(p) == 2 and reg.sequence(p) == 0)
        # Third attempt with the same key: the generation-1 proof must not activate it.
        reg.enroll(p, activate=False)
        for offset in range(0, rc.SIG_BYTES, rc.FRAGMENT):
            assert reg.send("f", [reg.ix_fragment(p, reg.payer, offset, 0, stale_expiry, stale_sig)], [reg.payer]).ok
        self.case("proof from a cancelled generation", self.activate(reg, p), "InvalidSignature")
        self.proof(reg, p)
        self.case("fresh proof for generation 2", self.activate(reg, p), "OK")
        # Re-enrollment with a different key after cancellation.
        r = self.party()
        reg.enroll(r, activate=False)
        assert reg.send("cancel", [reg.ix_owner_close("cancel", r)], [r.owner]).ok
        replacement = rc.Party(self.signer, "adv-replacement", 0)
        replacement.owner, replacement.identity = r.owner, r.identity
        reg.enroll(replacement)
        self.check("re-enrollment with a different key after cancellation",
                   reg.identity_state(r)["state"] == "ACTIVE" and reg.data(r.identity)[128:160] == replacement.digest)

    # ---- revocation -------------------------------------------------------------------------------
    def revocation(self):
        reg = self.fresh()
        p = self.active(reg, self.party())
        self.proof(reg, p, reg.relayer, kind=rc.MSG_REVOCATION)
        self.case("revoke by a relayer with a valid ML-DSA authorization", self.op(reg, "revoke", p), "OK")
        self.check("REVOKED, sequence 2, revoked slot recorded", reg.identity_state(p)["state"] == "REVOKED"
                   and reg.sequence(p) == 2 and struct.unpack_from("<Q", reg.data(p.identity), 200)[0] == reg.slot())
        sig, nonce, expiry = self.signer.sign(p.label, p.index, reg.message(p, rc.MSG_COUNTER_INCREMENT)[0]), 2, None
        self.case("REVOKED: stage upload", reg.send("x", [reg.ix_fragment(p, reg.relayer, 0, nonce, reg.slot() + 9,
                                                                          sig)], [reg.relayer]), "InvalidState")
        self.case("REVOKED: create stage", reg.send("x", [reg.ix_create_stage(p, reg.stranger)], [reg.stranger]),
                  "InvalidState")
        for tag in ("increment", "revoke"):
            self.case(f"REVOKED: {tag}", self.op(reg, tag, p), "InvalidState")
        self.case("REVOKED: activate", self.activate(reg, p, payer=reg.relayer), "InvalidState")
        self.case("REVOKED: begin", reg.send("x", [reg.ix_begin(p, key=rc.key_pda(p.identity, 1)[0])],
                                             [reg.payer, p.owner]), "InvalidState")
        self.case("REVOKED: cancel", reg.send("x", [reg.ix_owner_close("cancel", p)], [p.owner]), "InvalidState")
        self.case("REVOKED: precompute init", reg.send("x", [reg.ix_pre_init(p, precompute=rc.precompute_pda(
            p.identity, reg.key_account(p), bytes(32))[0])], [reg.payer, p.owner], budget=True), "InvalidState")
        self.case("REVOKED: create counter", reg.send("x", [reg.ix_create_counter(p, reg.stranger)], [reg.stranger]),
                  "InvalidState")
        self.case("close revoked by a stranger", reg.send("x", [reg.ix_owner_close("close_revoked", p,
                                                                                   owner=reg.stranger)],
                                                          [reg.stranger]), "Unauthorized")
        self.case("close revoked by the owner", reg.send("x", [reg.ix_owner_close("close_revoked", p)], [p.owner]),
                  "OK")
        self.case("REVOKED after close: begin with generation 0 key PDA",
                  reg.send("x", [reg.ix_begin(p, key=rc.key_pda(p.identity, 0)[0])], [reg.payer, p.owner]),
                  "InvalidState")
        self.check("identity tombstone kept (never closed, never reinitialized)",
                   len(reg.data(p.identity)) == 256 and reg.identity_state(p)["state"] == "REVOKED")
        self.case("close stage after revocation (rent recovery)", reg.send("x", [reg.ix_close_stage(p, reg.relayer)],
                                                                           [reg.relayer]), "OK")

    # ---- aliasing --------------------------------------------------------------------------------------
    def aliasing(self):
        reg = self.fresh()
        p = self.active(reg, self.party())
        self.case("operation with the identity as stage", self.op(reg, "increment", p, stage=p.identity),
                  "AccountAliasing")
        self.case("operation with the key as precomputation", self.op(reg, "increment", p,
                                                                      precompute=reg.key_account(p)),
                  "AccountAliasing")
        q = self.party()
        reg.fund(q)
        self.case("begin with key = identity", reg.send("x", [reg.ix_begin(q, key=q.identity)], [reg.payer, q.owner]),
                  "AccountAliasing")
        self.case("operation with the submitter as identity", reg.send("x", [rc.Instruction(rc.PROGRAM, bytes([0x2c]), [
            rc.AccountMeta(reg.relayer.pubkey(), True, True), rc.AccountMeta(reg.relayer.pubkey(), True, True),
            rc.AccountMeta(reg.key_account(p), False, False), rc.AccountMeta(reg.precompute_account(p), False, False),
            rc.AccountMeta(rc.stage_pda(p.identity, reg.relayer.pubkey())[0], False, True)])],
            [reg.relayer], verifying=True), "AccountAliasing")

    # ---- alternate network build ---------------------------------------------------------------------
    def network(self):
        reg = self.fresh("altnet")
        p = self.pending(reg, self.party())
        self.proof(reg, p)
        self.case("alternate-network build rejects a 01..01 proof", self.activate(reg, p), "InvalidSignature")
        self.proof(reg, p, network=rc.ALT_NETWORK_ID)
        self.case("alternate-network build accepts an A5..A5 proof", self.activate(reg, p), "OK")


def main():
    signer_bin, output = sys.argv[1:3]
    count = int(sys.argv[3]) if len(sys.argv) > 3 else 25
    signer = rc.Signer(signer_bin)
    report = {
        "format": "solqrypt-m55-results/1",
        "vm": "LiteSVM() unmodified (litesvm 0.15.2 via solders 0.29.0); SetComputeUnitLimit(1,400,000) on "
              "precomputation and ML-DSA verification transactions, none on uploads; every transaction <= 1,232 bytes",
        "limit": rc.LIMIT, "maxTransactionBytes": rc.MAX_TX_BYTES, "identities": count,
        "signer": {"file": Path(signer_bin).name, "sha256": sha256(Path(signer_bin).read_bytes())},
        "binaries": {}, "configs": {},
    }
    for config in ("reference", "candidate"):
        for name, path in binaries(config).items():
            raw = path.read_bytes()
            report["binaries"][f"{config}/{name}"] = {"file": path.name, "sha256": sha256(raw), "bytes": len(raw)}
        reg, rows = identity_run(config, signer, count)
        cases = Suite(config, signer).run()
        report["configs"][config] = {"identities": rows, "adversarial": cases, "rent": rent(reg)}
        failed = [c["case"] for c in cases if not c["pass"]]
        print(json.dumps({"config": config, "identities": len(rows), "adversarialCases": len(cases),
                          "failed": failed}), flush=True)
    signer.close()
    Path(output).write_text(json.dumps(report, indent=1) + "\n")


if __name__ == "__main__":
    main()
