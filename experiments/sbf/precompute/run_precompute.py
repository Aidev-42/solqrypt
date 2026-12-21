"""M5.4.1 harness: registration, verification, differential and adversarial tests (LiteSVM).

Experimental and local only: synthetic accounts, no network, no funds, no deployment.

Acceptance measurements use an unmodified `LiteSVM()` (no extra runtime features).
Registration, lifecycle and Verify transactions request the standard 1,400,000 CU limit;
staging uploads carry no compute-budget instruction, as in experiments/sbf/run.py. Every
transaction sent is asserted to be at most 1,232 serialized bytes. The original programs
(verify.so, candidate.so) need more than that; they run with the 5,000,000 CU diagnostic
budget of experiments/sbf/profile/run_profile.py and are labelled diagnostic.

For each configuration (reference: sBPF v1; candidate: sBPF v2) it runs:
  A. the 25 M5.4.0 corpus keys: registration (per-transaction CU), independent check of
     every derived value (reference.py), then the 225 M5.4.0 inputs (staging + Verify),
     compared with the host verdict (fips204) and with both original programs;
  B. recurring verification: several signatures in sequence against one registration;
  C. 25 signatures made with a non-empty ML-DSA context (must be rejected);
  D. diagnostic flavours: integrity re-check disabled, and checks only (no ML-DSA);
  E. the adversarial account, lifecycle and protocol suite.
Any verdict disagreement or unexpected outcome stops the run, except in suite E, where
every case is recorded with its expected and observed outcome.

Usage: python run_precompute.py CORPUS.json EXTRA.json M540_VECTORS_BIN OUTPUT.json
"""
import hashlib
import json
import struct
import subprocess
import sys
from pathlib import Path

from solders.account import Account
from solders.compute_budget import set_compute_unit_limit
from solders.instruction import AccountMeta, Instruction
from solders.keypair import Keypair
from solders.litesvm import LiteSVM
from solders.pubkey import Pubkey
from solders.system_program import TransferParams, transfer
from solders.transaction import Transaction
from solders.transaction_metadata import FailedTransactionMetadata

if not __debug__:
    raise RuntimeError("Run without Python optimization")

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "profile"))
import reference  # noqa: E402
import run_profile as m540  # noqa: E402  (M5.4.0 inputs, host check, original workflow)

ROOT = HERE.parents[2]
SBF = ROOT / "target" / "local-sbf"
PROGRAM, KEY, COUNTER, STAGE = [Pubkey(bytes([i]) * 32) for i in range(2, 6)]
SYSTEM = Pubkey(bytes(32))
LIMIT = 1_400_000
MAX_TX_BYTES = 1_232  # legacy transaction size limit (serialized, signatures included)
KEY_BYTES, SIG_BYTES = 1952, 3309
ACCOUNT_LEN, ALLOC_STEP, OFF_DERIVED = 39_136, 10_240, 2_208
PDA_DOMAIN = b"SolQrypt/ML-DSA-65/precompute/v1"
KEY_DIGEST_DOMAIN = b"SolQrypt/ML-DSA-65/public-key/v1"
AIRDROP = 100_000_000_000

# Custom error codes (lifecycle.rs) and the signature error of stage.rs.
E = {
    "InvalidAccount": "Custom(80)", "KeyMismatch": "Custom(81)", "AddressMismatch": "Custom(82)",
    "IntegrityMismatch": "Custom(83)", "CoefficientRange": "Custom(84)", "Unauthorized": "Custom(85)",
    "InvalidTransition": "Custom(86)", "InvalidTaskRange": "Custom(87)", "AccountAliasing": "Custom(88)",
    "RecipientMismatch": "Custom(89)", "AccountNotEmpty": "Custom(90)", "InvalidKeyAccount": "Custom(91)",
    "InvalidSignature": "Custom(65)", "InvalidAccountData": "InvalidAccountData",
    "InvalidArgument": "InvalidArgument", "OK": "OK",
}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def key_digest(pk: bytes) -> bytes:
    return hashlib.sha256(KEY_DIGEST_DOMAIN + pk).digest()


def test_keypair(role: str) -> Keypair:
    """Deterministic fixture identity: seed = SHA-256 of a fixed label."""
    return Keypair.from_seed(hashlib.sha256(b"SolQrypt/M5.4.1/test-identity/" + role.encode()).digest())


class Outcome:
    """Result of one transaction: success flag, CU, per-instruction CU, normalized error."""

    def __init__(self, tx, result):
        failed = isinstance(result, FailedTransactionMetadata)
        meta = result.meta() if failed else result
        self.ok = not failed
        self.cu = meta.compute_units_consumed()
        self.logs = list(meta.logs())
        self.wire = len(bytes(tx))
        prefix = f"Program {PROGRAM} consumed "
        self.ix_cu = [int(line[len(prefix):].split()[0]) for line in self.logs if line.startswith(prefix)]
        if self.ok:
            self.code = "OK"
        else:
            text = str(result.err())
            if "Custom(" in text:
                self.code = "Custom(" + text.split("Custom(")[1].split(")")[0] + ")"
            elif "Fieldless(" in text:
                self.code = text.split("Fieldless(")[1].split(")")[0]
            else:
                self.code = text

    def record(self):
        return {"ok": self.ok, "code": self.code, "cu": self.cu, "instructionCu": self.ix_cu, "wireBytes": self.wire}


class Fixture:
    """One LiteSVM instance with the program at 02.., key 03.., counter 04.., stage 05.."""

    def __init__(self, binary: Path, slot: int = 100):
        self.vm = LiteSVM()
        self.vm.warp_to_slot(slot)
        self.vm.add_program_from_file(PROGRAM, str(binary))
        # Fixed test identities (fixtures only), so that PDA bumps and therefore CU are
        # reproducible across runs. Nothing here is a real key.
        self.payer, self.authority, self.stranger = test_keypair("payer"), test_keypair("authority"), \
            test_keypair("stranger")
        self.recipient = test_keypair("recipient").pubkey()
        for actor in (self.payer, self.authority, self.stranger):
            self.vm.airdrop(actor.pubkey(), AIRDROP)

    # --- accounts ---------------------------------------------------------------------
    def put(self, address, data, owner=PROGRAM, lamports=None):
        lamports = self.vm.minimum_balance_for_rent_exemption(len(data)) if lamports is None else lamports
        self.vm.set_account(address, Account(lamports, bytes(data), owner))

    def data(self, address) -> bytes:
        account = self.vm.get_account(address)
        return b"" if account is None else bytes(account.data)

    def lamports(self, address) -> int:
        account = self.vm.get_account(address)
        return 0 if account is None else account.lamports

    def set_key(self, pk: bytes):
        self.put(KEY, pk)

    def pda(self, pk: bytes, authority: Pubkey = None):
        authority = authority or self.authority.pubkey()
        return Pubkey.find_program_address([PDA_DOMAIN, bytes(authority), bytes(KEY), key_digest(pk)], PROGRAM)

    def set_stage(self, sig: bytes, nonce: int, expiry: int, used: int = SIG_BYTES):
        header = b"SQ01" + bytes(self.payer.pubkey()) + bytes(COUNTER) + bytes(KEY) + struct.pack("<QQ", nonce, expiry)
        body = sig[:used] + bytes(SIG_BYTES - used)
        self.put(STAGE, header + struct.pack("<H", used) + body)

    def set_counter(self, value: int):
        self.put(COUNTER, struct.pack("<Q", value))

    # --- transactions -----------------------------------------------------------------
    def send(self, instructions, signers=None, payer=None, *, budget=True):
        """Send one legacy transaction. Registration, Verify and lifecycle transactions carry
        SetComputeUnitLimit(1,400,000); staging uploads do not (budget=False), so that they
        fit the 1,232-byte limit as in experiments/sbf/run.py."""
        payer = payer or self.payer
        signers = signers or [payer]
        self.vm.expire_blockhash()  # Ensure repeated transactions reach the program.
        prefix = [set_compute_unit_limit(LIMIT)] if budget else []
        tx = Transaction.new_signed_with_payer(prefix + list(instructions), payer.pubkey(), signers,
                                               self.vm.latest_blockhash())
        tx.verify()
        size = len(bytes(tx))
        assert size <= MAX_TX_BYTES, f"transaction of {size} bytes exceeds {MAX_TX_BYTES}"
        return Outcome(tx, self.vm.send_transaction(tx))

    def ix_init(self, pre, authority=None, *, authority_signs=True, recipient=None, key=KEY,
                key_writable=False):
        authority = authority or self.authority
        return Instruction(PROGRAM, bytes([0x10]), [
            AccountMeta(self.payer.pubkey(), True, True),
            AccountMeta(authority.pubkey(), authority_signs, False),
            AccountMeta(recipient or self.recipient, False, False),
            AccountMeta(key, False, key_writable),
            AccountMeta(pre, False, True),
            AccountMeta(SYSTEM, False, False)])

    def ix_managed(self, tag, pre, data=b"", authority=None, signs=True):
        authority = authority or self.authority
        return Instruction(PROGRAM, bytes([tag]) + data, [
            AccountMeta(authority.pubkey(), signs, False), AccountMeta(KEY, False, False),
            AccountMeta(pre, False, True)])

    def ix_grow(self, pre, **kw):
        return self.ix_managed(0x11, pre, **kw)

    def ix_derive(self, pre, start, count, **kw):
        return self.ix_managed(0x12, pre, struct.pack("<HH", start, count), **kw)

    def ix_finalize(self, pre, **kw):
        return self.ix_managed(0x13, pre, **kw)

    def ix_close(self, pre, authority=None, recipient=None, signs=True):
        authority = authority or self.authority
        return Instruction(PROGRAM, bytes([0x14]), [
            AccountMeta(authority.pubkey(), signs, False),
            AccountMeta(recipient or self.recipient, False, True), AccountMeta(pre, False, True)])

    def ix_verify(self, pre):
        return Instruction(PROGRAM, bytes([0x15]), [
            AccountMeta(self.payer.pubkey(), True, True), AccountMeta(STAGE, False, True),
            AccountMeta(COUNTER, False, True), AccountMeta(KEY, False, False), AccountMeta(pre, False, False)])

    def signers(self, authority=None):
        authority = authority or self.authority
        return [self.payer] if authority.pubkey() == self.payer.pubkey() else [self.payer, authority]

    # --- workflows --------------------------------------------------------------------
    STANDARD_PLAN = [
        [("init",), ("grow",), ("grow",), ("grow",), ("derive", 0, 7)],
        [("derive", 7, 15)],
        [("derive", 22, 15), ("finalize",)],
    ]

    def build(self, step, pre, authority=None):
        name = step[0]
        if name == "init":
            return self.ix_init(pre, authority)
        if name == "grow":
            return self.ix_grow(pre, authority=authority)
        if name == "derive":
            return self.ix_derive(pre, step[1], step[2], authority=authority)
        if name == "finalize":
            return self.ix_finalize(pre, authority=authority)
        raise ValueError(name)

    def register(self, pk: bytes, plan=None, authority=None, *, require=True):
        """Register the key in the key account. Returns (pda, [Outcome per transaction])."""
        authority = authority or self.authority
        pre, _ = self.pda(pk, authority.pubkey())
        outcomes = []
        for tx in plan or self.STANDARD_PLAN:
            outcome = self.send([self.build(step, pre, authority) for step in tx], self.signers(authority))
            outcomes.append(outcome)
            if require:
                assert outcome.ok, (tx, outcome.code, outcome.logs[-4:])
        return pre, outcomes

    def stage_uploads(self, sig: bytes, nonce: int, expiry: int):
        """The four staging transactions of stage.rs, measured."""
        self.set_stage(b"", nonce, expiry, used=0)
        metas = [AccountMeta(self.payer.pubkey(), True, True), AccountMeta(STAGE, False, True),
                 AccountMeta(COUNTER, False, True), AccountMeta(KEY, False, False)]
        outcomes = []
        for offset in range(0, SIG_BYTES, 943):
            body = struct.pack("<BHQQ", int(offset == 2829), offset, nonce, expiry) + sig[offset:offset + 943]
            outcome = self.send([Instruction(PROGRAM, body, metas)], budget=False)
            assert outcome.ok, outcome.logs[-4:]
            assert outcome.ix_cu == [outcome.cu], "staging must not include a budget instruction"
            outcomes.append(outcome)
        assert self.data(STAGE)[118:] == sig
        return outcomes

    def verify(self, pre):
        return self.send([self.ix_verify(pre)])


def counter_value(fx) -> int:
    return int.from_bytes(fx.data(COUNTER), "little")


def binaries(config):
    return {
        "acceptance": SBF / f"precompute-{config}.so",
        "nointegrity": SBF / f"precompute-{config}-nointegrity.so",
        "checksonly": SBF / f"precompute-{config}-checksonly.so",
        "original": SBF / ("verify.so" if config == "reference" else "candidate.so"),
    }


# ---------------------------------------------------------------------------------------
# A. Corpus: registration, value check, 225 inputs, differential
# ---------------------------------------------------------------------------------------
def corpus_run(config, vectors, inputs, host):
    paths = binaries(config)
    registrations, values, rows, snapshots = [], [], [], {}
    for index, vector in enumerate(vectors):
        pk = bytes.fromhex(vector["key"])
        fx = Fixture(paths["acceptance"])
        fx.set_key(pk)
        pre, outcomes = fx.register(pk)
        data = fx.data(pre)
        assert len(data) == ACCOUNT_LEN
        snapshots[pk] = (data, fx.lamports(pre), pre)
        check = reference.check_region(pk, data[OFF_DERIVED:])
        assert check["all"], (vector["id"], check)
        values.append({"vector": vector["id"], "regionSha256": sha256(data[OFF_DERIVED:]), **check})
        registrations.append({"vector": vector["id"], "transactions": [o.record() for o in outcomes],
                              "totalCu": sum(o.cu for o in outcomes), "accountBytes": len(data),
                              "lamports": fx.lamports(pre)})
    # Negative control for the independent check: one changed coefficient must be detected.
    pk0 = bytes.fromhex(vectors[0]["key"])
    region = bytearray(snapshots[pk0][0][OFF_DERIVED:])
    region[-4] ^= 1
    assert not reference.check_region(pk0, bytes(region))["all"]

    for (kind, pk, msg, sig, nonce, expiry, vid), verdict in zip(inputs, host):
        fx = Fixture(paths["acceptance"])
        data, lamports, pre = snapshots[pk]
        fx.set_key(pk)
        fx.put(pre, data, lamports=lamports)
        fx.set_counter(nonce)
        uploads = fx.stage_uploads(sig, nonce, expiry)
        outcome = fx.verify(pre)
        expected = "OK" if verdict else E["InvalidSignature"]
        assert outcome.code == expected, (vid, kind, outcome.code, outcome.logs[-4:])
        assert outcome.cu <= LIMIT
        assert counter_value(fx) == (nonce + 1 if verdict else nonce)
        row = {"vector": vid, "kind": kind, "host": verdict, "verify": outcome.record(),
               "uploads": [o.record() for o in uploads]}
        if verdict:
            replay = fx.verify(pre)
            assert replay.code == E["InvalidAccountData"] and counter_value(fx) == nonce + 1
            row["replay"] = replay.record()
        # Diagnostic flavours on the same staged input.
        for flavor in ("nointegrity", "checksonly"):
            if flavor == "checksonly" and kind != "valid":
                continue
            dx = Fixture(paths[flavor])
            dx.set_key(pk)
            dx.put(pre, data, lamports=lamports)
            dx.set_counter(nonce)
            dx.set_stage(sig, nonce, expiry)
            diag = dx.verify(pre)
            if flavor == "nointegrity":
                assert diag.code == expected, (vid, kind, flavor, diag.code)
            else:
                assert diag.ok and counter_value(dx) == nonce
            row[flavor] = diag.record()
        # Original program, unchanged staged workflow, diagnostic budget.
        original = m540.workflow(paths["original"], pk, sig, nonce, expiry, m540.DIAGNOSTIC_LIMIT)
        assert (original["outcome"] == "verified") == verdict, (vid, kind, original["outcome"])
        assert max(u["wireBytes"] for u in original["uploads"]) <= MAX_TX_BYTES
        assert original["verifyWireBytes"] <= MAX_TX_BYTES
        row["original"] = {"outcome": original["outcome"], "verifyCu": original["verifyCu"],
                           "uploadCu": [u["cu"] for u in original["uploads"]]}
        rows.append(row)
    return registrations, values, rows, snapshots


# ---------------------------------------------------------------------------------------
# B. Recurring verification against one registration
# ---------------------------------------------------------------------------------------
def recurring_run(config, recurring, snapshots):
    paths = binaries(config)
    by_key = {}
    for entry in recurring:
        by_key.setdefault(entry["key"], []).append(entry)
    results = []
    for key, entries in sorted(by_key.items()):
        pk = bytes.fromhex(entries[0]["publicKey"])
        fx = Fixture(paths["acceptance"])
        fx.set_key(pk)
        pre, registration = fx.register(pk)
        assert fx.data(pre)[OFF_DERIVED:] == snapshots[pk][0][OFF_DERIVED:], "derivation is not deterministic"
        fx.set_counter(0)
        verifications = []
        for entry in sorted(entries, key=lambda e: e["nonce"]):
            sig, nonce, expiry = bytes.fromhex(entry["signature"]), entry["nonce"], entry["expiry"]
            assert counter_value(fx) == nonce
            uploads = fx.stage_uploads(sig, nonce, expiry)
            outcome = fx.verify(pre)
            assert outcome.ok, (entry["id"], outcome.code)
            assert counter_value(fx) == nonce + 1
            verifications.append({"id": entry["id"], "verify": outcome.record(),
                                  "uploadCu": [o.cu for o in uploads]})
        replay = fx.verify(pre)
        assert replay.code == E["InvalidAccountData"]
        results.append({"key": key, "registrationCu": [o.cu for o in registration],
                        "verifications": verifications, "finalReplay": replay.record()})
    return results


# ---------------------------------------------------------------------------------------
# C. Non-empty-context signatures
# ---------------------------------------------------------------------------------------
def context_run(config, signed, snapshots):
    paths = binaries(config)
    rows = []
    for entry in signed:
        pk, sig = bytes.fromhex(entry["publicKey"]), bytes.fromhex(entry["signature"])
        fx = Fixture(paths["acceptance"])
        fx.set_key(pk)
        data, lamports, pre = snapshots[pk]
        fx.put(pre, data, lamports=lamports)
        fx.set_counter(entry["nonce"])
        fx.set_stage(sig, entry["nonce"], entry["expiry"])
        outcome = fx.verify(pre)
        assert outcome.code == E["InvalidSignature"], (entry["id"], outcome.code)
        assert counter_value(fx) == entry["nonce"]
        rows.append({"id": entry["id"], "verify": outcome.record()})
    return rows


# ---------------------------------------------------------------------------------------
# E. Adversarial suite
# ---------------------------------------------------------------------------------------
def adversarial_run(config, vectors, recurring):
    paths = binaries(config)
    v0, v1 = vectors[0], vectors[1]
    pk0, sig0 = bytes.fromhex(v0["key"]), bytes.fromhex(v0["signature"])
    pk1 = bytes.fromhex(v1["key"])
    cases = []

    def record(case, category, requirement, expected, outcome, note=None, extra_ok=True):
        observed = outcome if isinstance(outcome, str) else outcome.code
        entry = {"case": case, "category": category, "requirement": requirement, "expected": expected,
                 "observed": observed, "pass": observed == expected and extra_ok}
        if not isinstance(outcome, str):
            entry["cu"] = outcome.cu
        if note:
            entry["note"] = note
        cases.append(entry)

    def fresh(binary="acceptance"):
        fx = Fixture(paths[binary])
        fx.set_key(pk0)
        fx.set_counter(0)
        fx.set_stage(sig0, 0, 100)
        return fx

    # Snapshots of every lifecycle state (genuine, produced by the program).
    base = fresh()
    pre0, _ = base.pda(pk0)
    stages = {}
    base.send([base.ix_init(pre0)], base.signers())
    stages["initializing"] = base.data(pre0)
    base.send([base.ix_grow(pre0), base.ix_grow(pre0), base.ix_grow(pre0), base.ix_derive(pre0, 0, 7)], base.signers())
    stages["deriving7"] = base.data(pre0)
    base.send([base.ix_derive(pre0, 7, 15)], base.signers())
    stages["deriving22"] = base.data(pre0)
    base.send([base.ix_derive(pre0, 22, 15)], base.signers())
    stages["deriving37"] = base.data(pre0)
    base.send([base.ix_finalize(pre0)], base.signers())
    final = base.data(pre0)
    lamports = base.lamports(pre0)
    authority = base.authority  # all snapshots belong to this authority

    def injected(state_data=None, binary="acceptance", address=None, owner=PROGRAM, key=pk0):
        fx = fresh(binary)
        fx.authority = authority
        fx.vm.airdrop(authority.pubkey(), AIRDROP)
        fx.set_key(key)
        fx.put(address or pre0, final if state_data is None else state_data, owner=owner, lamports=lamports)
        return fx

    # ---- Registration lifecycle ----
    fx = fresh()
    pre, _ = fx.pda(pk0)
    record("R01 init without authority signature", "registration", "unauthorized initialization",
           E["Unauthorized"], fx.send([fx.ix_init(pre, authority_signs=False)]))
    record("R02 init at a non-PDA address", "registration", "incorrect PDA",
           E["AddressMismatch"], fx.send([fx.ix_init(test_keypair("not-a-pda").pubkey())], fx.signers()))
    pda, bump = fx.pda(pk0)
    seeds = [PDA_DOMAIN, bytes(fx.authority.pubkey()), bytes(KEY), key_digest(pk0)]
    lower = None
    for candidate in range(bump - 1, -1, -1):
        try:
            lower = Pubkey.create_program_address(seeds + [bytes([candidate])], PROGRAM)
            break
        except Exception:  # On-curve result: not a valid PDA for this bump.
            continue
    record("R03 init with a valid non-canonical bump address", "registration", "canonical PDA",
           E["AddressMismatch"], fx.send([fx.ix_init(lower)], fx.signers()))
    other_pda, _ = fx.pda(pk0, fx.stranger.pubkey())
    record("R04 init at another authority's PDA", "registration", "namespace binding",
           E["AddressMismatch"], fx.send([fx.ix_init(other_pda)], fx.signers()))
    kx = fresh()
    kx.put(KEY, pk0, owner=SYSTEM)
    record("R05 init with a key account not owned by the program", "registration", "key account",
           E["InvalidKeyAccount"], kx.send([kx.ix_init(kx.pda(pk0)[0])], kx.signers()))
    kx = fresh()
    kx.put(KEY, pk0[:-1])
    record("R06 init with a 1951-byte key account", "registration", "key account",
           E["InvalidKeyAccount"], kx.send([kx.ix_init(kx.pda(pk0[:-1])[0])], kx.signers()))
    kx = fresh()
    record("R07 init with a writable key account", "registration", "key account",
           E["InvalidKeyAccount"], kx.send([kx.ix_init(kx.pda(pk0)[0], key_writable=True)], kx.signers()))
    rx = fresh()
    record("R08 init with recipient equal to the precomputation account", "registration", "aliasing",
           E["AccountAliasing"], rx.send([rx.ix_init(rx.pda(pk0)[0], recipient=rx.pda(pk0)[0])], rx.signers()))

    fx = fresh()
    pre, _ = fx.pda(pk0)
    first = fx.send([fx.ix_init(pre)], fx.signers())
    record("R09 init", "registration", "initialization", "OK", first)
    record("R10 init twice", "registration", "reinitialization", E["AccountNotEmpty"],
           fx.send([fx.ix_init(pre)], fx.signers()))
    record("R11 derive while INITIALIZING", "registration", "invalid transition", E["InvalidTransition"],
           fx.send([fx.ix_derive(pre, 0, 1)], fx.signers()))
    record("R12 finalize while INITIALIZING", "registration", "premature finalization",
           E["InvalidTransition"], fx.send([fx.ix_finalize(pre)], fx.signers()))
    record("R13 grow by a non-authority signer", "registration", "unauthorized mutation",
           E["Unauthorized"], fx.send([fx.ix_grow(pre, authority=fx.stranger)], [fx.payer, fx.stranger]))
    record("R14 grow without authority signature", "registration", "unauthorized mutation",
           E["Unauthorized"], fx.send([fx.ix_grow(pre, signs=False)]))
    grown = fx.send([fx.ix_grow(pre), fx.ix_grow(pre), fx.ix_grow(pre)], fx.signers())
    record("R15 three grow instructions reach 39,136 bytes and DERIVING", "registration", "allocation limits",
           "OK", grown, extra_ok=len(fx.data(pre)) == ACCOUNT_LEN and fx.data(pre)[12] == 2)
    record("R16 fourth grow in DERIVING", "registration", "invalid transition", E["InvalidTransition"],
           fx.send([fx.ix_grow(pre)], fx.signers()))
    record("R17 derive not starting at the cursor", "registration", "skipped step", E["InvalidTaskRange"],
           fx.send([fx.ix_derive(pre, 1, 6)], fx.signers()))
    record("R18 derive with count 0", "registration", "task bounds", E["InvalidTaskRange"],
           fx.send([fx.ix_derive(pre, 0, 0)], fx.signers()))
    record("R19 derive with count 17", "registration", "task bounds", E["InvalidTaskRange"],
           fx.send([fx.ix_derive(pre, 0, 17)], fx.signers()))
    record("R20 derive by a non-authority signer", "registration", "unauthorized mutation", E["Unauthorized"],
           fx.send([fx.ix_derive(pre, 0, 7, authority=fx.stranger)], [fx.payer, fx.stranger]))
    record("R21 derive tasks 0..6", "registration", "ordered derivation", "OK",
           fx.send([fx.ix_derive(pre, 0, 7)], fx.signers()))
    record("R22 duplicate derive 0..6", "registration", "duplicate step", E["InvalidTaskRange"],
           fx.send([fx.ix_derive(pre, 0, 7)], fx.signers()))
    before = fx.data(pre)
    rollback = fx.send([fx.ix_derive(pre, 7, 15), fx.ix_derive(pre, 7, 1)], fx.signers())
    record("R23 transaction with a valid then a stale derive is rolled back", "registration", "rollback",
           E["InvalidTaskRange"], rollback, extra_ok=fx.data(pre) == before)
    record("R24 resumption after rollback", "registration", "resumption", "OK",
           fx.send([fx.ix_derive(pre, 7, 15)], fx.signers()))
    record("R25 derive past the last task", "registration", "out of bounds", E["InvalidTaskRange"],
           fx.send([fx.ix_derive(pre, 22, 16)], fx.signers()))
    record("R26 finalize with cursor 22", "registration", "premature finalization", E["InvalidTransition"],
           fx.send([fx.ix_finalize(pre)], fx.signers()))
    fx.send([fx.ix_derive(pre, 22, 15)], fx.signers())
    record("R27 finalize by a non-authority signer", "registration", "unauthorized finalization",
           E["Unauthorized"], fx.send([fx.ix_finalize(pre, authority=fx.stranger)], [fx.payer, fx.stranger]))
    record("R28 finalize", "registration", "atomic finalization", "OK",
           fx.send([fx.ix_finalize(pre)], fx.signers()), extra_ok=True)
    record("R29 finalize twice", "registration", "invalid transition", E["InvalidTransition"],
           fx.send([fx.ix_finalize(pre)], fx.signers()))
    record("R30 derive after finalization", "registration", "finalized state immutable", E["InvalidTransition"],
           fx.send([fx.ix_derive(pre, 36, 1)], fx.signers()))
    record("R31 grow after finalization", "registration", "finalized state immutable", E["InvalidTransition"],
           fx.send([fx.ix_grow(pre)], fx.signers()))
    record("R32 init after finalization", "registration", "reinitialization", E["AccountNotEmpty"],
           fx.send([fx.ix_init(pre)], fx.signers()))
    record("R33 derived values equal those of an independent registration", "registration", "determinism",
           "OK", "OK", extra_ok=fx.data(pre)[OFF_DERIVED:] == final[OFF_DERIVED:])

    # Interruption: one task per transaction at first, then other chunks; same result.
    ix = fresh()
    plan = [[("init",)], [("grow",)], [("grow",)], [("grow",)]] + [[("derive", t, 1)] for t in range(7)] \
        + [[("derive", 7, 10)], [("derive", 17, 16)], [("derive", 33, 4)], [("finalize",)]]
    ix.authority, ix.recipient = authority, base.recipient
    ix.vm.airdrop(authority.pubkey(), AIRDROP)
    _, steps = ix.register(pk0, plan, authority, require=False)
    record("R34 interrupted registration (15 transactions) equals the standard one", "registration",
           "interruption and resumption", "OK", "OK" if all(s.ok for s in steps) else "FAIL",
           extra_ok=ix.data(pre0) == final)

    # Prefunding and front-running.
    for label, amount in (("1 lamport", 1), ("more than the rent", lamports + 12_345)):
        px = fresh()
        ppre, _ = px.pda(pk0)
        px.send([transfer(TransferParams(from_pubkey=px.stranger.pubkey(), to_pubkey=ppre, lamports=amount))],
                [px.stranger], payer=px.stranger)
        _, steps = px.register(pk0, require=False)
        px.set_stage(sig0, 0, 100)
        verified = px.verify(ppre)
        balance = px.lamports(ppre)
        record(f"R35 registration of a prefunded address ({label})", "registration", "prefunding front-running",
               "OK", verified if all(s.ok for s in steps) else "FAIL",
               note=f"account lamports {balance}", extra_ok=balance == max(lamports, amount))
    fx = fresh()
    attacker_pre, _ = fx.pda(pk0, fx.stranger.pubkey())
    victim_pre, _ = fx.pda(pk0)
    _, attacker_steps = fx.register(pk0, authority=fx.stranger, require=False)
    _, victim_steps = fx.register(pk0, require=False)
    record("R36 attacker registers the same key first, in its own namespace", "registration",
           "namespace front-running", "OK", "OK" if all(s.ok for s in attacker_steps + victim_steps) else "FAIL",
           extra_ok=attacker_pre != victim_pre and fx.data(victim_pre)[12] == 3)
    record("R37 attacker closes the victim's account", "registration", "unauthorized closure", E["Unauthorized"],
           fx.send([fx.ix_close(victim_pre, authority=fx.stranger)], [fx.payer, fx.stranger]))

    # Role separation as implemented: Init requires payer, authority and recipient to be
    # distinct accounts; Grow/Derive/Finalize have no payer account, so the authority may
    # also be the transaction fee payer there.
    sx = fresh()
    spre, _ = sx.pda(pk0)
    same = Instruction(PROGRAM, bytes([0x10]), [
        AccountMeta(sx.payer.pubkey(), True, True), AccountMeta(sx.payer.pubkey(), True, True),
        AccountMeta(sx.recipient, False, False), AccountMeta(KEY, False, False),
        AccountMeta(sx.pda(pk0, sx.payer.pubkey())[0], False, True), AccountMeta(SYSTEM, False, False)])
    record("R44 init with the payer as registration authority", "registration", "role separation",
           E["AccountAliasing"], sx.send([same]))
    record("R45 init with the authority as rent recipient", "registration", "role separation",
           E["AccountAliasing"], sx.send([sx.ix_init(spre, recipient=sx.authority.pubkey())], sx.signers()))
    sx.send([sx.ix_init(spre), sx.ix_grow(spre), sx.ix_grow(spre), sx.ix_grow(spre)], sx.signers())
    steps = [sx.send([sx.ix_derive(spre, 0, 7)], [sx.authority], payer=sx.authority),
             sx.send([sx.ix_derive(spre, 7, 15)], [sx.authority], payer=sx.authority),
             sx.send([sx.ix_derive(spre, 22, 15), sx.ix_finalize(spre)], [sx.authority], payer=sx.authority)]
    record("R46 derive and finalize with the authority as sole signer and fee payer", "registration",
           "role separation", "OK", "OK" if all(o.ok for o in steps) else "FAIL",
           extra_ok=sx.data(spre)[OFF_DERIVED:] == final[OFF_DERIVED:] and sx.data(spre)[12] == 3)

    # ---- Closure ----
    cx = injected()
    record("R38 close without authority signature", "closure", "unauthorized closure", E["Unauthorized"],
           cx.send([cx.ix_close(pre0, signs=False)]))
    record("R39 close with a different recipient", "closure", "refund semantics", E["RecipientMismatch"],
           cx.send([cx.ix_close(pre0, recipient=test_keypair("other-recipient").pubkey())], cx.signers()))
    recipient = Pubkey(final[144:176])
    before_recipient = cx.lamports(recipient)
    closed = cx.send([cx.ix_close(pre0, recipient=recipient)], cx.signers())
    refunded = cx.lamports(recipient) - before_recipient
    record("R40 close by the authority refunds every lamport to the recipient", "closure", "refund semantics",
           "OK", closed, note=f"refunded {refunded}", extra_ok=refunded == lamports and cx.data(pre0) == b""
           and cx.lamports(pre0) == 0)
    record("R41 close an already closed account", "closure", "closure", E["InvalidAccount"],
           cx.send([cx.ix_close(pre0, recipient=recipient)], cx.signers()))
    dx = injected(stages["deriving22"])
    record("R42 close while DERIVING (abandoned registration)", "closure", "closure", "OK",
           dx.send([dx.ix_close(pre0, recipient=recipient)], dx.signers()))

    # Close and recreate: replay protection is not reset.
    entries = sorted((e for e in recurring if e["key"] == 0), key=lambda e: e["nonce"])[:2]
    rx = fresh()
    rpre, _ = rx.register(pk0)
    rx.set_counter(0)
    rx.set_stage(bytes.fromhex(entries[0]["signature"]), 0, entries[0]["expiry"])
    first = rx.verify(rpre)
    rx.send([rx.ix_close(rpre)], rx.signers())
    rx.register(pk0)
    replay = rx.verify(rpre)
    rx.set_stage(bytes.fromhex(entries[1]["signature"]), 1, entries[1]["expiry"])
    nxt = rx.verify(rpre)
    record("R43 close and recreate, then replay the consumed nonce", "closure", "replay across recreation",
           E["InvalidAccountData"], replay, extra_ok=first.ok and nxt.ok and counter_value(rx) == 2,
           note="nonce 0 verified before closure; nonce 1 verified after recreation")

    # ---- Verification against account state ----
    record("V00 verify with the finalized account", "verification", "baseline", "OK", injected().verify(pre0))
    vx = fresh()
    record("V01 verify with no account at the PDA", "verification", "uninitialized state",
           E["InvalidAccount"], vx.verify(pre0))
    for name in ("initializing", "deriving7", "deriving22", "deriving37"):
        record(f"V02 verify with the {name} snapshot", "verification", "partially initialized state",
               E["InvalidTransition"], injected(stages[name]).verify(pre0))

    def mutated(offset, value=None, xor=None, length=None):
        data = bytearray(final)
        if length is not None:
            data = data[:length] + bytes(max(0, length - len(data)))
        elif xor is not None:
            data[offset] ^= xor
        else:
            data[offset:offset + len(value)] = value
        return bytes(data)

    q_le = struct.pack("<i", 8380417)
    header_cases = [
        ("discriminator byte", 0, None, 1, E["InvalidAccount"]),
        ("format version 2", 8, b"\x02\x00", None, E["InvalidAccount"]),
        ("algorithm id 2", 10, b"\x02", None, E["InvalidAccount"]),
        ("parameter set 44", 11, b"\x2c", None, E["InvalidAccount"]),
        ("parameter set 87", 11, b"\x57", None, E["InvalidAccount"]),
        ("state DERIVING", 12, b"\x02", None, E["InvalidAccount"]),
        ("state 9", 12, b"\x09", None, E["InvalidAccount"]),
        ("bump", 13, None, 1, E["AddressMismatch"]),
        ("cursor 36", 14, b"\x24\x00", None, E["InvalidAccount"]),
        ("program id field", 16, None, 1, E["InvalidAccount"]),
        ("authority field", 48, None, 1, E["AddressMismatch"]),
        ("key account field", 80, None, 1, E["KeyMismatch"]),
        ("key digest field", 112, None, 1, E["KeyMismatch"]),
        ("recipient field", 144, None, 1, E["IntegrityMismatch"]),
        ("init slot field", 176, None, 1, E["IntegrityMismatch"]),
        ("integrity commitment byte", 184, None, 1, E["IntegrityMismatch"]),
        ("integrity commitment zeroed", 184, bytes(32), None, E["InvalidAccount"]),
        ("reserved byte", 255, None, 1, E["InvalidAccount"]),
        ("key copy byte (rho)", 256, None, 1, E["KeyMismatch"]),
        ("key copy byte (t1)", 2000, None, 1, E["KeyMismatch"]),
        ("tr byte", 2208, None, 1, E["IntegrityMismatch"]),
        ("t1 hat coefficient +1", 2272, None, 1, E["IntegrityMismatch"]),
        ("A hat coefficient +1", 8416, None, 1, E["IntegrityMismatch"]),
        ("A hat coefficient = q", 8416, q_le, None, E["IntegrityMismatch"]),
        ("last A hat coefficient byte", ACCOUNT_LEN - 1, None, 0x40, E["IntegrityMismatch"]),
    ]
    for name, offset, value, xor, expected in header_cases:
        record(f"V03 corrupted {name}", "account integrity", "corrupted account data", expected,
               injected(mutated(offset, value, xor)).verify(pre0))
    # The same data corruptions without the integrity re-check (diagnostic build).
    diag_cases = [
        ("recipient field", 144, None, 1, "OK", "not covered without the commitment re-check"),
        ("integrity commitment byte", 184, None, 1, "OK", "commitment not checked"),
        ("tr byte", 2208, None, 1, E["InvalidSignature"], "verdict changes; detected only by the verdict"),
        ("t1 hat coefficient +1", 2272, None, 1, E["InvalidSignature"], "verdict changes"),
        ("A hat coefficient +1", 8416, None, 1, E["InvalidSignature"], "verdict changes"),
        ("A hat coefficient = q", 8416, q_le, None, E["CoefficientRange"], "range check"),
        ("t1 hat coefficient out of range", 2272, struct.pack("<i", 9 * ((5 * 8380417 + 3) // 4)), None,
         E["CoefficientRange"], "range check"),
    ]
    for name, offset, value, xor, expected, note in diag_cases:
        record(f"D01 corrupted {name}, integrity re-check disabled", "account integrity (diagnostic build)",
               "defence in depth", expected, injected(mutated(offset, value, xor), "nointegrity").verify(pre0),
               note=note)
    for name, length in (("truncated to 39,135 bytes", ACCOUNT_LEN - 1), ("extended to 39,137 bytes", ACCOUNT_LEN + 1),
                         ("cut to 10,240 bytes", ALLOC_STEP)):
        record(f"V04 account {name}", "account integrity", "truncated or oversized data", E["InvalidAccount"],
               injected(mutated(0, length=length)).verify(pre0))
    record("V05 account owned by the System Program", "account integrity", "incorrect owner", E["InvalidAccount"],
           injected(owner=SYSTEM).verify(pre0))
    record("V06 account owned by another program", "account integrity", "incorrect owner", E["InvalidAccount"],
           injected(owner=Pubkey(bytes([7]) * 32)).verify(pre0))
    elsewhere = test_keypair("elsewhere").pubkey()
    record("V07 finalized data copied to a non-PDA address", "account integrity", "incorrect PDA",
           E["AddressMismatch"], injected(address=elsewhere).verify(elsewhere))
    # Substitution: precomputation of key 1 while the key account holds key 0.
    sx = fresh()
    sx.set_key(pk1)
    pre1, _ = sx.register(pk1)
    sx.set_key(pk0)
    record("V08 precomputation account of another key", "substitution", "cross-key substitution",
           E["KeyMismatch"], sx.verify(pre1))
    record("V09 key account changed after registration (rho byte)", "substitution", "public-key substitution",
           E["KeyMismatch"], injected(key=bytes([pk0[0] ^ 1]) + pk0[1:]).verify(pre0))
    record("V10 key account changed after registration (t1 byte)", "substitution", "public-key substitution",
           E["KeyMismatch"], injected(key=pk0[:1000] + bytes([pk0[1000] ^ 1]) + pk0[1001:]).verify(pre0))
    ox = fresh()
    other_pre, _ = ox.register(pk0, authority=ox.stranger)
    record("V11 finalized account of another authority for the same key", "substitution",
           "namespace (accepted by design)", "OK", ox.verify(other_pre),
           note="values are program-derived from the same key; any authority's finalized account is equivalent")
    ax = injected()
    record("V12 stage account passed as the precomputation account", "substitution", "account aliasing",
           E["AccountAliasing"], ax.verify(STAGE))
    record("V13 key account passed as the precomputation account", "substitution", "account aliasing",
           E["AccountAliasing"], ax.verify(KEY))

    # ---- Protocol: replay, expiry, staging ----
    px = injected()
    ok = px.verify(pre0)
    record("P01 replay of a verified signature", "protocol", "replay", E["InvalidAccountData"], px.verify(pre0),
           extra_ok=ok.ok and counter_value(px) == 1)
    ex = injected()
    ex.vm.warp_to_slot(101)
    record("P02 verification after expiry", "protocol", "expiration", E["InvalidArgument"], ex.verify(pre0))
    mx = injected()
    mx.set_counter(5)
    record("P03 counter differs from the staged nonce", "protocol", "replay", E["InvalidAccountData"],
           mx.verify(pre0))
    ux = injected()
    ux.set_stage(sig0, 0, 100, used=2829)
    record("P04 incompletely staged signature", "protocol", "staging", E["InvalidAccountData"], ux.verify(pre0))
    return cases


# ---------------------------------------------------------------------------------------
def main():
    corpus_path, extra_path, vectors_bin, output = sys.argv[1:5]
    corpus_raw, extra_raw = Path(corpus_path).read_bytes(), Path(extra_path).read_bytes()
    corpus, extra = json.loads(corpus_raw), json.loads(extra_raw)
    vectors = corpus["vectors"]
    assert len(vectors) >= 25
    inputs = []
    for index, vector in enumerate(vectors):
        other = bytes.fromhex(vectors[(index + 1) % len(vectors)]["key"])
        for variant in m540.variants(vector, other):
            inputs.append((*variant, vector["id"]))
    host = m540.host_verdicts(vectors_bin, inputs)
    assert sum(host) == len(vectors) and len(inputs) == 225
    report = {
        "format": "solqrypt-m541-results/1",
        "corpus": {"path": Path(corpus_path).name, "sha256": sha256(corpus_raw), "vectors": len(vectors),
                   "inputs": len(inputs)},
        "extra": {"path": Path(extra_path).name, "sha256": sha256(extra_raw),
                  "recurring": len(extra["recurring"]), "contextSigned": len(extra["contextSigned"])},
        "limit": LIMIT, "diagnosticLimit": m540.DIAGNOSTIC_LIMIT,
        "vm": "LiteSVM() unmodified (litesvm 0.15.2 via solders 0.29.0); SetComputeUnitLimit(1,400,000) on registration, "
              "lifecycle and Verify transactions, none on staging uploads; every transaction <= 1,232 bytes",
        "binaries": {}, "configs": {},
    }
    for config in ("reference", "candidate"):
        for name, path in binaries(config).items():
            raw = path.read_bytes()
            report["binaries"][f"{config}/{name}"] = {"file": path.name, "sha256": sha256(raw), "bytes": len(raw)}
        registrations, values, rows, snapshots = corpus_run(config, vectors, inputs, host)
        recurring = recurring_run(config, extra["recurring"], snapshots)
        context = context_run(config, extra["contextSigned"], snapshots)
        cases = adversarial_run(config, vectors, extra["recurring"])
        probe = Fixture(binaries(config)["acceptance"])
        report["configs"][config] = {
            "registrations": registrations, "derivedValues": values, "inputs": rows,
            "recurring": recurring, "contextSigned": context, "adversarial": cases,
            "rent": {"accountBytes": ACCOUNT_LEN,
                     "rentExemptLamports": probe.vm.minimum_balance_for_rent_exemption(ACCOUNT_LEN)},
        }
        failed = [c["case"] for c in cases if not c["pass"]]
        print(json.dumps({"config": config, "adversarialCases": len(cases), "failed": failed}), flush=True)
    Path(output).write_text(json.dumps(report, indent=1) + "\n")
    print(json.dumps({"output": output}))


if __name__ == "__main__":
    main()
