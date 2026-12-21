"""M5.5 key registry client library (LiteSVM through solders 0.29.0). Experimental only.

Builds every instruction of the registry program, derives every PDA, encodes the 162-byte
signed messages independently of the Rust implementation, and sends legacy
transactions. Every send asserts the 1,232-byte serialized limit. Every transaction
that verifies an ML-DSA signature (Activate, IncrementCounter, Revoke) is sent with
SetComputeUnitLimit(1,400,000), and its consumption is asserted to be within that limit.

Synthetic identities only: owner, payer and relayer keypairs are derived from fixed
labels, and ML-DSA keys come from the `m55-signer` host tool. Nothing here is a real key.
"""
import hashlib
import struct
import subprocess
from pathlib import Path

from solders.compute_budget import set_compute_unit_limit
from solders.instruction import AccountMeta, Instruction
from solders.keypair import Keypair
from solders.litesvm import LiteSVM
from solders.pubkey import Pubkey
from solders.transaction import Transaction
from solders.transaction_metadata import FailedTransactionMetadata

PROGRAM = Pubkey(bytes([2]) * 32)
SYSTEM = Pubkey(bytes(32))
NETWORK_ID = bytes([0x01]) * 32
ALT_NETWORK_ID = bytes([0xA5]) * 32
LIMIT = 1_400_000
MAX_TX_BYTES = 1_232
KEY_BYTES, SIG_BYTES, KEY_CHUNK, FRAGMENT = 1952, 3309, 976, 943
AIRDROP = 100_000_000_000

IDENTITY_SEED = b"SolQrypt/ML-DSA-65/identity/v1"
KEY_SEED = b"SolQrypt/ML-DSA-65/key/v1"
STAGE_SEED = b"SolQrypt/ML-DSA-65/stage/v2"
COUNTER_SEED = b"SolQrypt/ML-DSA-65/counter/v1"
PRECOMPUTE_SEED = b"SolQrypt/ML-DSA-65/precompute/v1"
KEY_DIGEST_DOMAIN = b"SolQrypt/ML-DSA-65/public-key/v1"

MSG_ENROLLMENT_PROOF, MSG_COUNTER_INCREMENT, MSG_REVOCATION = 1, 2, 3
TAG = {"begin": 0x20, "upload_key": 0x21, "pre_init": 0x22, "pre_grow": 0x23, "pre_derive": 0x24,
       "pre_finalize": 0x25, "create_stage": 0x26, "close_stage": 0x27, "activate": 0x28, "cancel": 0x29,
       "create_counter": 0x2a, "increment": 0x2b, "revoke": 0x2c, "close_revoked": 0x2d, "rotate": 0x2e,
       "recover": 0x2f}
STATES = {1: "EMPTY", 2: "ENROLLING", 3: "PENDING_PROOF", 4: "ACTIVE", 5: "REVOKED"}

# Error codes: registry 0x60..0x6e, precomputation (M5.4.1) 0x50..0x5c, signature 65.
E = {name: f"Custom({code})" for name, code in {
    "InvalidIdentity": 0x60, "InvalidKeyAccount": 0x61, "InvalidStage": 0x62, "InvalidCounter": 0x63,
    "Unauthorized": 0x64, "InvalidState": 0x65, "InvalidUpload": 0x66, "NonceMismatch": 0x67, "Expired": 0x68,
    "StageIncomplete": 0x69, "AddressMismatch": 0x6a, "AccountAliasing": 0x6b, "Unsupported": 0x6c,
    "InvalidInstruction": 0x6d, "PrecomputeMismatch": 0x6e, "PreInvalidAccount": 0x50, "PreKeyMismatch": 0x51,
    "PreAddressMismatch": 0x52, "PreIntegrity": 0x53, "PreTransition": 0x56, "PreTaskRange": 0x57,
    "InvalidSignature": 65}.items()}
E["OK"] = "OK"


def test_keypair(role: str) -> Keypair:
    """Deterministic fixture identity (seed = SHA-256 of a fixed label)."""
    return Keypair.from_seed(hashlib.sha256(b"SolQrypt/M5.5/test-identity/" + role.encode()).digest())


def key_digest(pk: bytes) -> bytes:
    return hashlib.sha256(KEY_DIGEST_DOMAIN + pk).digest()


def encode_message(kind, network, program, owner, digest, generation, nonce, expiry) -> bytes:
    """Canonical 162-byte message (independent Python implementation of the encoding)."""
    for value in (network, program, owner, digest):
        assert len(value) == 32
    message = (b"SolQrypt" + bytes([kind, 1]) + network + program + owner + digest
               + struct.pack("<QQQ", generation, nonce, expiry))
    assert len(message) == 162
    return message


def pda(seeds):
    return Pubkey.find_program_address(seeds, PROGRAM)


def identity_pda(owner: Pubkey):
    return pda([IDENTITY_SEED, bytes(owner)])


def key_pda(identity: Pubkey, generation: int):
    return pda([KEY_SEED, bytes(identity), struct.pack("<Q", generation)])


def stage_pda(identity: Pubkey, payer: Pubkey):
    return pda([STAGE_SEED, bytes(identity), bytes(payer)])


def counter_pda(identity: Pubkey):
    return pda([COUNTER_SEED, bytes(identity)])


def precompute_pda(identity: Pubkey, key: Pubkey, digest: bytes):
    return pda([PRECOMPUTE_SEED, bytes(identity), bytes(key), digest])


class Signer:
    """Persistent `m55-signer` process (one command per line)."""

    def __init__(self, binary):
        self.proc = subprocess.Popen([str(binary)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def _ask(self, line):
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()
        answer = self.proc.stdout.readline().strip()
        assert answer != "error", line[:60]
        return answer

    def pubkey(self, label, index) -> bytes:
        return bytes.fromhex(self._ask(f"pubkey {label} {index}"))

    def sign(self, label, index, message: bytes, context: bytes = b"") -> bytes:
        extra = f" {context.hex()}" if context else ""
        return bytes.fromhex(self._ask(f"sign {label} {index} {message.hex()}{extra}"))

    def verify(self, pk, message, signature, context: bytes = b"") -> bool:
        extra = f" {context.hex()}" if context else ""
        return self._ask(f"verify {pk.hex()} {message.hex()} {signature.hex()}{extra}") == "1"

    def close(self):
        self.proc.stdin.close()
        self.proc.wait()


class Outcome:
    def __init__(self, label, tx, result, verifying):
        failed = isinstance(result, FailedTransactionMetadata)
        meta = result.meta() if failed else result
        self.label = label
        self.ok = not failed
        self.cu = meta.compute_units_consumed()
        self.logs = list(meta.logs())
        self.bytes = len(bytes(tx))
        self.signatures = len(tx.signatures)
        self.verifying = verifying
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
        return {"step": self.label, "ok": self.ok, "code": self.code, "cu": self.cu, "instructionCu": self.ix_cu,
                "bytes": self.bytes, "signatures": self.signatures,
                "verification": self.verifying}


class Party:
    """A synthetic identity: Solana owner keypair and ML-DSA key from the signer."""

    def __init__(self, signer: Signer, label: str, index: int):
        self.label, self.index = label, index
        self.owner = test_keypair(f"owner/{label}/{index}")
        self.pk = signer.pubkey(label, index)
        self.digest = key_digest(self.pk)
        self.identity, _ = identity_pda(self.owner.pubkey())


class Registry:
    """One LiteSVM instance with the registry program at 02..02."""

    def __init__(self, binary: Path, signer: Signer, slot: int = 100):
        self.vm = LiteSVM()
        self.vm.warp_to_slot(slot)
        self.vm.add_program_from_file(PROGRAM, str(binary))
        self.signer = signer
        self.payer = test_keypair("payer")
        self.relayer = test_keypair("relayer")
        self.stranger = test_keypair("stranger")
        for actor in (self.payer, self.relayer, self.stranger):
            self.vm.airdrop(actor.pubkey(), AIRDROP)
        self.log = []

    # ---- transactions -----------------------------------------------------------------
    def send(self, label, instructions, signers, *, verifying=False, budget=None):
        """Send one legacy transaction (fee payer = signers[0])."""
        budget = verifying if budget is None else budget
        prefix = [set_compute_unit_limit(LIMIT)] if budget else []
        self.vm.expire_blockhash()
        tx = Transaction.new_signed_with_payer(prefix + list(instructions), signers[0].pubkey(), signers,
                                               self.vm.latest_blockhash())
        tx.verify()
        size = len(bytes(tx))
        assert size <= MAX_TX_BYTES, f"{label}: {size} bytes exceeds {MAX_TX_BYTES}"
        outcome = Outcome(label, tx, self.vm.send_transaction(tx), verifying)
        assert outcome.cu <= LIMIT, f"{label}: {outcome.cu} CU exceeds {LIMIT}"
        self.log.append(outcome)
        return outcome

    def fund(self, party: Party):
        self.vm.airdrop(party.owner.pubkey(), AIRDROP)

    def data(self, address) -> bytes:
        account = self.vm.get_account(address)
        return b"" if account is None else bytes(account.data)

    def lamports(self, address) -> int:
        account = self.vm.get_account(address)
        return 0 if account is None else account.lamports

    def slot(self) -> int:
        return self.vm.get_clock().slot

    def identity_state(self, party):
        data = self.data(party.identity)
        if not data:
            return {"state": "ABSENT"}
        generation, sequence = struct.unpack_from("<QQ", data, 80)
        return {"state": STATES.get(data[12], data[12]), "generation": generation, "sequence": sequence,
                "keyAccount": str(Pubkey(data[96:128])), "precompute": str(Pubkey(data[160:192]))}

    def generation(self, party):
        return struct.unpack_from("<Q", self.data(party.identity), 80)[0]

    def sequence(self, party):
        return struct.unpack_from("<Q", self.data(party.identity), 88)[0]

    def key_account(self, party):
        return Pubkey(self.data(party.identity)[96:128])

    def precompute_account(self, party):
        return Pubkey(self.data(party.identity)[160:192])

    # ---- instruction builders ------------------------------------------------------------
    @staticmethod
    def ix(tag, data, metas):
        return Instruction(PROGRAM, bytes([TAG[tag]]) + data, metas)

    def ix_begin(self, party, payer=None, *, owner_signs=True, key=None):
        payer = payer or self.payer
        generation = self.generation(party) if self.data(party.identity) else 0
        key = key or key_pda(party.identity, generation)[0]
        return self.ix("begin", b"", [
            AccountMeta(payer.pubkey(), True, True), AccountMeta(party.owner.pubkey(), owner_signs, False),
            AccountMeta(party.identity, False, True), AccountMeta(key, False, True), AccountMeta(SYSTEM, False, False)])

    def ix_upload_key(self, party, offset, chunk, *, owner=None, key=None):
        owner = owner or party.owner
        return self.ix("upload_key", struct.pack("<H", offset) + chunk, [
            AccountMeta(owner.pubkey(), True, True), AccountMeta(party.identity, False, True),
            AccountMeta(key or self.key_account(party), False, True)])

    def ix_pre_init(self, party, payer=None, *, precompute=None):
        payer = payer or self.payer
        key = self.key_account(party)
        precompute = precompute or precompute_pda(party.identity, key, party.digest)[0]
        return self.ix("pre_init", b"", [
            AccountMeta(payer.pubkey(), True, True), AccountMeta(party.owner.pubkey(), True, False),
            AccountMeta(party.identity, False, True), AccountMeta(key, False, False),
            AccountMeta(precompute, False, True), AccountMeta(SYSTEM, False, False)])

    def ix_pre(self, tag, party, data=b"", *, owner=None, precompute=None):
        owner = owner or party.owner
        key = self.key_account(party)
        precompute = precompute or precompute_pda(party.identity, key, party.digest)[0]
        return self.ix(tag, data, [
            AccountMeta(owner.pubkey(), True, False), AccountMeta(party.identity, False, False),
            AccountMeta(key, False, False), AccountMeta(precompute, False, True)])

    def ix_create_stage(self, party, payer=None):
        payer = payer or self.payer
        return self.ix("create_stage", b"", [
            AccountMeta(payer.pubkey(), True, True), AccountMeta(party.identity, False, False),
            AccountMeta(stage_pda(party.identity, payer.pubkey())[0], False, True), AccountMeta(SYSTEM, False, False)])

    def ix_fragment(self, party, payer, offset, nonce, expiry, signature, *, stage=None):
        size = min(FRAGMENT, SIG_BYTES - offset)
        body = struct.pack("<BHQQ", int(offset + size == SIG_BYTES), offset, nonce, expiry) + signature[offset:offset + size]
        return Instruction(PROGRAM, body, [
            AccountMeta(payer.pubkey(), True, True),
            AccountMeta(stage or stage_pda(party.identity, payer.pubkey())[0], False, True),
            AccountMeta(party.identity, False, False)])

    def ix_operation(self, tag, party, submitter, stage_payer, *, counter=True, precompute=None, key=None,
                     stage=None, identity=None, signs=True):
        identity = identity or party.identity
        metas = [AccountMeta(submitter.pubkey(), signs, True), AccountMeta(identity, False, True),
                 AccountMeta(key or self.key_account(party), False, False),
                 AccountMeta(precompute or self.precompute_account(party), False, False),
                 AccountMeta(stage or stage_pda(party.identity, stage_payer.pubkey())[0], False, True)]
        if tag == "increment" and counter:
            metas.append(AccountMeta(counter_pda(party.identity)[0], False, True))
        return self.ix(tag, b"", metas)

    def ix_create_counter(self, party, payer=None):
        payer = payer or self.payer
        return self.ix("create_counter", b"", [
            AccountMeta(payer.pubkey(), True, True), AccountMeta(party.identity, False, False),
            AccountMeta(counter_pda(party.identity)[0], False, True), AccountMeta(SYSTEM, False, False)])

    def ix_owner_close(self, tag, party, *, owner=None, with_precompute=True):
        owner = owner or party.owner
        metas = [AccountMeta(owner.pubkey(), True, True), AccountMeta(party.identity, False, True),
                 AccountMeta(self.key_account(party), False, True)]
        if with_precompute:
            metas.append(AccountMeta(self.precompute_account(party), False, True))
        return self.ix(tag, b"", metas)

    def ix_close_stage(self, party, payer):
        return self.ix("close_stage", b"", [AccountMeta(payer.pubkey(), True, True),
                                            AccountMeta(stage_pda(party.identity, payer.pubkey())[0], False, True)])

    # ---- messages and staging ------------------------------------------------------------
    def message(self, party, kind, nonce=None, expiry=None, generation=None, network=NETWORK_ID, digest=None):
        nonce = self.sequence(party) if nonce is None else nonce
        generation = self.generation(party) if generation is None else generation
        expiry = self.slot() + 1000 if expiry is None else expiry
        return encode_message(kind, network, bytes(PROGRAM), bytes(party.owner.pubkey()), digest or party.digest,
                              generation, nonce, expiry), nonce, expiry

    def stage_signature(self, party, payer, signature, nonce, expiry, label="stage"):
        return [self.send(f"{label} fragment {i + 1}/4", [self.ix_fragment(party, payer, offset, nonce, expiry, signature)],
                          [payer]) for i, offset in enumerate(range(0, SIG_BYTES, FRAGMENT))]

    def sign(self, party, message, context=b""):
        return self.signer.sign(party.label, party.index, message, context)

    # ---- complete workflows ----------------------------------------------------------------
    def enroll(self, party, *, activate=True, payer=None):
        """Complete enrollment. Returns the list of outcomes, each asserted successful."""
        payer = payer or self.payer
        self.fund(party)
        steps = []

        def must(outcome):
            assert outcome.ok, (outcome.label, outcome.code, outcome.logs[-3:])
            steps.append(outcome)

        stage_exists = bool(self.data(stage_pda(party.identity, payer.pubkey())[0]))
        ixs = [self.ix_begin(party, payer)] + ([] if stage_exists else [self.ix_create_stage(party, payer)])
        must(self.send("begin + create stage" if not stage_exists else "begin", ixs, [payer, party.owner]))
        must(self.send("upload key 1/2", [self.ix_upload_key(party, 0, party.pk[:KEY_CHUNK])], [party.owner]))
        must(self.send("upload key 2/2 (seal)", [self.ix_upload_key(party, KEY_CHUNK, party.pk[KEY_CHUNK:])],
                       [party.owner]))
        must(self.send("precompute T1 (init, grow x3, derive 0-6)",
                       [self.ix_pre_init(party, payer)] + [self.ix_pre("pre_grow", party)] * 3
                       + [self.ix_pre("pre_derive", party, struct.pack("<HH", 0, 7))],
                       [payer, party.owner], budget=True))
        must(self.send("precompute T2 (derive 7-21)", [self.ix_pre("pre_derive", party, struct.pack("<HH", 7, 15))],
                       [party.owner], budget=True))
        must(self.send("precompute T3 (derive 22-36, finalize)",
                       [self.ix_pre("pre_derive", party, struct.pack("<HH", 22, 15)), self.ix_pre("pre_finalize", party)],
                       [party.owner], budget=True))
        if activate:
            message, nonce, expiry = self.message(party, MSG_ENROLLMENT_PROOF)
            signature = self.sign(party, message)
            for outcome in self.stage_signature(party, payer, signature, nonce, expiry, "proof"):
                must(outcome)
            must(self.send("activate (proof of possession)",
                           [self.ix_operation("activate", party, party.owner, payer)], [party.owner], verifying=True))
        return steps

    def authorize(self, party, kind, submitter=None, *, expiry=None, label=None):
        """Stage an ML-DSA authorization and submit the operation (Increment or Revoke)."""
        submitter = submitter or self.relayer
        if not self.data(stage_pda(party.identity, submitter.pubkey())[0]):
            created = self.send("create stage", [self.ix_create_stage(party, submitter)], [submitter])
            assert created.ok, created.code
        message, nonce, expiry = self.message(party, kind, expiry=expiry)
        signature = self.sign(party, message)
        uploads = self.stage_signature(party, submitter, signature, nonce, expiry, label or "authorization")
        assert all(u.ok for u in uploads), [u.code for u in uploads]
        tag = "increment" if kind == MSG_COUNTER_INCREMENT else "revoke"
        outcome = self.send(label or tag, [self.ix_operation(tag, party, submitter, submitter)], [submitter],
                            verifying=True)
        return uploads, outcome
