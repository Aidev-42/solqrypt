"""M5.6 P3: generate the test vectors of the TypeScript registry client (@solqrypt/registry).

Every expected value comes from the M5.5 Python reference (`../registry/registry_client.py`,
unchanged), from solders (PDA derivation) or from the sBPF v3 program running in LiteSVM:

  message-vectors-m56.json   8 new 162-byte message vectors (format of the M5.5 vectors)
  pda-vectors.json           300 PDA vectors (60 per account kind, 3 program ids)
  instruction-vectors.json   every instruction tag, from the Python builders, with inputs
  account-fixtures.json      account bytes after every step of a LiteSVM scenario on the v3
                             program, including every intermediate precomputation state
  interop-vectors.json       ML-DSA-65 keys, registry messages and signatures from m55-signer
                             (fips204 0.5.1), with corrupted copies that must not verify

Synthetic data only: keys come from fixed labels. The output is deterministic except the
ML-DSA signatures (m55-signer signs with fips204's hedged signing).

Usage: python make_client_vectors.py V3_BINARY SIGNER_BIN OUTPUT_DIR
"""
import hashlib
import json
import struct
import sys
from pathlib import Path

from solders.pubkey import Pubkey

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "registry"))
import registry_client as rc  # noqa: E402

DEVNET_NETWORK_ID = bytes.fromhex("ce59db5080fc2c6d3bcf7ca90712d3c2e5e6c28f27f0dfbb9953bdb0894c03ab")
ROLE = {(False, False): 0, (False, True): 1, (True, False): 2, (True, True): 3}


def label_bytes(label: str) -> bytes:
    return hashlib.sha256(("SolQrypt/M5.6/vector/" + label).encode()).digest()


def label_key(label: str) -> Pubkey:
    return Pubkey(label_bytes(label))


def message_vectors():
    program = bytes(label_key("program-a"))
    owner = bytes(rc.test_keypair("owner/vector/0").pubkey())
    digest = label_bytes("digest-a")
    cases = [
        ("devnet-enrollment-proof", 1, DEVNET_NETWORK_ID, program, owner, digest, 0, 0, 312_000_123),
        ("devnet-counter-increment", 2, DEVNET_NETWORK_ID, program, owner, digest, 0, 5, 312_000_456),
        ("devnet-revocation", 3, DEVNET_NETWORK_ID, program, owner, digest, 0, 9, 312_000_789),
        ("localnet-after-two-cancels", 1, rc.NETWORK_ID, bytes(rc.PROGRAM), owner, digest, 2, 0, 1400),
        ("localnet-high-nonce", 2, rc.NETWORK_ID, bytes(rc.PROGRAM), owner, digest, 1, 2**32 + 7, 2**33),
        ("devnet-max-generation", 3, DEVNET_NETWORK_ID, program, owner, digest, 2**64 - 2, 2**64 - 2, 2**64 - 1),
        ("devnet-zero-owner", 2, DEVNET_NETWORK_ID, program, bytes(32), digest, 0, 1, 1),
        ("alternate-network-revocation", 3, rc.ALT_NETWORK_ID, bytes(rc.PROGRAM), owner, label_bytes("digest-b"),
         4, 17, 99_999),
    ]
    vectors = []
    for name, kind, network, prog, own, dig, generation, nonce, expiry in cases:
        message = rc.encode_message(kind, network, prog, own, dig, generation, nonce, expiry)
        vectors.append({"name": name, "kind": kind, "network": network.hex(), "program": prog.hex(),
                        "owner": own.hex(), "keyDigest": dig.hex(), "generation": str(generation),
                        "nonce": str(nonce), "expiry": str(expiry), "encoded": message.hex(),
                        "sha256": hashlib.sha256(message).hexdigest()})
    return {"format": "solqrypt-m55-message-vectors/1", "messageBytes": 162,
            "layout": "domain 'SolQrypt' [0,8), type [8], version 1 [9], network [10,42), program [42,74), "
                      "owner [74,106), key digest [106,138), generation u64 LE [138,146), nonce u64 LE [146,154), "
                      "expiry u64 LE [154,162)",
            "source": "M5.6 make_client_vectors.py (registry_client.encode_message)",
            "vectors": vectors}


def pda_vectors():
    programs = [rc.PROGRAM, label_key("program-a"), label_key("program-b")]
    vectors = []
    for i in range(60):
        program = programs[i % 3]
        a, b = label_key(f"a/{i}"), label_key(f"b/{i}")
        digest = label_bytes(f"digest/{i}")
        generation = [0, 1, 2, 255, 256, 2**32, 2**64 - 1][i % 7]
        for kind, seeds, inputs in [
            ("identity", [rc.IDENTITY_SEED, bytes(a)], {"owner": str(a)}),
            ("key", [rc.KEY_SEED, bytes(a), struct.pack("<Q", generation)],
             {"identity": str(a), "generation": str(generation)}),
            ("stage", [rc.STAGE_SEED, bytes(a), bytes(b)], {"identity": str(a), "payer": str(b)}),
            ("counter", [rc.COUNTER_SEED, bytes(a)], {"identity": str(a)}),
            ("precompute", [rc.PRECOMPUTE_SEED, bytes(a), bytes(b), digest],
             {"identity": str(a), "key": str(b), "digest": digest.hex()}),
        ]:
            address, bump = Pubkey.find_program_address(seeds, program)
            vectors.append({"kind": kind, "programId": str(program), "inputs": inputs, "address": str(address),
                            "bump": bump})
    return {"format": "solqrypt-m56-pda-vectors/1", "source": "solders Pubkey.find_program_address",
            "vectors": vectors}


def ix_record(name, ix, inputs):
    return {"name": name, "programId": str(ix.program_id), "data": bytes(ix.data).hex(),
            "accounts": [{"address": str(m.pubkey), "role": ROLE[(m.is_signer, m.is_writable)]} for m in ix.accounts],
            "inputs": inputs}


def account_record(reg, address, label):
    data = reg.data(address)
    account = reg.vm.get_account(address)
    if not data:
        return {"label": label, "address": str(address), "exists": False}
    record = {"label": label, "address": str(address), "exists": True, "owner": str(account.owner),
              "lamports": str(account.lamports), "length": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    if len(data) > 4096:  # precomputation: header and key copy only; the derived region is not stored
        record["head"] = data[:256 + 1952].hex()
    else:
        record["data"] = data.hex()
    return record


class Scenario:
    """Runs the v3 program in LiteSVM and records accounts and Python-built instructions."""

    def __init__(self, binary, signer):
        self.reg = rc.Registry(binary, signer)
        self.signer = signer
        self.snapshots = []
        self.instructions = []

    def snap(self, party, step, stage_payer=None):
        reg = self.reg
        stage_payer = stage_payer or reg.payer
        accounts = {"identity": account_record(reg, party.identity, "identity")}
        state = reg.identity_state(party)
        if state["state"] != "ABSENT":
            accounts["key"] = account_record(reg, Pubkey.from_string(state["keyAccount"]), "key") \
                if state["keyAccount"] != str(Pubkey(bytes(32))) else {"label": "key", "exists": False}
            accounts["precompute"] = account_record(reg, Pubkey.from_string(state["precompute"]), "precompute") \
                if state["precompute"] != str(Pubkey(bytes(32))) else {"label": "precompute", "exists": False}
        accounts["stage"] = account_record(reg, rc.stage_pda(party.identity, stage_payer.pubkey())[0], "stage")
        accounts["counter"] = account_record(reg, rc.counter_pda(party.identity)[0], "counter")
        self.snapshots.append({"party": f"{party.label}/{party.index}", "owner": str(party.owner.pubkey()),
                               "payer": str(stage_payer.pubkey()), "step": step, "slot": reg.slot(),
                               "identityState": state["state"], "accounts": accounts})

    def must(self, outcome):
        assert outcome.ok, (outcome.label, outcome.code, outcome.logs[-3:])
        return outcome

    def record(self, name, ix, inputs):
        self.instructions.append(ix_record(name, ix, inputs))
        return ix

    def full(self, party):
        """Complete enrollment, counter, increment, revoke, close (records instructions)."""
        reg = self.reg
        self.reg.fund(party)
        payer = reg.payer
        owner = party.owner.pubkey()
        key = rc.key_pda(party.identity, 0)[0]
        stage = rc.stage_pda(party.identity, payer.pubkey())[0]
        self.snap(party, "absent")
        base = {"programId": str(rc.PROGRAM)}
        begin = self.record("begin", reg.ix_begin(party, payer),
                            {**base, "payer": str(payer.pubkey()), "owner": str(owner), "identity": str(party.identity),
                             "key": str(key)})
        create_stage = self.record("create-stage", reg.ix_create_stage(party, payer),
                                   {**base, "payer": str(payer.pubkey()), "identity": str(party.identity),
                                    "stage": str(stage)})
        self.must(reg.send("begin + create stage", [begin, create_stage], [payer, party.owner]))
        self.snap(party, "begin")
        for i, offset in enumerate((0, rc.KEY_CHUNK)):
            chunk = party.pk[offset:offset + rc.KEY_CHUNK]
            ix = self.record(f"upload-key-{i + 1}", reg.ix_upload_key(party, offset, chunk),
                             {**base, "owner": str(owner), "identity": str(party.identity), "key": str(key),
                              "offset": offset, "chunk": chunk.hex()})
            self.must(reg.send(f"upload {i + 1}", [ix], [party.owner]))
            self.snap(party, f"upload-key-{i + 1}")
        precompute = rc.precompute_pda(party.identity, key, party.digest)[0]
        managed = {**base, "owner": str(owner), "identity": str(party.identity), "key": str(key),
                   "precompute": str(precompute)}
        init = self.record("precompute-init", reg.ix_pre_init(party, payer), {**managed, "payer": str(payer.pubkey())})
        grow = self.record("precompute-grow", reg.ix_pre("pre_grow", party), managed)
        derive = self.record("precompute-derive-0-7", reg.ix_pre("pre_derive", party, struct.pack("<HH", 0, 7)),
                             {**managed, "start": 0, "count": 7})
        self.must(reg.send("T1", [init, grow, grow, grow, derive], [payer, party.owner], budget=True))
        self.snap(party, "precompute-t1")
        ix = self.record("precompute-derive-7-15", reg.ix_pre("pre_derive", party, struct.pack("<HH", 7, 15)),
                         {**managed, "start": 7, "count": 15})
        self.must(reg.send("T2", [ix], [party.owner], budget=True))
        self.snap(party, "precompute-t2")
        ix = self.record("precompute-derive-22-15", reg.ix_pre("pre_derive", party, struct.pack("<HH", 22, 15)),
                         {**managed, "start": 22, "count": 15})
        fin = self.record("precompute-finalize", reg.ix_pre("pre_finalize", party), managed)
        self.must(reg.send("T3", [ix, fin], [party.owner], budget=True))
        self.snap(party, "precompute-t3")
        message, nonce, expiry = reg.message(party, rc.MSG_ENROLLMENT_PROOF)
        signature = reg.sign(party, message)
        for i, offset in enumerate(range(0, rc.SIG_BYTES, rc.FRAGMENT)):
            ix = self.record(f"fragment-{i + 1}", reg.ix_fragment(party, payer, offset, nonce, expiry, signature),
                             {**base, "payer": str(payer.pubkey()), "identity": str(party.identity),
                              "stage": str(stage), "nonce": str(nonce), "expirySlot": str(expiry),
                              "signature": signature.hex(), "offset": offset})
            self.must(reg.send(f"fragment {i + 1}", [ix], [payer]))
            self.snap(party, f"proof-fragment-{i + 1}")
        op = {**base, "identity": str(party.identity), "key": str(key), "precompute": str(precompute),
              "stage": str(stage)}
        ix = self.record("activate", reg.ix_operation("activate", party, party.owner, payer),
                         {**op, "owner": str(owner)})
        self.must(reg.send("activate", [ix], [party.owner], verifying=True))
        self.snap(party, "active")
        counter = rc.counter_pda(party.identity)[0]
        ix = self.record("create-counter", reg.ix_create_counter(party, payer),
                         {**base, "payer": str(payer.pubkey()), "identity": str(party.identity),
                          "counter": str(counter)})
        self.must(reg.send("create counter", [ix], [payer]))
        self.snap(party, "counter-created")
        relayer = reg.relayer
        relayer_stage = rc.stage_pda(party.identity, relayer.pubkey())[0]
        uploads, outcome = reg.authorize(party, rc.MSG_COUNTER_INCREMENT, relayer)
        self.must(outcome)
        self.snap(party, "increment-1", relayer)
        self.record("increment", reg.ix_operation("increment", party, relayer, relayer),
                    {**op, "stage": str(relayer_stage), "submitter": str(relayer.pubkey()), "counter": str(counter)})
        uploads, outcome = reg.authorize(party, rc.MSG_REVOCATION, relayer)
        self.must(outcome)
        self.snap(party, "revoked", relayer)
        self.record("revoke", reg.ix_operation("revoke", party, relayer, relayer, counter=False),
                    {**op, "stage": str(relayer_stage), "submitter": str(relayer.pubkey())})
        ix = self.record("close-revoked", reg.ix_owner_close("close_revoked", party),
                         {**base, "owner": str(owner), "identity": str(party.identity), "key": str(key),
                          "precompute": str(precompute)})
        self.must(reg.send("close revoked", [ix], [party.owner]))
        self.snap(party, "closed-revoked", relayer)
        ix = self.record("close-stage", reg.ix_close_stage(party, relayer),
                         {**base, "payer": str(relayer.pubkey()), "stage": str(relayer_stage)})
        self.must(reg.send("close stage", [ix], [relayer]))
        self.snap(party, "stage-closed", relayer)

    def fine_precompute(self, party):
        """Every intermediate precomputation state, then a cancel (generation 1)."""
        reg = self.reg
        reg.fund(party)
        payer = reg.payer
        self.must(reg.send("begin", [reg.ix_begin(party, payer), reg.ix_create_stage(party, payer)],
                           [payer, party.owner]))
        for offset in (0, rc.KEY_CHUNK):
            self.must(reg.send("upload", [reg.ix_upload_key(party, offset, party.pk[offset:offset + rc.KEY_CHUNK])],
                               [party.owner]))
        self.snap(party, "sealed")
        self.must(reg.send("init", [reg.ix_pre_init(party, payer)], [payer, party.owner], budget=True))
        self.snap(party, "precompute-allocated-10240")
        for size in (20480, 30720):
            self.must(reg.send("grow", [reg.ix_pre("pre_grow", party)], [party.owner], budget=True))
            self.snap(party, f"precompute-allocated-{size}")
        self.must(reg.send("grow", [reg.ix_pre("pre_grow", party)], [party.owner], budget=True))
        self.snap(party, "precompute-deriving-0")
        for start, count in ((0, 3), (3, 4), (7, 15), (22, 15)):
            self.must(reg.send("derive", [reg.ix_pre("pre_derive", party, struct.pack("<HH", start, count))],
                               [party.owner], budget=True))
            self.snap(party, f"precompute-deriving-{start + count}")
        self.must(reg.send("finalize", [reg.ix_pre("pre_finalize", party)], [party.owner], budget=True))
        self.snap(party, "precompute-finalized")
        message, nonce, expiry = reg.message(party, rc.MSG_ENROLLMENT_PROOF)
        signature = reg.sign(party, message)
        stage = rc.stage_pda(party.identity, payer.pubkey())[0]
        self.must(reg.send("fragment 1", [reg.ix_fragment(party, payer, 0, nonce, expiry, signature)], [payer]))
        self.snap(party, "proof-partial-1")
        self.cancel = self.record(
            "cancel", reg.ix_owner_close("cancel", party),
            {"programId": str(rc.PROGRAM), "owner": str(party.owner.pubkey()), "identity": str(party.identity),
             "key": str(reg.key_account(party)), "precompute": str(reg.precompute_account(party))})
        self.must(reg.send("cancel", [self.cancel], [party.owner]))
        self.snap(party, "cancelled-generation-1")
        self.record("cancel-before-precompute", reg.ix_owner_close("cancel", party, with_precompute=False),
                    {"programId": str(rc.PROGRAM), "owner": str(party.owner.pubkey()),
                     "identity": str(party.identity), "key": str(reg.key_account(party))})
        del stage


def interop_vectors(signer):
    vectors = []
    for i in range(6):
        pk = signer.pubkey("interop", i)
        digest = rc.key_digest(pk)
        owner = rc.test_keypair(f"owner/interop/{i}").pubkey()
        network = DEVNET_NETWORK_ID if i % 2 else rc.NETWORK_ID
        message = rc.encode_message(1 + i % 3, network, bytes(rc.PROGRAM), bytes(owner), digest, i, 3 * i, 1000 + i)
        signature = signer.sign("interop", i, message)
        assert signer.verify(pk, message, signature)
        bad = bytearray(signature)
        bad[1000 + i] ^= 0x01
        assert not signer.verify(pk, message, bytes(bad))
        wrong_message = bytearray(message)
        wrong_message[150] ^= 0x01
        vectors.append({"name": f"interop-{i}", "publicKey": pk.hex(), "keyDigest": digest.hex(),
                        "message": message.hex(), "signature": signature.hex(),
                        "corruptedSignature": bytes(bad).hex(), "otherMessage": bytes(wrong_message).hex()})
    return {"format": "solqrypt-m56-interop-vectors/1",
            "source": "m55-signer (fips204 0.5.1, ML-DSA-65, empty context)", "vectors": vectors}


def main():
    binary, signer_bin, out = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
    out.mkdir(parents=True, exist_ok=True)
    signer = rc.Signer(signer_bin)
    scenario = Scenario(binary, signer)
    scenario.full(rc.Party(signer, "client-a", 0))
    scenario.fine_precompute(rc.Party(signer, "client-b", 0))
    documents = {
        "message-vectors-m56.json": message_vectors(),
        "pda-vectors.json": pda_vectors(),
        "instruction-vectors.json": {"format": "solqrypt-m56-instruction-vectors/1",
                                     "source": "registry_client.py builders (M5.5, unchanged)",
                                     "roles": "0 readonly, 1 writable, 2 readonly signer, 3 writable signer",
                                     "vectors": scenario.instructions},
        "account-fixtures.json": {"format": "solqrypt-m56-account-fixtures/1",
                                  "source": "LiteSVM (solders 0.29.0) running registry-v3-localnet.so",
                                  "binarySha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
                                  "programId": str(rc.PROGRAM),
                                  "note": "precomputation accounts store the 256-byte header and the key copy "
                                          "(head); the derived region is represented by its SHA-256 only",
                                  "snapshots": scenario.snapshots},
        "interop-vectors.json": interop_vectors(signer),
    }
    signer.close()
    for name, document in documents.items():
        (out / name).write_text(json.dumps(document, indent=1) + "\n")
    print(json.dumps({name: len(doc.get("vectors", doc.get("snapshots", []))) for name, doc in documents.items()}))


if __name__ == "__main__":
    main()
