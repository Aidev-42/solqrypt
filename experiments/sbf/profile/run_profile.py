"""M5.4.0 compute-unit profiling harness (LiteSVM through solders 0.29.0).

Experimental and local only: synthetic accounts, no network, no funds, no deployment.

For each input of the deterministic corpus (valid vectors and derived negative or
malformed inputs) it runs:

  * the original verification programs (target/local-sbf/verify.so and candidate.so,
    built by experiments/sbf/build.sh) through the same staged workflow as
    experiments/sbf/run.py: four uploads, then the verification instruction with a
    diagnostic budget, an ordinary 1,400,000 CU attempt and, for valid inputs, a replay;
  * the profiling programs (profile-reference.so, profile-candidate.so): no-op, library
    verification, segmented verification, calibration and kernels.

Every verdict is compared with the host reference (fips204 0.5.1, `m540-vectors check`).
Any disagreement stops the run. Measurements are written raw; nothing is adjusted.

Usage: python run_profile.py CORPUS.json VECTORS_BINARY OUTPUT.json
"""
import hashlib
import json
import statistics
import struct
import subprocess
import sys
from pathlib import Path

from solders.account import Account
from solders.compute_budget import ComputeBudget, set_compute_unit_limit
from solders.instruction import AccountMeta, Instruction
from solders.keypair import Keypair
from solders.litesvm import LiteSVM
from solders.pubkey import Pubkey
from solders.transaction import Transaction
from solders.transaction_metadata import FailedTransactionMetadata

if not __debug__:
    raise RuntimeError("Run without Python optimization")

ROOT = Path(__file__).resolve().parents[3]
SBF = ROOT / "target" / "local-sbf"
KEY_BYTES, SIG_BYTES, MSG_BYTES = 1952, 3309, 162
HINT_OFFSET, OMEGA, K = 48 + 5 * 640, 55, 6
DIAGNOSTIC_LIMIT, ORDINARY_LIMIT = 5_000_000, 1_400_000

CATEGORIES = [
    "prefix", "sig_decode", "z_norm", "tr_hash_pk", "mu_hash", "ntt_z", "expand_setup",
    "challenge", "ntt_c", "expand_a", "row_az", "t1_unpack", "ntt_t1", "mul_c_t1",
    "sub_reduce", "invntt", "caddq", "hint_decode", "use_hint", "w1_pack", "final_hash",
    "compare", "cleanup_zeroize", "row_seed",
]
KERNELS = [
    "baseline", "keccak_f1600", "poly_uniform", "shake256_pk", "challenge", "ntt", "invntt",
    "pointwise", "polyz_unpack", "poly_chknorm", "t1_unpack", "hint_unpack", "use_hint",
    "w1_pack", "reduce", "zeroize_a", "final_hash",
]
KERNEL_COUNTS = (0, 4, 16)
CALIBRATION_COUNTS = (0, 1, 2, 8, 32, 128)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def stats(values):
    values = list(values)
    return {
        "n": len(values),
        "min": min(values),
        "max": max(values),
        "median": statistics.median(values),
        "mean": statistics.fmean(values),
        "stdevSample": statistics.stdev(values) if len(values) > 1 else 0.0,
    }


# ---------------------------------------------------------------------------------------
# Inputs: valid vectors and derived negative or malformed inputs
# ---------------------------------------------------------------------------------------
def hint_counts(sig: bytes):
    return list(sig[HINT_OFFSET + OMEGA:HINT_OFFSET + OMEGA + K])


def variants(vector, other_key: bytes):
    """Yield (kind, key, message, signature, nonce, expiry). Only bytes are changed."""
    pk = bytes.fromhex(vector["key"])
    msg = bytes.fromhex(vector["message"])
    sig = bytes.fromhex(vector["signature"])
    nonce, expiry = vector["nonce"], vector["expiry"]
    yield "valid", pk, msg, sig, nonce, expiry
    s = bytearray(sig); s[0] ^= 1
    yield "tamper_ctilde", pk, msg, bytes(s), nonce, expiry
    s = bytearray(sig); s[48 + 1000] ^= 1
    yield "tamper_z", pk, msg, bytes(s), nonce, expiry
    # First z coefficient packed as 0, i.e. z = gamma1 = 2^19 >= gamma1 - beta: norm check.
    s = bytearray(sig); s[48] = 0; s[49] = 0; s[50] &= 0xF0
    yield "z_out_of_bound", pk, msg, bytes(s), nonce, expiry
    # Hint counts are cumulative and must not exceed omega (malformed encoding).
    s = bytearray(sig); s[HINT_OFFSET + OMEGA + K - 1] = OMEGA + 1
    yield "hint_count_over_omega", pk, msg, bytes(s), nonce, expiry
    counts = hint_counts(sig)
    previous = 0
    for row, end in enumerate(counts):
        if end - previous >= 2:
            s = bytearray(sig)
            a, b = HINT_OFFSET + previous, HINT_OFFSET + previous + 1
            s[a], s[b] = s[b], s[a]
            yield "hint_indices_unordered", pk, msg, bytes(s), nonce, expiry
            break
        previous = end
    if counts[-1] < OMEGA:
        s = bytearray(sig); s[HINT_OFFSET + OMEGA - 1] = 1
        yield "hint_nonzero_padding", pk, msg, bytes(s), nonce, expiry
    yield "wrong_key", other_key, msg, sig, nonce, expiry
    m = bytearray(msg); m[154] ^= 1
    yield "wrong_message", pk, bytes(m), sig, nonce, expiry ^ 1


def host_verdicts(binary, inputs):
    text = "".join(f"{pk.hex()} {msg.hex()} {sig.hex()}\n" for _, pk, msg, sig, *_ in inputs)
    out = subprocess.run([binary, "check"], input=text, capture_output=True, text=True, check=True)
    verdicts = [line == "1" for line in out.stdout.split()]
    assert len(verdicts) == len(inputs)
    return verdicts


# ---------------------------------------------------------------------------------------
# Original programs: staged workflow, as in experiments/sbf/run.py
# ---------------------------------------------------------------------------------------
PROGRAM, KEY, COUNTER, STAGE = [Pubkey(bytes([i]) * 32) for i in range(2, 6)]


def workflow(binary: Path, pk, sig, nonce, expiry, limit, *, replay=False):
    vm = LiteSVM()
    if limit != ORDINARY_LIMIT:
        budget = ComputeBudget(True)
        budget.compute_unit_limit = limit
        vm = vm.with_compute_budget(budget)
    vm.warp_to_slot(100)
    vm.add_program_from_file(PROGRAM, str(binary))
    payer = Keypair()
    vm.airdrop(payer.pubkey(), 1_000_000_000)

    def put(address, data):
        vm.set_account(address, Account(vm.minimum_balance_for_rent_exemption(len(data)), data, PROGRAM))

    header = b"SQ01" + bytes(payer.pubkey()) + bytes(COUNTER) + bytes(KEY) + struct.pack("<QQ", nonce, expiry)
    put(KEY, pk)
    put(COUNTER, struct.pack("<Q", nonce))
    put(STAGE, header + bytes(3311))
    metas = [AccountMeta(payer.pubkey(), True, True), AccountMeta(STAGE, False, True),
             AccountMeta(COUNTER, False, True), AccountMeta(KEY, False, False)]

    def send(instructions):
        vm.expire_blockhash()
        tx = Transaction.new_signed_with_payer(instructions, payer.pubkey(), [payer], vm.latest_blockhash())
        tx.verify()
        return tx, vm.send_transaction(tx)

    uploads = []
    for offset in range(0, SIG_BYTES, 943):
        body = struct.pack("<BHQQ", int(offset == 2829), offset, nonce, expiry) + sig[offset:offset + 943]
        tx, result = send([Instruction(PROGRAM, body, metas)])
        assert not isinstance(result, FailedTransactionMetadata), str(result)
        uploads.append({"wireBytes": len(bytes(tx)), "cu": result.compute_units_consumed()})
    assert vm.get_account(STAGE).data[118:] == sig

    tx, result = send([set_compute_unit_limit(ORDINARY_LIMIT), Instruction(PROGRAM, bytes([2]), metas)])
    failed = isinstance(result, FailedTransactionMetadata)
    meta = result.meta() if failed else result
    logs = "\n".join(meta.logs())
    if not failed:
        outcome = "verified"
    elif "exceeded CUs meter" in logs:
        outcome = "budget exhausted"
    elif "custom program error: 0x41" in logs:
        outcome = "invalid signature"
    else:
        raise AssertionError(f"unexpected failure: {logs}")
    counter = int.from_bytes(vm.get_account(COUNTER).data, "little")
    assert counter == (nonce + 1 if outcome == "verified" else nonce), (outcome, counter)
    assert vm.get_account(KEY).data == pk
    record = {"uploads": uploads, "verifyWireBytes": len(bytes(tx)), "verifyCu": meta.compute_units_consumed(),
              "outcome": outcome, "counter": counter}
    if replay and outcome == "verified":
        _, again = send([set_compute_unit_limit(ORDINARY_LIMIT), Instruction(PROGRAM, bytes([2]), metas)])
        assert isinstance(again, FailedTransactionMetadata)
        assert any("invalid account data" in line for line in again.meta().logs())
        assert int.from_bytes(vm.get_account(COUNTER).data, "little") == nonce + 1
        record["replayRejected"] = True
    return record


# ---------------------------------------------------------------------------------------
# Profiling programs
# ---------------------------------------------------------------------------------------
# agave-feature-set 4.1.1: remaining_compute_units_syscall_enabled.
REMAINING_CU_FEATURE = Pubkey.from_string("5TuppMutoyzhUSfuYdhgzD47F92GL1g89KpCZQKqedxP")


class Profiler:
    PROGRAM = Pubkey(bytes([7]) * 32)
    KEY = Pubkey(bytes([8]) * 32)
    SIG = Pubkey(bytes([9]) * 32)

    def __init__(self, binary: Path, marks_enabled: bool = True):
        budget = ComputeBudget(True)
        budget.compute_unit_limit = DIAGNOSTIC_LIMIT
        vm = LiteSVM()
        if marks_enabled:
            # The marks use the sol_remaining_compute_units syscall. litesvm registers it only
            # when the remaining_compute_units_syscall_enabled feature is active, and that
            # feature is not in litesvm's mainnet feature list, which LiteSVM() uses. This VM
            # activates that one feature on top of the mainnet set, then rebuilds the program
            # runtime environment (with_builtins) before the budget override, in the same
            # order LiteSVM() uses. Library CU under this VM is compared with the unmodified
            # VM (marks_enabled=False) in the results, to show the feature changes nothing else.
            features = LiteSVM.mainnet_feature_set()
            features.activate(REMAINING_CU_FEATURE, 0)
            vm = vm.with_feature_set(features).with_builtins()
        self.marks_enabled = marks_enabled
        self.vm = vm.with_compute_budget(budget)
        self.vm.add_program_from_file(self.PROGRAM, str(binary))
        self.payer = Keypair()
        self.vm.airdrop(self.payer.pubkey(), 1_000_000_000)

    def put(self, address, data):
        self.vm.set_account(address, Account(self.vm.minimum_balance_for_rent_exemption(len(data)), data, self.PROGRAM))

    def run(self, tag, pk, msg, sig, kernel=0, count=0):
        self.put(self.KEY, pk)
        self.put(self.SIG, sig)
        data = bytes([tag, kernel]) + struct.pack("<H", count) + msg
        metas = [AccountMeta(self.KEY, False, False), AccountMeta(self.SIG, False, False)]
        self.vm.expire_blockhash()
        tx = Transaction.new_signed_with_payer([Instruction(self.PROGRAM, data, metas)], self.payer.pubkey(),
                                               [self.payer], self.vm.latest_blockhash())
        result = self.vm.send_transaction(tx)
        assert not isinstance(result, FailedTransactionMetadata), str(result)
        raw = bytes(result.return_data().data)
        assert len(raw) == 320, len(raw)
        units = struct.unpack_from("<24Q", raw, 4)
        counts = struct.unpack_from("<24I", raw, 196)
        first, last = struct.unpack_from("<QQ", raw, 292)
        return {
            "cu": result.compute_units_consumed(),
            "result": struct.unpack_from("<i", raw, 0)[0],
            "units": list(units),
            "counts": list(counts),
            "first": first,
            "last": last,
            "marks": struct.unpack_from("<I", raw, 308)[0],
            "fold": struct.unpack_from("<Q", raw, 312)[0],
        }


def main():
    corpus_path, vectors_binary, output_path = sys.argv[1:4]
    corpus_bytes = Path(corpus_path).read_bytes()
    corpus = json.loads(corpus_bytes)
    vectors = corpus["vectors"]
    assert len(vectors) >= 25
    binaries = {name: SBF / f"{name}.so" for name in
                ("stage", "verify", "candidate", "profile-reference", "profile-candidate")}
    report = {
        "format": "solqrypt-m540-results/1",
        "corpus": {"path": Path(corpus_path).name, "sha256": sha256(corpus_bytes), "vectors": len(vectors)},
        "binaries": {name: {"sha256": sha256(path.read_bytes()), "bytes": path.stat().st_size}
                     for name, path in binaries.items()},
        "limits": {"diagnostic": DIAGNOSTIC_LIMIT, "ordinary": ORDINARY_LIMIT},
        "profileVm": {"base": "LiteSVM() mainnet feature set (litesvm 0.15.2 via solders 0.29.0)",
                      "extraFeatures": [str(REMAINING_CU_FEATURE)],
                      "originalProgramsVm": "LiteSVM() unmodified"},
    }

    # Inputs and host verdicts.
    inputs = []
    for index, vector in enumerate(vectors):
        other = bytes.fromhex(vectors[(index + 1) % len(vectors)]["key"])
        for kind, pk, msg, sig, nonce, expiry in variants(vector, other):
            inputs.append((kind, pk, msg, sig, nonce, expiry, vector["id"]))
    verdicts = host_verdicts(vectors_binary, inputs)
    for (kind, *_), verdict in zip(inputs, verdicts):
        assert verdict == (kind == "valid"), (kind, verdict)
    report["inputs"] = [{"vector": vid, "kind": kind, "keySha256": sha256(pk), "messageSha256": sha256(msg),
                         "signatureSha256": sha256(sig), "hostAccepts": verdict}
                        for (kind, pk, msg, sig, _, _, vid), verdict in zip(inputs, verdicts)]

    # Original programs: staged workflow on every input.
    original = {}
    for name in ("verify", "candidate"):
        rows = []
        for (kind, pk, msg, sig, nonce, expiry, vid), verdict in zip(inputs, verdicts):
            record = workflow(binaries[name], pk, sig, nonce, expiry, DIAGNOSTIC_LIMIT, replay=True)
            expected = "verified" if verdict else "invalid signature"
            assert record["outcome"] == expected, (name, vid, kind, record["outcome"])
            row = {"vector": vid, "kind": kind, **record}
            if kind == "valid":
                ordinary = workflow(binaries[name], pk, sig, nonce, expiry, ORDINARY_LIMIT)
                row["ordinaryBudget"] = {"outcome": ordinary["outcome"], "cu": ordinary["verifyCu"]}
            rows.append(row)
        original[name] = rows
    staging_only = []
    for (kind, pk, msg, sig, nonce, expiry, vid) in inputs:
        if kind == "valid":
            vm_rows = workflow_stage_only(binaries["stage"], pk, sig, nonce, expiry)
            staging_only.append({"vector": vid, "uploads": vm_rows})
    report["original"] = original
    report["stageProgramUploads"] = staging_only

    # Profiling programs.
    profiles = {}
    for name in ("profile-reference", "profile-candidate"):
        profiler = Profiler(binaries[name])
        rows = []
        for (kind, pk, msg, sig, nonce, expiry, vid), verdict in zip(inputs, verdicts):
            noop = profiler.run(0, pk, msg, sig)
            library = profiler.run(1, pk, msg, sig)
            segmented = profiler.run(2, pk, msg, sig)
            # Equivalence: library, segmented copy and host must agree on every input.
            assert (library["result"] == 0) == verdict, (name, vid, kind, library["result"])
            assert segmented["result"] == library["result"], (name, vid, kind, segmented["result"], library["result"])
            rows.append({"vector": vid, "kind": kind, "noopCu": noop["cu"], "libraryCu": library["cu"],
                         "libraryResult": library["result"], "segmentedCu": segmented["cu"],
                         "segmentedResult": segmented["result"], "units": segmented["units"],
                         "counts": segmented["counts"], "first": segmented["first"], "last": segmented["last"],
                         "marks": segmented["marks"]})
        # Control: library CU in the unmodified VM (no extra feature) on every valid input.
        plain = Profiler(binaries[name], marks_enabled=False)
        control = []
        for (kind, pk, msg, sig, nonce, expiry, vid), row in zip(inputs, rows):
            if kind == "valid":
                out = plain.run(1, pk, msg, sig)
                control.append({"vector": vid, "plainVmLibraryCu": out["cu"], "profileVmLibraryCu": row["libraryCu"]})
        pk, msg, sig = (bytes.fromhex(vectors[0][k]) for k in ("key", "message", "signature"))
        calibration = []
        for count in CALIBRATION_COUNTS:
            out = profiler.run(3, pk, msg, sig, count=count)
            calibration.append({"marks": count, "cu": out["cu"], "deltaUnits": out["units"][0],
                                "deltaCount": out["counts"][0]})
        kernels = []
        for vector in vectors[:5]:
            pk, msg, sig = (bytes.fromhex(vector[k]) for k in ("key", "message", "signature"))
            for kid, kname in enumerate(KERNELS):
                runs = {count: profiler.run(4, pk, msg, sig, kernel=kid, count=count) for count in KERNEL_COUNTS}
                for out in runs.values():
                    assert out["result"] == 0, (kname, out["result"])
                kernels.append({"vector": vector["id"], "kernel": kname,
                                "cu": {str(c): r["cu"] for c, r in runs.items()},
                                "fold": {str(c): r["fold"] for c, r in runs.items()}})
        profiles[name] = {"rows": rows, "vmControl": control, "calibration": calibration, "kernels": kernels}
    report["profiles"] = profiles
    report["categories"] = CATEGORIES
    report["kernelCounts"] = list(KERNEL_COUNTS)
    Path(output_path).write_text(json.dumps(report, indent=1) + "\n")
    print(json.dumps({"inputs": len(inputs), "valid": sum(verdicts), "output": output_path}))


def workflow_stage_only(binary: Path, pk, sig, nonce, expiry):
    """Uploads only, with the staging-only program stage.so (historical 1740 CU figure)."""
    vm = LiteSVM()
    vm.warp_to_slot(100)
    vm.add_program_from_file(PROGRAM, str(binary))
    payer = Keypair()
    vm.airdrop(payer.pubkey(), 1_000_000_000)
    for address, data in ((KEY, pk), (COUNTER, struct.pack("<Q", nonce)),
                          (STAGE, b"SQ01" + bytes(payer.pubkey()) + bytes(COUNTER) + bytes(KEY)
                           + struct.pack("<QQ", nonce, expiry) + bytes(3311))):
        vm.set_account(address, Account(vm.minimum_balance_for_rent_exemption(len(data)), data, PROGRAM))
    metas = [AccountMeta(payer.pubkey(), True, True), AccountMeta(STAGE, False, True),
             AccountMeta(COUNTER, False, True), AccountMeta(KEY, False, False)]
    rows = []
    for offset in range(0, SIG_BYTES, 943):
        body = struct.pack("<BHQQ", int(offset == 2829), offset, nonce, expiry) + sig[offset:offset + 943]
        vm.expire_blockhash()
        tx = Transaction.new_signed_with_payer([Instruction(PROGRAM, body, metas)], payer.pubkey(), [payer],
                                               vm.latest_blockhash())
        result = vm.send_transaction(tx)
        assert not isinstance(result, FailedTransactionMetadata), str(result)
        rows.append({"wireBytes": len(bytes(tx)), "cu": result.compute_units_consumed()})
    assert vm.get_account(STAGE).data[118:] == sig
    return rows


if __name__ == "__main__":
    main()
