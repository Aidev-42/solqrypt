"""M5.6 P1 harness: sBPF v3 runtime compatibility probe and first measurements (LiteSVM).

Experimental and local only: synthetic identities, no network, no funds, no deployment.
Every transaction is a legacy transaction asserted to be at most 1,232 serialized bytes;
precomputation and ML-DSA verification transactions request 1,400,000 CU and are asserted
to stay within it (registry_client.Registry.send).

Sections:
  A. Runtime probe:
     A1 every v3 binary loads and executes in LiteSVM (static syscalls, sBPF v3 ELF);
     A2 deployment through the upgradeable loader (buffer, write, deploy) of the v3 binary
        and, for comparison, of the M5.5 sBPF v1 binary; outcome recorded as observed;
     A3 heap bound probe: a verification that reads one byte past the 32 KiB heap must fail
        with an access violation (proves the mapped heap size and the region's end);
     A4 scratch guard build: complete enrollment and operations succeed, so every
        verification left the scratch zeroized and the guard bytes after it untouched;
        malformed proofs are still rejected with Custom(65).
  B. 25 synthetic identities on the acceptance build (registry-v3-localnet.so), with the
     M5.5 identity workflow (run_registry.identity_run, unchanged): enrollment, 8 malformed
     proofs and 1 context-signed proof per identity compared with fips204, activation,
     counter, 3 increments, replay, revocation, post-revocation checks, CloseRevoked.
  C. Replay gates (amendment 5), per identity: the stage consumed by a successful increment
     is resubmitted without upload (StageIncomplete: consumed stage); the previously
     accepted authorization is uploaded again byte for byte, with its original nonce and
     expiry (NonceMismatch: actual nonce replay); the same signature staged under the
     current nonce is rejected by ML-DSA verification (Custom 65: the signature is bound to
     its nonce).
  D. Network binding: the Devnet build accepts a proof signed for the Devnet network
     identity and rejects one signed for 01..01; the localnet build does the opposite.

Usage: python run_registry_v3.py SIGNER_BIN OUTPUT.json [IDENTITIES]
"""
import hashlib
import json
import statistics
import struct
import sys
from pathlib import Path

from solders.instruction import AccountMeta, Instruction
from solders.keypair import Keypair
from solders.litesvm import LiteSVM
from solders.pubkey import Pubkey
from solders.system_program import CreateAccountParams, create_account
from solders.transaction import Transaction
from solders.transaction_metadata import FailedTransactionMetadata

if not __debug__:
    raise RuntimeError("Run without Python optimization")

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SBF = ROOT / "target" / "local-sbf"
sys.path.insert(0, str(HERE.parent / "registry"))
sys.path.insert(0, str(HERE.parent / "profile"))
import registry_client as rc  # noqa: E402
import run_registry as m55  # noqa: E402

E = rc.E
DEVNET_NETWORK_ID = bytes.fromhex("ce59db5080fc2c6d3bcf7ca90712d3c2e5e6c28f27f0dfbb9953bdb0894c03ab")
LOADER_V3 = Pubkey.from_string("BPFLoaderUpgradeab1e11111111111111111111111")
SYSVAR_RENT = Pubkey.from_string("SysvarRent111111111111111111111111111111111")
SYSVAR_CLOCK = Pubkey.from_string("SysvarC1ock11111111111111111111111111111111")
BINARIES = {name: SBF / f"registry-v3-{name}.so" for name in ("localnet", "devnet", "altnet", "guard", "boundprobe")}
M55_V1 = SBF / "registry-reference.so"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def stats(values):
    values = list(values)
    return {"n": len(values), "min": min(values), "max": max(values), "median": statistics.median(values),
            "mean": round(statistics.fmean(values), 1)}


# ---------------------------------------------------------------------------------------
# A. Runtime probe
# ---------------------------------------------------------------------------------------
def probe_load(signer):
    rows = []
    for name, path in BINARIES.items():
        reg = rc.Registry(path, signer)
        out = reg.send("unsupported tag 0x2e", [reg.ix("rotate", b"", [])], [reg.payer])
        rows.append({"binary": path.name, "loads": True, "executes": out.code == E["Unsupported"], "code": out.code,
                     "cu": out.cu})
        assert out.code == E["Unsupported"], (name, out.code)
    return rows


def send_raw(vm, ixs, signers):
    vm.expire_blockhash()
    tx = Transaction.new_signed_with_payer(ixs, signers[0].pubkey(), signers, vm.latest_blockhash())
    assert len(bytes(tx)) <= rc.MAX_TX_BYTES
    result = vm.send_transaction(tx)
    failed = isinstance(result, FailedTransactionMetadata)
    meta = result.meta() if failed else result
    return (not failed), (str(result.err()) if failed else "OK"), list(meta.logs())


def deploy_via_loader(path: Path):
    """Deploy an ELF with loader-v3 instructions (InitializeBuffer, Write, DeployWithMaxDataLen)."""
    elf = path.read_bytes()
    vm = LiteSVM()
    payer, buffer, program = Keypair(), Keypair(), Keypair()
    vm.airdrop(payer.pubkey(), 50_000_000_000)
    buffer_len = 37 + len(elf)
    ok, err, _ = send_raw(vm, [create_account(CreateAccountParams(
        from_pubkey=payer.pubkey(), to_pubkey=buffer.pubkey(), lamports=vm.minimum_balance_for_rent_exemption(buffer_len),
        space=buffer_len, owner=LOADER_V3)), Instruction(LOADER_V3, struct.pack("<I", 0), [
            AccountMeta(buffer.pubkey(), False, True), AccountMeta(payer.pubkey(), False, False)])], [payer, buffer])
    assert ok, err
    chunk = 1000
    writes = 0
    for offset in range(0, len(elf), chunk):
        part = elf[offset:offset + chunk]
        data = struct.pack("<IIQ", 1, offset, len(part)) + part
        ok, err, _ = send_raw(vm, [Instruction(LOADER_V3, data, [
            AccountMeta(buffer.pubkey(), False, True), AccountMeta(payer.pubkey(), True, False)])], [payer])
        assert ok, err
        writes += 1
    programdata, _ = Pubkey.find_program_address([bytes(program.pubkey())], LOADER_V3)
    ok, err, logs = send_raw(vm, [create_account(CreateAccountParams(
        from_pubkey=payer.pubkey(), to_pubkey=program.pubkey(), lamports=vm.minimum_balance_for_rent_exemption(36),
        space=36, owner=LOADER_V3)), Instruction(LOADER_V3, struct.pack("<IQ", 2, len(elf)), [
            AccountMeta(payer.pubkey(), True, True), AccountMeta(programdata, False, True),
            AccountMeta(program.pubkey(), False, True), AccountMeta(buffer.pubkey(), False, True),
            AccountMeta(SYSVAR_RENT, False, False), AccountMeta(SYSVAR_CLOCK, False, False),
            AccountMeta(rc.SYSTEM, False, False), AccountMeta(payer.pubkey(), True, False)])], [payer, program])
    result = {"binary": path.name, "elfBytes": len(elf), "writeTransactions": writes, "deployed": ok, "error": err,
              "loaderLogs": [line for line in logs if "BPFLoader" in line or "sbpf" in line.lower()][-4:]}
    if ok:
        vm.warp_to_slot(vm.get_clock().slot + 2)
        call_ok, call_err, _ = send_raw(vm, [Instruction(program.pubkey(), bytes([0x2e]), [])], [payer])
        result["invocation"] = call_err
    return result


def probe_bound(signer):
    reg = rc.Registry(BINARIES["boundprobe"], signer)
    party = rc.Party(signer, "p1-bound", 0)
    reg.enroll(party, activate=False)
    message, nonce, expiry = reg.message(party, rc.MSG_ENROLLMENT_PROOF)
    for upload in reg.stage_signature(party, reg.payer, reg.sign(party, message), nonce, expiry, "proof"):
        assert upload.ok
    out = reg.send("activate (bound probe)", [reg.ix_operation("activate", party, party.owner, reg.payer)],
                   [party.owner], verifying=True)
    violation = [line for line in out.logs if "Access violation" in line or "access violation" in line.lower()]
    assert not out.ok and violation, (out.code, out.logs[-3:])
    return {"binary": BINARIES["boundprobe"].name, "result": out.code, "log": violation[-1][:200],
            "identityState": reg.identity_state(party)["state"]}


def probe_guard(signer):
    reg = rc.Registry(BINARIES["guard"], signer)
    party = rc.Party(signer, "p1-guard", 0)
    reg.enroll(party, activate=False)
    message, nonce, expiry = reg.message(party, rc.MSG_ENROLLMENT_PROOF)
    good = reg.sign(party, message)
    bad = bytearray(good)
    bad[0] ^= 1
    outcomes = []
    for label, sig in (("malformed proof (tampered c)", bytes(bad)), ("valid proof", good)):
        for upload in reg.stage_signature(party, reg.payer, sig, nonce, expiry, "proof"):
            assert upload.ok
        outcomes.append(reg.send(label, [reg.ix_operation("activate", party, party.owner, reg.payer)], [party.owner],
                                 verifying=True))
    assert outcomes[0].code == E["InvalidSignature"] and outcomes[1].ok, [o.code for o in outcomes]
    assert reg.send("counter", [reg.ix_create_counter(party)], [reg.payer]).ok
    for _ in range(3):
        _, op = reg.authorize(party, rc.MSG_COUNTER_INCREMENT)
        outcomes.append(op)
        assert op.ok, op.code
    _, op = reg.authorize(party, rc.MSG_REVOCATION)
    outcomes.append(op)
    assert op.ok
    return {"binary": BINARIES["guard"].name, "operations": [{"step": o.label, "code": o.code, "cu": o.cu}
                                                              for o in outcomes]}


# ---------------------------------------------------------------------------------------
# C. Replay gates
# ---------------------------------------------------------------------------------------
def replay_gates(signer, count):
    reg = rc.Registry(BINARIES["localnet"], signer)
    rows = []
    for index in range(count):
        party = rc.Party(signer, "p1-replay", index)
        reg.enroll(party)
        assert reg.send("counter", [reg.ix_create_counter(party)], [reg.payer]).ok
        if not reg.data(rc.stage_pda(party.identity, reg.relayer.pubkey())[0]):
            assert reg.send("stage", [reg.ix_create_stage(party, reg.relayer)], [reg.relayer]).ok
        message, nonce, expiry = reg.message(party, rc.MSG_COUNTER_INCREMENT)
        accepted = reg.sign(party, message)
        for upload in reg.stage_signature(party, reg.relayer, accepted, nonce, expiry, "increment"):
            assert upload.ok
        ix = reg.ix_operation("increment", party, reg.relayer, reg.relayer)
        first = reg.send("increment (accepted)", [ix], [reg.relayer], verifying=True)
        assert first.ok
        consumed = reg.send("resubmit consumed stage", [ix], [reg.relayer], verifying=True)
        uploads = reg.stage_signature(party, reg.relayer, accepted, nonce, expiry, "re-upload accepted authorization")
        assert all(u.ok for u in uploads), [u.code for u in uploads]
        replay = reg.send("replay accepted authorization", [ix], [reg.relayer], verifying=True)
        uploads = reg.stage_signature(party, reg.relayer, accepted, nonce + 1, expiry, "same signature, current nonce")
        assert all(u.ok for u in uploads)
        rebound = reg.send("accepted signature under current nonce", [ix], [reg.relayer], verifying=True)
        counter = struct.unpack_from("<Q", reg.data(rc.counter_pda(party.identity)[0]), 40)[0]
        row = {"identity": index, "consumedStage": consumed.code, "nonceReplay": replay.code,
               "signatureUnderCurrentNonce": rebound.code, "counterAfter": counter, "sequenceAfter": reg.sequence(party),
               "replayCu": replay.cu, "reboundCu": rebound.cu}
        assert (consumed.code, replay.code, rebound.code) == (E["StageIncomplete"], E["NonceMismatch"],
                                                              E["InvalidSignature"]), row
        assert counter == 1 and reg.sequence(party) == 2, row
        rows.append(row)
    return rows


# ---------------------------------------------------------------------------------------
# D. Network binding
# ---------------------------------------------------------------------------------------
def network_binding(signer):
    rows = []
    for build, accepted_id, rejected_id in (("devnet", DEVNET_NETWORK_ID, rc.NETWORK_ID),
                                             ("localnet", rc.NETWORK_ID, DEVNET_NETWORK_ID)):
        reg = rc.Registry(BINARIES[build], signer)
        party = rc.Party(signer, f"p1-network-{build}", 0)
        reg.enroll(party, activate=False)
        results = {}
        for label, network in (("rejected", rejected_id), ("accepted", accepted_id)):
            message, nonce, expiry = reg.message(party, rc.MSG_ENROLLMENT_PROOF, network=network)
            for upload in reg.stage_signature(party, reg.payer, reg.sign(party, message), nonce, expiry, "proof"):
                assert upload.ok
            out = reg.send(f"activate ({label} network id)", [reg.ix_operation("activate", party, party.owner, reg.payer)],
                           [party.owner], verifying=True)
            results[label] = {"networkId": network.hex(), "code": out.code, "cu": out.cu}
        assert results["rejected"]["code"] == E["InvalidSignature"] and results["accepted"]["code"] == "OK", results
        rows.append({"build": build, **results})
    return rows


# ---------------------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------------------
def summarize(rows, replay_rows, guard, network):
    steps = {}
    for row in rows:
        for record in row["enrollment"]:
            steps.setdefault(record["step"], []).append(record)
    verification = [r["cu"] for row in rows for r in row["enrollment"] if r["verification"]]
    verification += [i["operation"]["cu"] for row in rows for i in row["increments"]]
    verification += [row["revocation"]["operation"]["cu"] for row in rows]
    verification += [n["cu"] for row in rows for n in row["malformedProofs"] if n["applicable"]]
    verification += [row["contextSigned"]["cu"] for row in rows]
    verification += [r["replayCu"] for r in replay_rows] + [r["reboundCu"] for r in replay_rows]
    verification += [n[k]["cu"] for n in network for k in ("accepted", "rejected")]
    guard_cu = [o["cu"] for o in guard["operations"]]
    precompute = [r["cu"] for row in rows for r in row["enrollment"] if r["step"].startswith("precompute")]
    all_records = [r for row in rows for r in row["enrollment"]] + [
        i["operation"] for row in rows for i in row["increments"]] + [
        u for row in rows for i in row["increments"] for u in i["uploads"]]
    increment = [i["operation"]["cu"] for row in rows for i in row["increments"]]
    heaviest = max(verification + precompute)
    return {
        "enrollmentSteps": {k: {"cu": stats(r["cu"] for r in v), "bytes": max(r["bytes"] for r in v)} for k, v in steps.items()},
        "enrollmentTotalCu": stats(row["enrollmentTotals"]["cu"] for row in rows),
        "incrementVerifyCu": stats(increment),
        "activateVerifyCu": stats(r["cu"] for row in rows for r in row["enrollment"] if r["step"] == "activate (proof of possession)"),
        "revokeVerifyCu": stats(row["revocation"]["operation"]["cu"] for row in rows),
        "allVerificationCu": stats(verification),
        "precomputeCu": stats(precompute),
        "maxTransactionCu": heaviest,
        "remainingMarginCu": rc.LIMIT - heaviest,
        "maxVerificationCu": max(verification),
        "remainingMarginVerificationCu": rc.LIMIT - max(verification),
        "diagnosticGuardBuildMaxCu": max(guard_cu),
        "diagnosticGuardBuildMarginCu": rc.LIMIT - max(guard_cu),
        "maxTransactionBytes": max(r["bytes"] for r in all_records),
        "scope": "acceptance build registry-v3-localnet.so (sections B, C, D); the guard build is diagnostic",
        "malformedProofs": {"inputs": sum(1 for row in rows for n in row["malformedProofs"] if n["applicable"]),
                            "rejected": sum(1 for row in rows for n in row["malformedProofs"]
                                            if n["applicable"] and n["onchain"] == E["InvalidSignature"]),
                            "hostAgreement": all(n["agree"] for row in rows for n in row["malformedProofs"] if n["applicable"])},
        "contextSigned": {"inputs": len(rows), "rejected": sum(1 for row in rows if row["contextSigned"]["onchain"] == E["InvalidSignature"])},
    }


def m55_reference():
    path = HERE.parent / "registry" / "results" / "m5.5-results.json"
    data = json.loads(path.read_text())
    ref = data["configs"]["reference"]["identities"]
    increments = [i["operation"]["cu"] for row in ref for i in row["increments"]]
    return {"source": "experiments/sbf/registry/results/m5.5-results.json (sBPF v1 reference, LiteSVM)",
            "incrementVerifyCu": stats(increments),
            "enrollmentTotalCu": stats(row["enrollmentTotals"]["cu"] for row in ref)}


def main():
    signer_bin, output = sys.argv[1:3]
    count = int(sys.argv[3]) if len(sys.argv) > 3 else 25
    signer = rc.Signer(signer_bin)
    report = {
        "format": "solqrypt-m56-p1-results/1",
        "vm": "LiteSVM() unmodified (litesvm via solders 0.29.0)",
        "limit": rc.LIMIT, "maxTransactionBytes": rc.MAX_TX_BYTES, "identities": count,
        "binaries": {p.name: {"sha256": sha256(p.read_bytes()), "bytes": p.stat().st_size} for p in BINARIES.values()},
        "signer": {"file": Path(signer_bin).name, "sha256": sha256(Path(signer_bin).read_bytes())},
    }
    report["probe"] = {"load": probe_load(signer),
                       "loaderDeploy": [deploy_via_loader(BINARIES["localnet"]), deploy_via_loader(M55_V1)],
                       "heapBound": probe_bound(signer), "scratchGuard": probe_guard(signer)}
    m55.binaries = lambda config: {"program": BINARIES["localnet"], "altnet": BINARIES["altnet"]}
    reg, rows = m55.identity_run("v3", signer, count)
    report["identities"] = rows
    report["rent"] = m55.rent(reg)
    report["replayGates"] = replay_gates(signer, count)
    report["networkBinding"] = network_binding(signer)
    report["summary"] = summarize(rows, report["replayGates"], report["probe"]["scratchGuard"], report["networkBinding"])
    report["m55Comparison"] = m55_reference()
    signer.close()
    Path(output).write_text(json.dumps(report, indent=1) + "\n")
    s = report["summary"]
    print(json.dumps({"identities": len(rows), "maxTransactionCu": s["maxTransactionCu"],
                      "remainingMarginCu": s["remainingMarginCu"], "incrementMedian": s["incrementVerifyCu"]["median"],
                      "incrementMax": s["incrementVerifyCu"]["max"], "maxBytes": s["maxTransactionBytes"],
                      "malformed": s["malformedProofs"], "deploy": [(d["binary"], d["deployed"], d["error"][:80])
                                                                    for d in report["probe"]["loaderDeploy"]]}))


if __name__ == "__main__":
    main()
