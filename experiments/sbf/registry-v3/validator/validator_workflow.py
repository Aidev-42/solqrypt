"""M5.6 P2: registry workflow against a running local validator (solana-test-validator).

Local only. Refuses any RPC URL that is not a loopback address, and checks that the
cluster's genesis hash is neither Devnet, Testnet nor Mainnet. Uses the M5.5 workflow code
unchanged (../../registry/run_registry.py: identity_run) and the P1 replay gates
(../run_registry_v3.py: replay_gates) through an adapter that sends real transactions over
JSON-RPC instead of LiteSVM. Every transaction is sent with skipPreflight so that expected
failures land on-chain; its result, compute units, fee and size come from getTransaction.

Usage: python validator_workflow.py RPC_URL PROGRAM_ID SIGNER_BIN OUTPUT.json [IDENTITIES]
"""
import base64
import json
import sys
import time
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

from solders.hash import Hash
from solders.pubkey import Pubkey
from solders.transaction import Transaction

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE.parent.parent / "registry"))
sys.path.insert(0, str(HERE.parent.parent / "profile"))
import registry_client as rc  # noqa: E402
import run_registry as m55  # noqa: E402
import run_registry_v3 as p1  # noqa: E402

PUBLIC_GENESIS = {
    "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG": "devnet",
    "4uhcVJyU9pJkvQyS88uRDiswHXSCkY3zQawwpjk2NsNY": "testnet",
    "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d": "mainnet",
}


class Rpc:
    def __init__(self, url):
        host = urlparse(url).hostname
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise SystemExit(f"refusing non-loopback RPC URL: {url}")
        self.url, self.id = url, 0

    def call(self, method, *params):
        self.id += 1
        body = json.dumps({"jsonrpc": "2.0", "id": self.id, "method": method, "params": list(params)}).encode()
        for attempt in range(5):
            try:
                request = urllib.request.Request(self.url, body, {"Content-Type": "application/json"})
                with urllib.request.urlopen(request, timeout=30) as response:
                    reply = json.loads(response.read())
                break
            except OSError:
                if attempt == 4:
                    raise
                time.sleep(1)
        if "error" in reply:
            raise RuntimeError(f"{method}: {reply['error']}")
        return reply["result"]


class AccountView:
    def __init__(self, value):
        self.data = base64.b64decode(value["data"][0])
        self.lamports = value["lamports"]
        self.owner = Pubkey.from_string(value["owner"])


class Clock:
    def __init__(self, slot):
        self.slot = slot


class RpcVm:
    """The subset of the LiteSVM interface used by registry_client and run_registry."""

    def __init__(self, rpc):
        self.rpc = rpc

    def get_account(self, address):
        value = self.rpc.call("getAccountInfo", str(address), {"encoding": "base64", "commitment": "confirmed"})["value"]
        return None if value is None else AccountView(value)

    def airdrop(self, pubkey, lamports):
        signature = self.rpc.call("requestAirdrop", str(pubkey), lamports, {"commitment": "confirmed"})
        self.confirm(signature)

    def get_clock(self):
        return Clock(self.rpc.call("getSlot", {"commitment": "confirmed"}))

    def expire_blockhash(self):
        pass

    def latest_blockhash(self):
        return Hash.from_string(self.rpc.call("getLatestBlockhash", {"commitment": "confirmed"})["value"]["blockhash"])

    def minimum_balance_for_rent_exemption(self, size):
        return self.rpc.call("getMinimumBalanceForRentExemption", size)

    def confirm(self, signature, timeout=90):
        deadline = time.time() + timeout
        while time.time() < deadline:
            status = self.rpc.call("getSignatureStatuses", [signature])["value"][0]
            if status and status.get("confirmationStatus") in ("confirmed", "finalized"):
                return status
            time.sleep(0.25)
        raise TimeoutError(signature)

    def transaction(self, signature):
        for _ in range(40):
            tx = self.rpc.call("getTransaction", signature, {"encoding": "json", "commitment": "confirmed",
                                                             "maxSupportedTransactionVersion": 1})
            if tx:
                return tx
            time.sleep(0.25)
        raise TimeoutError(signature)


def error_code(err):
    if err is None:
        return "OK"
    if isinstance(err, dict) and "InstructionError" in err:
        detail = err["InstructionError"][1]
        if isinstance(detail, dict) and "Custom" in detail:
            return f"Custom({detail['Custom']})"
        return detail if isinstance(detail, str) else json.dumps(detail)
    return json.dumps(err)


class RpcOutcome(rc.Outcome):
    def __init__(self, label, tx, meta, verifying, signature, slot):
        self.label, self.verifying = label, verifying
        self.ok = meta["err"] is None
        self.code = error_code(meta["err"])
        self.cu = meta["computeUnitsConsumed"]
        self.logs = meta.get("logMessages") or []
        self.bytes = len(bytes(tx))
        self.signatures = len(tx.signatures)
        self.fee = meta["fee"]
        self.signature, self.slot = signature, slot
        prefix = f"Program {rc.PROGRAM} consumed "
        self.ix_cu = [int(line[len(prefix):].split()[0]) for line in self.logs if line.startswith(prefix)]

    def record(self):
        return {**super().record(), "signature": self.signature, "slot": self.slot, "feeLamports": self.fee}


class ValidatorRegistry(rc.Registry):
    evidence = []

    def __init__(self, binary, signer, slot=None, *, rpc=None):
        self.vm = RpcVm(rpc or ValidatorRegistry.rpc)
        self.signer = signer
        self.payer = rc.test_keypair("payer")
        self.relayer = rc.test_keypair("relayer")
        self.stranger = rc.test_keypair("stranger")
        for actor in (self.payer, self.relayer, self.stranger):
            if self.vm.get_account(actor.pubkey()) is None or self.lamports(actor.pubkey()) < 50 * 10**9:
                self.vm.airdrop(actor.pubkey(), rc.AIRDROP)
        self.log = []

    def send(self, label, instructions, signers, *, verifying=False, budget=None):
        budget = verifying if budget is None else budget
        prefix = [rc.set_compute_unit_limit(rc.LIMIT)] if budget else []
        tx = Transaction.new_signed_with_payer(prefix + list(instructions), signers[0].pubkey(), signers,
                                               self.vm.latest_blockhash())
        size = len(bytes(tx))
        assert size <= rc.MAX_TX_BYTES, f"{label}: {size} bytes"
        signature = self.vm.rpc.call("sendTransaction", base64.b64encode(bytes(tx)).decode(),
                                     {"encoding": "base64", "skipPreflight": True, "maxRetries": 5})
        status = self.vm.confirm(signature)
        meta = self.vm.transaction(signature)["meta"]
        outcome = RpcOutcome(label, tx, meta, verifying, signature, status["slot"])
        assert outcome.cu <= rc.LIMIT, f"{label}: {outcome.cu} CU"
        self.log.append(outcome)
        ValidatorRegistry.evidence.append(outcome.record())
        return outcome


def main():
    url, program_id, signer_bin, output = sys.argv[1:5]
    count = int(sys.argv[5]) if len(sys.argv) > 5 else 2
    rpc = Rpc(url)
    genesis = rpc.call("getGenesisHash")
    if genesis in PUBLIC_GENESIS:
        raise SystemExit(f"refusing public cluster ({PUBLIC_GENESIS[genesis]})")
    version = rpc.call("getVersion")
    rc.PROGRAM = Pubkey.from_string(program_id)
    ValidatorRegistry.rpc = rpc
    rc.Registry = ValidatorRegistry
    signer = rc.Signer(signer_bin)
    reg = ValidatorRegistry(None, signer)
    probe = reg.send("unsupported tag 0x2e", [reg.ix("rotate", b"", [])], [reg.payer])
    assert probe.code == rc.E["Unsupported"], probe.code
    _, rows = m55.identity_run("validator", signer, count)
    replay = p1.replay_gates(signer, count)
    signer.close()
    records = ValidatorRegistry.evidence
    verification = [r for r in records if r["verification"]]
    report = {
        "format": "solqrypt-m56-p2-validator/1",
        "rpc": url, "genesisHash": genesis, "version": version, "programId": program_id,
        "identities": count,
        "probe": probe.record(),
        "identityRuns": rows,
        "replayGates": replay,
        "transactions": records,
        "summary": {
            "transactions": len(records),
            "succeeded": sum(1 for r in records if r["ok"]),
            "failedAsExpected": sum(1 for r in records if not r["ok"]),
            "maxCu": max(r["cu"] for r in records),
            "maxVerificationCu": max(r["cu"] for r in verification),
            "incrementVerifyCu": sorted(i["operation"]["cu"] for row in rows for i in row["increments"]),
            "maxBytes": max(r["bytes"] for r in records),
            "totalFeesLamports": sum(r["feeLamports"] for r in records),
            "feePerSignatureLamports": sorted({r["feeLamports"] // max(r["signatures"], 1) for r in records}),
        },
    }
    Path(output).write_text(json.dumps(report, indent=1) + "\n")
    print(json.dumps(report["summary"]))


if __name__ == "__main__":
    main()
