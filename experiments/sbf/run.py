"""Local SBF fixture. Inputs contain only a public key and signature."""
import json
import os
import struct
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
fixture = json.load(sys.stdin)
pk, sig = (bytes.fromhex(fixture[k]) for k in ("key", "signature"))
assert len(pk) == 1952 and len(sig) == 3309
program, key, counter, stage = [Pubkey(bytes([i]) * 32) for i in range(2, 6)]
mode = fixture.get("mode", "stage")
assert mode in ("stage", "standard", "diagnostic")
binary = "stage.so" if mode == "stage" else "verify.so"
vm = LiteSVM()
if mode == "diagnostic":
    budget = ComputeBudget(True)
    budget.compute_unit_limit = 5_000_000
    vm = vm.with_compute_budget(budget)
vm.warp_to_slot(100)  # Test inclusive expiry at a fixed synthetic slot.
artifact = Path(__file__).resolve().parents[2] / "target/local-sbf" / binary
if fixture.get("candidate"):
    assert mode != "stage"
    artifact = Path(os.environ.get("SQ_CANDIDATE", artifact.with_name("candidate.so")))
vm.add_program_from_file(program, str(artifact))
payer, stranger = Keypair(), Keypair()
for actor in (payer, stranger):
    vm.airdrop(actor.pubkey(), 1_000_000_000)


def put(address, data):
    vm.set_account(address, Account(vm.minimum_balance_for_rent_exemption(len(data)), data, program))


header = b"SQ01" + bytes(payer.pubkey()) + bytes(counter) + bytes(key) + struct.pack("<QQ", 0, 100)
put(key, pk)
put(counter, bytes(8))
put(stage, header + bytes(3311))
parts = [struct.pack("<BHQQ", int(i == 2829), i, 0, 100) + sig[i:i+943]
         for i in range(0, 3309, 943)]
accepted, rejected = [], []


def submit(body, label, actor=payer, *, accept=False):
    before = vm.get_account(stage).data
    vm.expire_blockhash()  # Ensure replays reach the program.
    metas = [AccountMeta(actor.pubkey(), True, True), AccountMeta(stage, False, True),
             AccountMeta(counter, False, True), AccountMeta(key, False, False)]
    tx = Transaction.new_signed_with_payer([Instruction(program, body, metas)],
                                           actor.pubkey(), [actor], vm.latest_blockhash())
    tx.verify()
    result = vm.send_transaction(tx)
    after = vm.get_account(stage).data
    assert vm.get_account(counter).data == bytes(8) and vm.get_account(key).data == pk
    if accept:
        assert not isinstance(result, FailedTransactionMetadata), str(result)
        accepted.append([len(bytes(tx)), result.compute_units_consumed()])
        end = int.from_bytes(body[1:3], "little") + len(body) - 19
        assert after == header + struct.pack("<H", end) + sig[:end] + bytes(3309-end)
    else:
        assert isinstance(result, FailedTransactionMetadata), label
        assert any("Program " + str(program) + " failed" in line for line in result.meta().logs()), str(result)
        assert before == after
        rejected.append(label)


submit(parts[0], "foreign signer", stranger)
submit(parts[1], "gap")
submit(parts[0][:-1], "truncation")
submit(b"\x01" + parts[0][1:], "early seal")
submit(parts[0][:3] + b"\x01" + parts[0][4:], "wrong nonce")
submit(parts[0], "first", accept=True)
submit(parts[0], "duplicate")
for part in parts[1:]:
    submit(part, "continuation", accept=True)
submit(parts[-1], "sealed")
snapshot = (vm.get_account(key).data + vm.get_account(stage).data
            + vm.get_account(counter).data + struct.pack("<Q", vm.get_clock().slot))
sealed = vm.get_account(stage).data[118:]
assert sealed == sig
verification = None
if mode != "stage":
    metas = [AccountMeta(payer.pubkey(), True, True), AccountMeta(stage, False, True),
             AccountMeta(counter, False, True), AccountMeta(key, False, False)]

    def verify():
        vm.expire_blockhash()
        ix = Instruction(program, bytes([2]), metas)
        tx = Transaction.new_signed_with_payer([set_compute_unit_limit(1_400_000), ix],
                                               payer.pubkey(), [payer], vm.latest_blockhash())
        tx.verify()
        return vm.send_transaction(tx)

    result = verify()
    failed = isinstance(result, FailedTransactionMetadata)
    meta = result.meta() if failed else result
    logs = "\n".join(meta.logs())
    if mode == "standard":
        assert failed and "exceeded CUs meter" in logs, logs
        outcome = "budget exhausted"
    elif failed:
        assert "custom program error: 0x41" in logs, logs
        outcome = "invalid signature"
    else:
        outcome = "verified"
        replay = verify()
        assert isinstance(replay, FailedTransactionMetadata)
        assert any("invalid account data" in line for line in replay.meta().logs()), str(replay)
    value = int.from_bytes(vm.get_account(counter).data, "little")
    assert value == (0 if failed else 1)
    assert vm.get_account(stage).data == snapshot[1952:-16]
    assert vm.get_account(key).data == pk
    verification = dict(mode=mode, outcome=outcome, counter=value, cu=meta.compute_units_consumed())

# Reset the synthetic fixture for a separate expired-upload check.
put(counter, bytes(8))
put(stage, header + bytes(3311))
vm.warp_to_slot(101)
submit(parts[0], "expired")
print(json.dumps(dict(verification=verification, accepted=accepted, rejected=rejected, signature=sealed.hex(), snapshot=snapshot.hex())))
