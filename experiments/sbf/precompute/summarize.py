"""Summarize an M5.4.1 results file (run_precompute.py) without changing any measurement.

Statistics are min, median, mean, P95 (nearest rank), max and sample standard deviation.
"Transaction CU" is what LiteSVM reports for the whole transaction; it includes the
150 CU of the SetComputeUnitLimit instruction. "Instruction CU" is the program's own
instruction(s), taken from the runtime log ("consumed N of M compute units").

Economic figures use only Solana base fees (5,000 lamports per signature) and the rent
measured in the simulator; priority fees are left as a parameter (lamports per CU) and
reported separately. Nothing here is a claim about a real cluster.

Usage: python summarize.py RESULTS.json [OUTPUT.json]
"""
import json
import math
import statistics
import sys
from pathlib import Path

BASE_FEE = 5_000  # lamports per signature
VERIFICATIONS = (1, 5, 10, 25, 100, 1000)


def stats(values):
    values = sorted(values)
    n = len(values)
    return {
        "n": n,
        "min": values[0],
        "median": statistics.median(values),
        "mean": round(statistics.fmean(values), 3),
        "p95": values[max(0, math.ceil(0.95 * n) - 1)],
        "max": values[-1],
        "stdev": round(statistics.stdev(values), 3) if n > 1 else 0.0,
    }


def summarize_config(config):
    rows = config["inputs"]
    valid = [r for r in rows if r["kind"] == "valid"]
    recurring = [v for k in config["recurring"] for v in k["verifications"]]
    out = {}

    # Recurring verification transaction: every valid verification measured (corpus + recurring).
    acceptance_tx = [r["verify"]["cu"] for r in valid] + [v["verify"]["cu"] for v in recurring]
    acceptance_ix = [r["verify"]["instructionCu"][0] for r in valid] + [v["verify"]["instructionCu"][0] for v in recurring]
    out["verification"] = {
        "validTransactions": len(acceptance_tx),
        "transactionCu": stats(acceptance_tx),
        "instructionCu": stats(acceptance_ix),
        "corpusValidTransactionCu": stats(r["verify"]["cu"] for r in valid),
        "recurringTransactionCu": stats(v["verify"]["cu"] for v in recurring),
        "withinLimit": all(cu <= 1_400_000 for cu in acceptance_tx),
        "perVector": [{"vector": r["vector"], "transactionCu": r["verify"]["cu"],
                       "instructionCu": r["verify"]["instructionCu"][0]} for r in valid],
    }
    kinds = {}
    for r in rows:
        kinds.setdefault(r["kind"], []).append(r["verify"]["cu"])
    out["verificationByInputKind"] = {k: stats(v) for k, v in kinds.items()}
    out["allInputsWithinLimit"] = all(r["verify"]["cu"] <= 1_400_000 for r in rows)

    # Diagnostic flavours (same inputs).
    no_integrity = [r["nointegrity"]["cu"] for r in valid]
    checks_only = [r["checksonly"]["cu"] for r in valid]
    integrity_cost = [r["verify"]["cu"] - r["nointegrity"]["cu"] for r in valid]
    out["diagnostic"] = {
        "integrityDisabledTransactionCu": stats(no_integrity),
        "integrityRecheckCu": stats(integrity_cost),
        "checksOnlyTransactionCu": stats(checks_only),
        "checksOnlyInstructionCu": stats(r["checksonly"]["instructionCu"][0] for r in valid),
        "note": "diagnostic builds only; not eligible for acceptance",
    }

    # Paired comparison with the original program (diagnostic 5,000,000 CU budget).
    pairs = []
    for r in valid:
        orig = r["original"]["verifyCu"]
        new = r["verify"]["cu"]
        pairs.append({"vector": r["vector"], "originalCu": orig, "precomputedCu": new,
                      "differenceCu": orig - new, "reductionPercent": round(100 * (orig - new) / orig, 4)})
    out["pairedWithOriginal"] = {
        "pairs": pairs,
        "originalCu": stats(p["originalCu"] for p in pairs),
        "differenceCu": stats(p["differenceCu"] for p in pairs),
        "reductionPercent": stats(p["reductionPercent"] for p in pairs),
        "note": "original program measured with the 5,000,000 CU diagnostic budget; it does not fit 1,400,000",
    }

    # Staging.
    staging = [sum(u["cu"] for u in r["uploads"]) for r in valid]
    out["staging"] = {
        "transactions": 4,
        "totalCu": stats(staging),
        "perUploadCu": [stats(r["uploads"][i]["cu"] for r in valid) for i in range(4)],
        "wireBytes": sorted({tuple(u["wireBytes"] for u in r["uploads"]) for r in valid}),
        "originalProgramTotalCu": stats(sum(r["original"]["uploadCu"]) for r in valid),
    }

    # Registration.
    regs = config["registrations"]
    count = len(regs[0]["transactions"])
    per_tx = [[reg["transactions"][i]["cu"] for reg in regs] for i in range(count)]
    out["registration"] = {
        "transactions": count,
        "perTransactionCu": [stats(v) for v in per_tx],
        "perTransactionInstructionCu": [
            [stats(reg["transactions"][i]["instructionCu"][j] for reg in regs)
             for j in range(len(regs[0]["transactions"][i]["instructionCu"]))] for i in range(count)],
        "maxTransactionCu": max(max(v) for v in per_tx),
        "totalCu": stats(reg["totalCu"] for reg in regs),
        "wireBytes": [regs[0]["transactions"][i]["wireBytes"] for i in range(count)],
        "withinLimit": all(cu <= 1_400_000 for v in per_tx for cu in v),
        "accountBytes": sorted({reg["accountBytes"] for reg in regs}),
        "accountLamports": sorted({reg["lamports"] for reg in regs}),
    }

    # Full workflow and economics.
    reg_total = statistics.median(reg["totalCu"] for reg in regs)
    stage_total = statistics.median(staging)
    verify_median = statistics.median(acceptance_tx)
    verify_max = max(acceptance_tx)
    original_verify = statistics.median(p["originalCu"] for p in pairs)
    original_stage = out["staging"]["originalProgramTotalCu"]["median"]
    rent = config["rent"]["rentExemptLamports"]
    # As measured: payer (fee payer) and registration authority sign every registration
    # transaction. Init requires them to be distinct accounts; Grow, Derive and Finalize
    # have no payer account, so the authority may also pay those fees (one signature each).
    reg_signatures = count * 2
    reg_signatures_min = 2 + (count - 1)
    verify_signatures = 4 + 1   # four uploads and the verification, signed by the payer
    out["workflow"] = {
        "registrationTotalCuMedian": reg_total,
        "stagingTotalCuMedian": stage_total,
        "verificationCuMedian": verify_median,
        "verificationCuMax": verify_max,
        "firstVerificationIncludingRegistrationCu": reg_total + stage_total + verify_median,
        "recurringVerificationIncludingStagingCu": stage_total + verify_median,
        "transactions": {"registration": count, "perVerification": 5},
    }
    saving = (original_verify + original_stage) - (verify_median + stage_total)
    break_even = math.ceil(reg_total / saving) if saving > 0 else None
    table = []
    for n in VERIFICATIONS:
        precomputed = reg_total + n * (stage_total + verify_median)
        original = n * (original_stage + original_verify)
        table.append({
            "verifications": n,
            "precomputedAggregateCu": precomputed,
            "precomputedCuPerVerification": round(precomputed / n, 1),
            "originalAggregateCuDiagnostic": original,
            "baseFeesLamports": BASE_FEE * (reg_signatures + n * verify_signatures),
            "registrationBaseFeeShareLamportsPerVerification": round(BASE_FEE * reg_signatures / n, 1),
            "rentDepositLamportsRecoverable": rent,
        })
    out["economics"] = {
        "rentExemptLamports": rent,
        "rentRecoverableOnClose": True,
        "registrationBaseFeesLamports": BASE_FEE * reg_signatures,
        "registrationSignaturesMeasured": reg_signatures,
        "registrationBaseFeesMinimumLamports": BASE_FEE * reg_signatures_min,
        "registrationSignaturesMinimum": reg_signatures_min,
        "registrationFeeNote": "measured flow: 2 signatures per registration transaction; minimum allowed by the "
                               "program: 2 for the transaction with Init (payer and authority must differ), 1 for "
                               "each later transaction if the authority is the fee payer (case R46)",
        "perVerificationBaseFeesLamports": BASE_FEE * verify_signatures,
        "priorityFeeFormula": "priority lamports = CU limit requested x micro-lamports per CU / 1,000,000 (not included)",
        "computeBreakEvenVerifications": break_even,
        "computeBreakEvenNote": "registration CU / CU saved per verification versus the original program; "
                                "the original does not fit a standard transaction, so this is CU accounting only",
        "amortization": table,
    }

    # Serialized transaction sizes (legacy limit 1,232 bytes; the harness asserts it on every send).
    sizes = {
        "verify": max(r["verify"]["wireBytes"] for r in rows),
        "staging": max(u["wireBytes"] for r in rows for u in r["uploads"]),
        "registration": max(t["wireBytes"] for reg in regs for t in reg["transactions"]),
        "recurringVerify": max(v["verify"]["wireBytes"] for v in recurring),
    }
    out["transactionBytes"] = {**sizes, "max": max(sizes.values()), "limit": 1232,
                               "withinLimit": max(sizes.values()) <= 1232}

    # Adversarial suite.
    cases = config["adversarial"]
    out["adversarial"] = {"cases": len(cases), "passed": sum(c["pass"] for c in cases),
                          "failed": [c["case"] for c in cases if not c["pass"]]}
    out["contextSigned"] = {"rejected": sum(r["verify"]["code"] == "Custom(65)" for r in config["contextSigned"]),
                            "total": len(config["contextSigned"])}
    out["derivedValues"] = {"keys": len(config["derivedValues"]),
                            "allMatchIndependentReference": all(v["all"] for v in config["derivedValues"])}
    out["differential"] = {
        "inputs": len(rows),
        "acceptedValid": sum(r["verify"]["ok"] for r in valid),
        "rejectedInvalid": sum(not r["verify"]["ok"] for r in rows if r["kind"] != "valid"),
        "invalidInputs": sum(r["kind"] != "valid" for r in rows),
        "verdictsEqualHostAndOriginal": all(r["verify"]["ok"] == r["host"] == (r["original"]["outcome"] == "verified")
                                            for r in rows),
        "replayRejected": sum("replay" in r and not r["replay"]["ok"] for r in valid),
    }
    return out


def main():
    report = json.loads(Path(sys.argv[1]).read_text())
    summary = {"format": "solqrypt-m541-summary/1", "corpus": report["corpus"], "extra": report["extra"],
               "vm": report["vm"], "binaries": report["binaries"],
               "configs": {name: summarize_config(cfg) for name, cfg in report["configs"].items()}}
    text = json.dumps(summary, indent=1) + "\n"
    if len(sys.argv) > 2:
        Path(sys.argv[2]).write_text(text)
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    main()
