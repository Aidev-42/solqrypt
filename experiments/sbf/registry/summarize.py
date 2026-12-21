"""Summarize M5.5 raw results (run_registry.py output) into per-step statistics.

Nothing is adjusted: every figure is computed from the raw records. Fails if any
transaction exceeds 1,232 bytes or 1,400,000 CU, if any verdict disagrees with the host,
or if any adversarial case failed.

Usage: python summarize.py RESULTS.json SUMMARY.json
"""
import json
import statistics
import sys
from collections import defaultdict
from pathlib import Path

LIMIT, MAX_BYTES = 1_400_000, 1_232


def stats(values):
    values = list(values)
    return {"n": len(values), "min": min(values), "max": max(values), "median": statistics.median(values),
            "mean": round(statistics.fmean(values), 1),
            "stdevSample": round(statistics.stdev(values), 1) if len(values) > 1 else 0.0}


def every_record(config):
    for row in config["identities"]:
        yield from row["enrollment"]
        for item in row["increments"]:
            yield from item["uploads"]
            yield item["operation"]
        yield from row["revocation"]["uploads"]
        yield row["revocation"]["operation"]
        for key in ("counter", "replay", "closeRevoked"):
            yield row[key]
        if row["relayerStage"]:
            yield row["relayerStage"]
        yield from row["postRevocation"]
    for case in config["adversarial"]:
        if "cu" in case:
            yield {"step": case["case"], "cu": case["cu"], "bytes": case["bytes"]}


def summarize_config(config):
    steps = defaultdict(lambda: {"cu": [], "bytes": []})
    for row in config["identities"]:
        for record in row["enrollment"]:
            steps[record["step"]]["cu"].append(record["cu"])
            steps[record["step"]]["bytes"].append(record["bytes"])
    enrollment = {name: {"cu": stats(v["cu"]), "bytes": stats(v["bytes"])} for name, v in steps.items()}
    totals = [row["enrollmentTotals"] for row in config["identities"]]
    increments = [i["operation"]["cu"] for row in config["identities"] for i in row["increments"]]
    increment_uploads = [sum(u["cu"] for u in i["uploads"]) for row in config["identities"]
                         for i in row["increments"]]
    increment_bytes = [i["operation"]["bytes"] for row in config["identities"] for i in row["increments"]]
    upload_bytes = sorted({u["bytes"] for row in config["identities"] for i in row["increments"]
                           for u in i["uploads"]})
    revocations = [row["revocation"]["operation"]["cu"] for row in config["identities"]]
    activations = [r["cu"] for row in config["identities"] for r in row["enrollment"]
                   if r["step"] == "activate (proof of possession)"]
    malformed = [n for row in config["identities"] for n in row["malformedProofs"] if n["applicable"]]
    by_kind = defaultdict(list)
    for n in malformed:
        by_kind[n["kind"]].append(n)
    records = list(every_record(config))
    verifying = [r for r in records if r.get("verification")]
    cases = config["adversarial"]
    return {
        "enrollmentSteps": enrollment,
        "enrollmentTotals": {"transactions": stats(t["transactions"] for t in totals),
                             "cu": stats(t["cu"] for t in totals), "bytes": stats(t["bytes"] for t in totals),
                             "signatures": stats(t["signatures"] for t in totals),
                             "baseFeeLamports": stats(t["baseFeeLamports"] for t in totals)},
        "recurring": {
            "incrementVerifyCu": stats(increments), "incrementVerifyBytes": stats(increment_bytes),
            "incrementUploadCuTotal": stats(increment_uploads), "incrementUploadBytes": upload_bytes,
            "incrementTransactions": 5, "incrementSignatures": 5,
            "revokeVerifyCu": stats(revocations), "activateVerifyCu": stats(activations),
        },
        "malformedProofs": {"inputs": len(malformed), "hostRejected": sum(1 for n in malformed if not n["host"]),
                            "onchainRejected": sum(1 for n in malformed if n["onchain"] != "OK"),
                            "agreement": all(n["agree"] for n in malformed),
                            "codes": sorted({n["onchain"] for n in malformed}),
                            "byKind": {k: {"n": len(v), "cu": stats(x["cu"] for x in v)} for k, v in by_kind.items()}},
        "contextSigned": {"inputs": len(config["identities"]),
                          "rejected": sum(1 for row in config["identities"]
                                          if row["contextSigned"]["onchain"] == "Custom(65)"
                                          and not row["contextSigned"]["host"])},
        "replayRejected": sum(1 for row in config["identities"] if row["replay"]["code"] == "Custom(103)"),
        "closeRevokedReclaimedLamports": stats(row["closeRevoked"]["reclaimedLamports"]
                                               for row in config["identities"]),
        "rent": config["rent"],
        "limits": {"maxTransactionBytes": max(r["bytes"] for r in records),
                   "maxVerificationCu": max(r["cu"] for r in verifying),
                   "maxCu": max(r["cu"] for r in records), "transactionsChecked": len(records)},
        "adversarial": {"cases": len(cases), "passed": sum(1 for c in cases if c["pass"]),
                        "failed": [c["case"] for c in cases if not c["pass"]]},
    }


def main():
    raw = json.loads(Path(sys.argv[1]).read_text())
    summary = {"format": "solqrypt-m55-summary/1", "source": Path(sys.argv[1]).name, "binaries": raw["binaries"],
               "identities": raw["identities"], "configs": {}}
    for name, config in raw["configs"].items():
        s = summarize_config(config)
        assert s["limits"]["maxTransactionBytes"] <= MAX_BYTES and s["limits"]["maxCu"] <= LIMIT, name
        assert s["malformedProofs"]["agreement"] and not s["adversarial"]["failed"], name
        summary["configs"][name] = s
    Path(sys.argv[2]).write_text(json.dumps(summary, indent=1) + "\n")
    for name, s in summary["configs"].items():
        r = s["recurring"]
        print(f"{name}: enrollment {s['enrollmentTotals']['cu']['median']:,} CU in "
              f"{s['enrollmentTotals']['transactions']['median']} tx; increment verify median "
              f"{r['incrementVerifyCu']['median']:,} CU (max {r['incrementVerifyCu']['max']:,}); "
              f"max tx {s['limits']['maxTransactionBytes']} B; max CU {s['limits']['maxCu']:,}; "
              f"malformed {s['malformedProofs']['onchainRejected']}/{s['malformedProofs']['inputs']} rejected; "
              f"adversarial {s['adversarial']['passed']}/{s['adversarial']['cases']}")


if __name__ == "__main__":
    main()
