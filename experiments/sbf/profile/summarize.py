"""Summarize an M5.4.0 results file (from run_profile.py) without changing any measurement.

Prints a JSON summary (format solqrypt-m540-summary/1) with:
  * statistics (min/max/median/mean/stdev) of the original programs' staging, verification
    and aggregate workflow CU, per input kind;
  * per-pair reference/candidate differences on the same inputs;
  * the segmented CU breakdown, raw and with the calibrated per-mark cost subtracted;
  * the reconciliation of the segment sum against the uninstrumented library call, with
    the unexplained residual reported as is (it is never distributed over the segments);
  * kernel costs per call, kept separate from the segments.

Usage: python summarize.py RESULTS.json [OUTPUT.json]
"""
import json
import statistics
import sys
from pathlib import Path


def stats(values):
    values = list(values)
    return {
        "n": len(values),
        "min": min(values),
        "max": max(values),
        "median": statistics.median(values),
        "mean": round(statistics.fmean(values), 3),
        "stdev": round(statistics.stdev(values), 3) if len(values) > 1 else 0.0,
    }


def by_kind(rows, value):
    kinds = {}
    for row in rows:
        kinds.setdefault(row["kind"], []).append(value(row))
    return {kind: stats(values) for kind, values in kinds.items()}


def original_summary(report):
    out = {}
    for name, rows in report["original"].items():
        out[name] = {
            "stagingCu": by_kind(rows, lambda r: sum(u["cu"] for u in r["uploads"])),
            "verificationCu": by_kind(rows, lambda r: r["verifyCu"]),
            "aggregateWorkflowCu": by_kind(
                rows, lambda r: sum(u["cu"] for u in r["uploads"]) + r["verifyCu"]
            ),
            "ordinaryBudgetOutcomes": sorted(
                {r["ordinaryBudget"]["outcome"] for r in rows if "ordinaryBudget" in r}
            ),
            "replayRejected": all(r["replayRejected"] for r in rows if r["kind"] == "valid"),
        }
    pairs = []
    for ref, cand in zip(report["original"]["verify"], report["original"]["candidate"]):
        assert (ref["vector"], ref["kind"]) == (cand["vector"], cand["kind"])
        if ref["kind"] != "valid":
            continue
        diff = ref["verifyCu"] - cand["verifyCu"]
        pairs.append(
            {
                "vector": ref["vector"],
                "referenceCu": ref["verifyCu"],
                "candidateCu": cand["verifyCu"],
                "differenceCu": diff,
                "reductionPercent": round(100 * diff / ref["verifyCu"], 4),
            }
        )
    out["validPairs"] = pairs
    out["validPairDifferenceCu"] = stats(p["differenceCu"] for p in pairs)
    out["validPairReductionPercent"] = stats(p["reductionPercent"] for p in pairs)
    uploads = report["stageProgramUploads"]
    out["stageProgramStagingCu"] = stats(sum(u["cu"] for u in r["uploads"]) for r in uploads)
    out["stageProgramUploadCu"] = [
        stats(r["uploads"][i]["cu"] for r in uploads) for i in range(4)
    ]
    out["stageProgramWireBytes"] = sorted({tuple(u["wireBytes"] for u in r["uploads"]) for r in uploads})
    return out


def profile_summary(name, profile, categories):
    cal = profile["calibration"]
    by_marks = {c["marks"]: c for c in cal}
    # Units recorded between consecutive marks with no work in between: slope over 1..128.
    per_mark = (by_marks[128]["deltaUnits"] - by_marks[1]["deltaUnits"]) / 127
    per_mark_tx = (by_marks[128]["cu"] - by_marks[0]["cu"]) / 128
    valid = [r for r in profile["rows"] if r["kind"] == "valid"]
    breakdown = []
    for index, category in enumerate(categories):
        counts = [r["counts"][index] for r in valid]
        if max(counts) == 0:
            continue
        raw = [r["units"][index] for r in valid]
        corrected = [u - c * per_mark for u, c in zip(raw, counts)]
        breakdown.append(
            {
                "category": category,
                "marksPerRun": stats(counts),
                "rawUnits": stats(raw),
                "correctedUnits": stats(corrected),
            }
        )
    library = [r["libraryCu"] - r["noopCu"] for r in valid]
    segmented = [r["segmentedCu"] - r["noopCu"] for r in valid]
    corrected_sums = [
        sum(r["units"]) - sum(r["counts"]) * per_mark for r in valid
    ]
    residual = [s - lib for s, lib in zip(corrected_sums, library)]
    total = statistics.median(library)
    for entry in breakdown:
        entry["shareOfLibraryMedianPercent"] = round(
            100 * entry["correctedUnits"]["median"] / total, 3
        )
    base = {}
    kernels = {}
    for row in profile["kernels"]:
        per_call = (row["cu"]["16"] - row["cu"]["4"]) / 12
        kernels.setdefault(row["kernel"], []).append(per_call)
    base = statistics.median(kernels["baseline"])
    kernel_summary = {
        k: {"grossPerCall": stats(v), "netPerCallMedian": statistics.median(v) - base}
        for k, v in kernels.items()
    }
    negatives = by_kind(profile["rows"], lambda r: r["libraryCu"] - r["noopCu"])
    return {
        "binary": name,
        "calibration": {"rows": cal, "unitsPerMark": per_mark, "transactionCuPerMark": per_mark_tx},
        "marksPerValidRun": sorted({r["marks"] for r in valid}),
        "libraryCuMinusNoop": stats(library),
        "segmentedCuMinusNoop": stats(segmented),
        "instrumentationOverheadCu": stats(s - lib for s, lib in zip(segmented, library)),
        "segmentSumCorrected": stats(corrected_sums),
        "reconciliationResidualCu": stats(residual),
        "reconciliationResidualPercent": round(
            100 * statistics.median(residual) / total, 4
        ),
        "vmControlEqual": all(
            c["plainVmLibraryCu"] == c["profileVmLibraryCu"] for c in profile["vmControl"]
        ),
        "breakdown": breakdown,
        "kernels": kernel_summary,
        "libraryCuByKind": negatives,
        "equivalence": {
            "inputs": len(profile["rows"]),
            "librarySegmentedAgree": all(
                r["libraryResult"] == r["segmentedResult"] for r in profile["rows"]
            ),
        },
    }


def main():
    report = json.loads(Path(sys.argv[1]).read_text())
    summary = {
        "format": "solqrypt-m540-summary/1",
        "corpus": report["corpus"],
        "binaries": report["binaries"],
        "original": original_summary(report),
        "profiles": {
            name: profile_summary(name, profile, report["categories"])
            for name, profile in report["profiles"].items()
        },
    }
    text = json.dumps(summary, indent=1) + "\n"
    if len(sys.argv) > 2:
        Path(sys.argv[2]).write_text(text)
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    main()
