"""M5.6 host tests of precompute_v3.c with AddressSanitizer and UndefinedBehaviorSanitizer.

Builds scratch_harness.c twice for x86-64 with $CC (default gcc; -fsanitize=address,undefined,
-fno-sanitize-recover=all): once around the unchanged M5.4.1 precompute.c and once around
precompute_v3.c (SQK_V3). Both run the 225 inputs of the M5.4.0 corpus (25 valid vectors and
200 derived negative or malformed inputs, experiments/sbf/profile/run_profile.py). The run
fails unless, for every input:
  - all 37 derivation tasks succeed (each into an exact-size allocation);
  - precompute_v3.c returns exactly what precompute.c returns;
  - acceptance (result 0) equals the host fips204 verdict (m540-vectors check);
  - the v3 scratch is zeroized and the 32 KiB guard pattern is intact (harness checks);
and no sanitizer reports an error (any report aborts the process).

Usage: python run_host_tests.py CORPUS.json M540_VECTORS_BIN ML_ARCHIVE OUTPUT.json
"""
import hashlib
import json
import os
import subprocess
import sys
import tarfile
import tempfile
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
SBF = HERE.parents[1]
sys.path.insert(0, str(SBF / "profile"))
import run_profile as m540  # noqa: E402

CC = os.environ.get("CC", "gcc")
ML_SHA256 = "6983c47f9df878dc327d09bf512ccbf092b8077f8dcde8c7c4c43935f5220a5f"
FLAGS = ["-std=c11", "-O1", "-g", "-fno-omit-frame-pointer", "-fsanitize=address,undefined",
         "-fno-sanitize-recover=all", "-Wall", "-Wextra", "-Wno-unused-function", "-Wno-unused-parameter"]


def build(work: Path, mldsa: Path, unit: Path, name: str, v3: bool) -> Path:
    exe = work / name
    cmd = [CC, *FLAGS, "-I", str(mldsa), f'-DSQK_UNIT="{unit}"', *(["-DSQK_V3"] if v3 else []),
           str(HERE / "scratch_harness.c"), "-o", str(exe)]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        raise SystemExit(f"build failed ({name}):\n{result.stderr}")
    return exe


def run(exe: Path, text: str):
    result = subprocess.run([str(exe)], input=text, capture_output=True, text=True,
                            env={"ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
                                 "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1"})
    if result.returncode != 0:
        raise SystemExit(f"{exe.name} failed (exit {result.returncode}):\n{result.stderr[-4000:]}")
    notes = [line for line in result.stdout.splitlines() if line.startswith("#")]
    rows = [line.split() for line in result.stdout.splitlines() if not line.startswith("#")]
    return rows, notes, result.stderr


def main():
    corpus_path, vectors_bin, archive, output = sys.argv[1:5]
    raw = Path(archive).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == ML_SHA256, "mldsa-native archive digest"
    corpus = json.loads(Path(corpus_path).read_text())
    vectors = corpus["vectors"]
    inputs = []
    for index, vector in enumerate(vectors):
        other = bytes.fromhex(vectors[(index + 1) % len(vectors)]["key"])
        inputs.extend(m540.variants(vector, other))
    host = m540.host_verdicts(vectors_bin, inputs)
    assert len(inputs) == 225 and sum(host) == len(vectors)
    text = "".join(f"{pk.hex()} {msg.hex()} {sig.hex()}\n" for _, pk, msg, sig, *_ in inputs)
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        with tarfile.open(archive) as tar:
            tar.extractall(work, filter="data")
        mldsa = work / "mldsa-native-2.1.0" / "mldsa"
        original = build(work, mldsa, SBF / "precompute" / "precompute.c", "harness-m541", False)
        variant = build(work, mldsa, HERE.parent / "precompute_v3.c", "harness-v3", True)
        control = subprocess.run([str(variant), "--sanitizer-control"], capture_output=True, text=True)
        assert control.returncode != 0 and "AddressSanitizer: heap-buffer-overflow" in control.stderr, \
            "sanitizer negative control did not abort"
        orig_rows, _, _ = run(original, text)
        v3_rows, notes, stderr = run(variant, text)
    assert len(orig_rows) == len(v3_rows) == len(inputs)
    kinds = Counter()
    mismatches = []
    for (kind, *_), host_ok, o, v in zip(inputs, host, orig_rows, v3_rows):
        assert o[0] == "0" and v[0] == "0", ("derivation failed", kind)
        same = o[1] == v[1]
        agrees = (v[1] == "0") == host_ok
        kinds[(kind, v[1])] += 1
        if not (same and agrees):
            mismatches.append({"kind": kind, "m541": o[1], "v3": v[1], "host": host_ok})
    report = {
        "format": "solqrypt-m56-host-scratch/1",
        "compiler": subprocess.run([CC, "--version"], capture_output=True, text=True).stdout.splitlines()[0],
        "flags": FLAGS,
        "corpus": {"file": Path(corpus_path).name, "sha256": hashlib.sha256(Path(corpus_path).read_bytes()).hexdigest(),
                   "inputs": len(inputs), "valid": sum(host)},
        "results": {f"{k}:{r}": n for (k, r), n in sorted(kinds.items())},
        "v3EqualsM541": not any(m["m541"] != m["v3"] for m in mismatches),
        "agreesWithHost": not any((m["v3"] == "0") != m["host"] for m in mismatches),
        "mismatches": mismatches,
        "harnessNotes": notes,
        "sanitizerReports": 0 if not stderr.strip() else stderr.count("ERROR"),
        "sanitizerNegativeControl": "heap-buffer-overflow detected (one byte past an exact-size scratch)",
    }
    Path(output).write_text(json.dumps(report, indent=1) + "\n")
    print(json.dumps({k: report[k] for k in ("corpus", "v3EqualsM541", "agreesWithHost", "sanitizerReports")}))
    print("\n".join(notes))
    if mismatches:
        raise SystemExit(f"FAIL: {len(mismatches)} mismatches")


if __name__ == "__main__":
    main()
