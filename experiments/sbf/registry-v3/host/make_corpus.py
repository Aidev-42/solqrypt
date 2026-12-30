"""M5.6 P2: write the distinct host-test corpus C.

The M5.4.0 generator (m540-vectors generate N) derives vector i from fixed labels and the index
i alone, so `generate 25` (corpus A, SHA-256 38888fa3...) is exactly the first 25 vectors of
`generate 50`. Corpus C keeps the generator header and vectors 25..49 of `generate 50`: 25 new
keys, messages and signatures, none shared with corpus A. The output is deterministic.

Usage: python make_corpus.py M540_VECTORS_BIN OUTPUT.json
"""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

CORPUS_A_SHA256 = "38888fa3af4349a1c758db65af503309c1f3fa3f5f573889b454a0031ad83fb8"


def main():
    generator, output = sys.argv[1], Path(sys.argv[2])
    first = subprocess.run([generator, "generate", "25"], check=True, capture_output=True).stdout
    if hashlib.sha256(first).hexdigest() != CORPUS_A_SHA256:
        raise SystemExit("m540-vectors does not reproduce corpus A")
    full = json.loads(subprocess.run([generator, "generate", "50"], check=True, capture_output=True).stdout)
    head = json.loads(first)
    if full["vectors"][:25] != head["vectors"]:
        raise SystemExit("generate 50 does not extend generate 25")
    corpus = {**full, "vectors": full["vectors"][25:]}
    seen = {field: {v[field] for v in head["vectors"]} for field in ("key", "message", "signature")}
    for vector in corpus["vectors"]:
        for field, values in seen.items():
            if vector[field] in values:
                raise SystemExit(f"{vector['id']}: {field} also appears in corpus A")
    data = json.dumps(corpus, indent=2).encode() + b"\n"
    output.write_bytes(data)
    print(json.dumps({"corpusA": CORPUS_A_SHA256, "corpusC": hashlib.sha256(data).hexdigest(),
                      "vectors": [corpus["vectors"][0]["id"], corpus["vectors"][-1]["id"]]}))


if __name__ == "__main__":
    main()
