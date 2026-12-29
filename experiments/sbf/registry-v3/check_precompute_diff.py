"""Prove that precompute_v3.c differs from the M5.4.1 precompute.c only by the scratch change.

Checks:
  1. After removing the leading comment block of each file, the blocks of precompute_v3.c
     marked "BEGIN M5.6 SCRATCH" ... "END M5.6 SCRATCH", and from precompute.c the
     original sqk_verify signature line, its opening brace and the five moved polynomial
     declarations (with the #ifdef that selected row or cur), both files are identical
     line for line.
  2. The moved declarations are exactly the scratch members (same types, same order).
  3. The leading comment of precompute_v3.c still contains every line of the original
     description.

Usage: python check_precompute_diff.py [ORIGINAL] [VARIANT]
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ORIGINAL = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE.parent / "precompute" / "precompute.c"
VARIANT = Path(sys.argv[2]) if len(sys.argv) > 2 else HERE / "precompute_v3.c"

SIGNATURE = "int32_t sqk_verify(const uint8_t *region, const uint8_t *m, const uint8_t *sig)"
MOVED = [
    "#ifdef SQ_SERIAL",
    "  SQK_ALIGN mld_polyvecl row; /* row i of A hat, as mld_polymat_eager holds it */",
    "#else",
    "  SQK_ALIGN mld_poly cur; /* one entry of A hat, as mld_polymat_lazy.cur holds it */",
    "#endif",
]
MOVED_SIMPLE = [
    "  SQK_ALIGN mld_polyvecl z;",
    "  SQK_ALIGN mld_poly cp;",
    "  SQK_ALIGN mld_poly w1;",
    "  SQK_ALIGN mld_poly tmp;",
]
MEMBERS = ["  mld_polyvecl z;", "  mld_poly cp;", "  mld_poly w1;", "  mld_poly tmp;", "#ifdef SQ_SERIAL",
           "  mld_polyvecl row;", "#else", "  mld_poly cur;", "#endif"]


def split_header(lines):
    end = next(i for i, line in enumerate(lines) if line.rstrip().endswith("*/"))
    return lines[: end + 1], lines[end + 1:]


def main():
    original = ORIGINAL.read_text().split("\n")
    variant = VARIANT.read_text().split("\n")
    o_head, o_body = split_header(original)
    v_head, v_body = split_header(variant)

    # 3. Original description preserved (except its first two lines, which named M5.4.1).
    missing = [line for line in o_head[3:-1] if line not in v_head]
    assert not missing, f"original description lines missing: {missing[:3]}"

    # 1. Strip the scratch blocks from the variant.
    stripped, inside, blocks = [], False, []
    for line in v_body:
        if line == "/* BEGIN M5.6 SCRATCH */":
            assert not inside
            inside = True
            blocks.append([])
            continue
        if line == "/* END M5.6 SCRATCH */":
            assert inside
            inside = False
            continue
        (blocks[-1] if inside else stripped).append(line)
    assert not inside and len(blocks) == 2, f"expected 2 scratch blocks, found {len(blocks)}"

    # Strip the signature, brace and moved declarations from the original.
    expected, i = [], 0
    removed = []
    while i < len(o_body):
        line = o_body[i]
        if line == SIGNATURE:
            assert o_body[i + 1] == "{"
            removed += [line, "{"]
            i += 2
            continue
        if o_body[i:i + len(MOVED)] == MOVED:
            removed += MOVED
            i += len(MOVED)
            continue
        if line in MOVED_SIMPLE:
            removed.append(line)
            i += 1
            continue
        expected.append(line)
        i += 1
    assert len(removed) == 2 + len(MOVED) + len(MOVED_SIMPLE), removed

    if stripped != expected:
        for n, (a, b) in enumerate(zip(expected, stripped)):
            if a != b:
                raise SystemExit(f"FAIL: first difference at stripped line {n + 1}:\n  original: {a!r}\n  variant:  {b!r}")
        raise SystemExit(f"FAIL: length differs ({len(expected)} vs {len(stripped)})")

    # 2. Scratch members = moved declarations, in order.
    first = blocks[0]
    start = first.index("struct sqk_verify_scratch")
    members = first[start + 2: first.index("};", start)]
    assert members == MEMBERS, members

    print(f"OK: {len(expected)} lines identical outside the 2 scratch blocks; "
          f"{len(removed)} original lines replaced (signature, brace, 5 moved declarations); "
          f"scratch members match the moved locals; original description preserved.")


if __name__ == "__main__":
    main()
