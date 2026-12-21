"""Generate the cross-implementation test vectors of the 162-byte registry message.

The expected encodings are produced by registry_client.encode_message (Python). The Rust
host tests (model/) and check_message_vectors.mjs (JavaScript) re-encode every vector
independently and must match byte for byte. Field values are fixed, including boundary
values (0 and 2^64 - 1) and both network identities.

Usage: python make_message_vectors.py OUTPUT.json
"""
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import registry_client as rc  # noqa: E402


def filled(label: str) -> bytes:
    return hashlib.sha256(label.encode()).digest()


CASES = [
    ("enrollment-proof-basic", 1, rc.NETWORK_ID, bytes(rc.PROGRAM), filled("owner-a"), filled("key-a"), 0, 0, 1100),
    ("counter-increment-basic", 2, rc.NETWORK_ID, bytes(rc.PROGRAM), filled("owner-a"), filled("key-a"), 0, 1, 1100),
    ("revocation-basic", 3, rc.NETWORK_ID, bytes(rc.PROGRAM), filled("owner-a"), filled("key-a"), 0, 4, 1100),
    ("alternate-network", 1, rc.ALT_NETWORK_ID, bytes(rc.PROGRAM), filled("owner-a"), filled("key-a"), 0, 0, 1100),
    ("generation-after-cancel", 1, rc.NETWORK_ID, bytes(rc.PROGRAM), filled("owner-b"), filled("key-b"), 3, 0, 250),
    ("boundary-max", 2, rc.NETWORK_ID, bytes([0xff]) * 32, bytes([0xff]) * 32, bytes([0xff]) * 32,
     2**64 - 1, 2**64 - 1, 2**64 - 1),
    ("boundary-zero", 3, bytes(32), bytes(32), bytes(32), bytes(32), 0, 0, 0),
    ("little-endian-check", 2, rc.NETWORK_ID, bytes(rc.PROGRAM), filled("owner-c"), filled("key-c"),
     0x0102030405060708, 0x1112131415161718, 0x2122232425262728),
]


def main():
    vectors = []
    for name, kind, network, program, owner, digest, generation, nonce, expiry in CASES:
        message = rc.encode_message(kind, network, program, owner, digest, generation, nonce, expiry)
        vectors.append({"name": name, "kind": kind, "network": network.hex(), "program": program.hex(),
                        "owner": owner.hex(), "keyDigest": digest.hex(), "generation": str(generation),
                        "nonce": str(nonce), "expiry": str(expiry), "encoded": message.hex(),
                        "sha256": hashlib.sha256(message).hexdigest()})
    doc = {"format": "solqrypt-m55-message-vectors/1", "messageBytes": 162,
           "layout": "domain 'SolQrypt' [0,8), type [8], version 1 [9], network [10,42), program [42,74), "
                     "owner [74,106), key digest [106,138), generation u64 LE [138,146), nonce u64 LE [146,154), "
                     "expiry u64 LE [154,162)",
           "vectors": vectors}
    Path(sys.argv[1]).write_text(json.dumps(doc, indent=1) + "\n")


if __name__ == "__main__":
    main()
