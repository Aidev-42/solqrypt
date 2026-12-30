"""Verify private preview tarballs without extraction; compare every intended file."""
import hashlib
import json
import pathlib
import sys
import tarfile

MAX_MEMBER = 128 * 1024 * 1024
MAX_TOTAL = 256 * 1024 * 1024


def verify(archive, directory, expected):
    root = pathlib.Path(directory).resolve(strict=True)
    found = {}
    total = 0
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar:
            name = member.name
            if not name.startswith("package/"):
                raise ValueError("unexpected archive prefix")
            relative = name[len("package/"):]
            if relative not in expected or relative in found or member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or member.sparse is not None:
                raise ValueError(f"unexpected, duplicate or non-regular member: {relative!r}")
            if member.size <= 0 or member.size > MAX_MEMBER:
                raise ValueError("unexpected member size")
            total += member.size
            if total > MAX_TOTAL:
                raise ValueError("archive exceeds preview size limit")
            source = root / relative
            if source.resolve(strict=True) != source or not source.is_file():
                raise ValueError("non-regular or redirected source")
            if source.stat().st_size != member.size:
                raise ValueError(f"size mismatch: {relative}")
            stream = tar.extractfile(member)
            if stream is None:
                raise ValueError("unreadable archive member")
            with stream:
                data = stream.read()
            if data != source.read_bytes():
                raise ValueError(f"content mismatch: {relative}")
            found[relative] = {
                "bytes": member.size, "sha256": hashlib.sha256(data).hexdigest(),
            }
    if set(found) != set(expected):
        raise ValueError("archive inventory incomplete")
    return dict(sorted(found.items()))


if __name__ == "__main__":
    try:
        # Exact trusted member names are passed over stdin by the packaging wrapper.
        names = json.load(sys.stdin)
        if not isinstance(names, list) or len(names) != len(set(names)):
            raise ValueError("invalid expected inventory")
        print(json.dumps(verify(sys.argv[1], sys.argv[2], names), sort_keys=True))
    except (OSError, ValueError, tarfile.TarError) as error:
        raise SystemExit(f"Archive verification failed: {error}") from None
