"""Checks that no token the stand-in identity provider issued appears in any given file (CI only).

Reads the secrets file the stand-in identity provider wrote (access, ID and
refresh tokens and device codes) and searches every given file, and every file
below every given folder, for each of them as UTF-8 and as UTF-16 text. For a
JWT it also searches for its signature part alone, so a partly masked token is
found as well. Prints one JSON object that names files and fingerprints only,
never a secret, and exits with 1 if anything was found or a given path does
not exist.

Usage: python -I secret_scan.py --secrets idp-secrets.jsonl <file or folder> [...]
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

# Shorter values would match by chance; every secret of the stand-in is far longer.
_MIN_NEEDLE_CHARS = 16


def _needles(secrets_file: Path) -> list[tuple[str, str, bytes]]:
    """(kind, fingerprint, needle bytes) for every secret, in UTF-8 and UTF-16-LE."""
    found: list[tuple[str, str, bytes]] = []
    for line in secrets_file.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        value = str(item["value"])
        kind = str(item["kind"])
        print_id = hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]
        parts = [(kind, value)]
        if value.count(".") == 2 and len(value.rsplit(".", 1)[1]) >= _MIN_NEEDLE_CHARS:
            parts.append((f"{kind} signature", value.rsplit(".", 1)[1]))
        for label, text in parts:
            if len(text) < _MIN_NEEDLE_CHARS:
                continue
            found.append((label, print_id, text.encode("utf-8")))
            found.append((label + " (UTF-16)", print_id, text.encode("utf-16-le")))
    return found


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--secrets", required=True)
    parser.add_argument("paths", nargs="+")
    args = parser.parse_args()

    needles = _needles(Path(args.secrets))
    files: list[Path] = []
    missing: list[str] = []
    for given in args.paths:
        path = Path(given)
        if path.is_file():
            files.append(path)
        elif path.is_dir():
            files.extend(sorted(p for p in path.rglob("*") if p.is_file()))
        else:
            missing.append(given)

    findings: list[dict[str, str]] = []
    checked: dict[str, int] = {}
    for path in files:
        data = path.read_bytes()
        checked[str(path)] = len(data)
        for label, print_id, needle in needles:
            if needle in data:
                findings.append({"file": str(path), "kind": label, "secret_sha256_prefix": print_id})

    kinds: dict[str, int] = {}
    for label, _, _ in needles:
        if not label.endswith("(UTF-16)") and not label.endswith("signature"):
            kinds[label] = kinds.get(label, 0) + 1
    print(
        json.dumps(
            {
                "secrets_by_kind": kinds,
                "files_checked": checked,
                "missing_paths": missing,
                "findings": findings,
            },
            indent=2,
        )
    )
    return 1 if findings or missing or not needles else 0


if __name__ == "__main__":
    sys.exit(main())
