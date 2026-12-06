#!/usr/bin/env python3
"""Bump the patch component of the version found in a release `latest.json`.

Used by the release workflow so `desktop_version` / `android_version` can be
left blank and still land one patch above the last published version.

Usage:
    python3 scripts/ci/next_version.py --latest path/to/latest.json --kind desktop

Prints the bumped version, or exits non-zero when the manifest is missing or
does not carry that kind.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def bump(version: str) -> str | None:
    core = version.strip().lstrip("v").split("-", 1)[0].split("+", 1)[0]
    parts = core.split(".")
    if len(parts) != 3 or not all(part.isdigit() for part in parts):
        return None
    major, minor, patch = (int(part) for part in parts)
    patch += 1
    if patch > 999:
        patch = 0
        minor += 1
    if minor > 999:
        minor = 0
        major += 1
    return f"{major}.{minor}.{patch}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--latest", required=True)
    parser.add_argument("--kind", required=True, choices=["desktop", "android"])
    args = parser.parse_args(argv)

    path = Path(args.latest)
    if not path.is_file():
        print(f"error: {path} not found", file=sys.stderr)
        return 1
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        print(f"error: reading {path}: {error}", file=sys.stderr)
        return 1

    version = (manifest.get(args.kind) or {}).get("version")
    if not isinstance(version, str):
        print(f"error: {path} has no {args.kind}.version", file=sys.stderr)
        return 1

    bumped = bump(version)
    if bumped is None:
        print(f"error: {args.kind}.version {version!r} is not MAJOR.MINOR.PATCH", file=sys.stderr)
        return 1

    print(bumped)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
