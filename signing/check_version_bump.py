#!/usr/bin/env python3
"""Advisory check that index.json version is 1 initially or exactly previous + 1.

CI protection is advisory only: the authoritative anti-rollback guard is the
client-side version monotonic check against max(last_accepted, bundled).
"""
from __future__ import annotations

import argparse
from pathlib import Path
import sys

try:
    from verify_release import VerifyError, _strict_json_loads
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from verify_release import VerifyError, _strict_json_loads


def _read_version(path: Path, label: str) -> int:
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        raise ValueError(f"{label}: base/candidate file not found: {path}")
    except OSError as exc:
        raise ValueError(f"{label}: cannot read {path} ({exc.strerror or type(exc).__name__})")
    data = _strict_json_loads(raw, label)
    if not isinstance(data, dict):
        raise ValueError(f"{label}: index must be a JSON object")
    version = data.get("version")
    if type(version) is not int or version < 1:
        raise ValueError(f"{label}: version must be an integer >= 1")
    return version


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--base", default="-",
                    help="old index.json path, or literal '-' for initial release "
                         "(nonexistent paths fail)")
    ap.add_argument("--candidate", required=True, help="candidate index.json path")
    args = ap.parse_args(argv)

    try:
        cand_v = _read_version(Path(args.candidate), "candidate")
        if args.base == "-":
            if cand_v != 1:
                print(f"error: initial release must have version 1, got {cand_v}", file=sys.stderr)
                return 1
            print(f"version check OK: initial release version {cand_v}")
            return 0
        base_v = _read_version(Path(args.base), "base")
    except (ValueError, VerifyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if cand_v != base_v + 1:
        print(
            f"error: version must equal previous + 1 ({base_v} + 1 = {base_v + 1}), got {cand_v}",
            file=sys.stderr,
        )
        return 1
    print(f"version check OK: {base_v} -> {cand_v}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
