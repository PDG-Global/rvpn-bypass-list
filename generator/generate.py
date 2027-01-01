#!/usr/bin/env python3
# rvpn bypass-list generator
#
# Builds per-country IPv4 prefix lists from the five RIR delegation stats
# files. Deterministic output, a source
# manifest with input hashes, and no timestamps inside the signed payload,
# so anyone can rebuild byte-identically and verify the published signature.
#
# Usage:
#   python3 generate.py --sources-dir <dir> --out <dir> --version <N>
#
# Outputs:
#   <out>/countries/<CC>.json        one file per country code (sorted ranges)
#   <out>/index.json                 {"type": "rvpn-bypass-list", "format": 1,
#                                     "version": N,
#                                     "countries": {"CC": {"ranges": n, "sha256": …}}}
#   <out>/manifest.json              source file names + sha256 + record counts
#
# Determinism: ranges are aggregated and sorted as (numeric address, prefix);
# dict/file ordering is alphabetical by country code; JSON is compact with
# sorted keys; nothing time-dependent enters any output. `version` is the
# caller-supplied integer (monotonic, chosen by the release process) so two
# runs over identical inputs produce identical bytes.

import argparse
import hashlib
import re
import ipaddress
import json
import sys
from pathlib import Path

RIR_FILES = [
    "delegated-apnic-latest",
    "delegated-arin-extended-latest",
    "delegated-ripencc-latest",
    "delegated-lacnic-latest",
    "delegated-afrinic-latest",
]

# Registry statuses counted as live delegations.
LIVE_STATUSES = {"allocated", "assigned"}

CC_RE = re.compile(r"[A-Z]{2}")

# Space that must never appear in a published list: the apps refuse to bypass
# it regardless, and the published data must not contain it either.
FORBIDDEN_NETWORKS = [
    ipaddress.ip_network(c)
    for c in (
        "0.0.0.0/8",        # "this network"
        "10.0.0.0/8",       # private
        "100.64.0.0/10",    # CGNAT
        "127.0.0.0/8",      # loopback
        "169.254.0.0/16",   # link-local
        "172.16.0.0/12",    # private
        "192.0.0.0/24",     # IETF protocol assignments
        "192.0.2.0/24",     # TEST-NET-1
        "192.88.99.0/24",    # deprecated 6to4 relay anycast (RFC 7526)
        "192.168.0.0/16",   # private
        "198.18.0.0/15",    # benchmarking
        "198.51.100.0/24",  # TEST-NET-2
        "203.0.113.0/24",   # TEST-NET-3
        "224.0.0.0/4",      # multicast
        "240.0.0.0/4",      # reserved
    )
]


def parse_delegations(path: Path):
    """Yield (country_code, ip_network) for every live IPv4 delegation.

    Fail-hard: any data row that is malformed aborts the build rather than
    silently warping the list."""
    count = 0
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        parts = line.strip().split("|")
        if len(parts) < 3 or parts[2] != "ipv4":
            continue  # version header, summary lines, ipv6/asn rows
        if parts[1] == "*":
            continue  # summary row
        # ARIN's extended format appends an 8th digest field; the other
        # registries use 7. Anything else is malformed.
        if len(parts) not in (7, 8):
            raise SystemExit(f"malformed row {lineno} in {path.name}: {line!r}")
        cc, start, num, status = parts[1].upper(), parts[3], parts[4], parts[6]
        if status not in LIVE_STATUSES:
            continue
        if not CC_RE.fullmatch(cc):
            # The country code becomes a file name: nothing else is acceptable.
            raise SystemExit(f"bad country code at row {lineno} in {path.name}: {cc!r}")
        try:
            n = int(num)
            if n <= 0:
                raise ValueError("non-positive count")
            first = ipaddress.IPv4Address(start)
            # summarize_address_range handles both misaligned power-of-two
            # blocks and non-power-of-two delegations uniformly, emitting the
            # minimal CIDR set (a single CIDR when the block is aligned).
            last = ipaddress.IPv4Address(int(first) + n - 1)
            nets = list(ipaddress.summarize_address_range(first, last))
        except (ValueError, ipaddress.AddressValueError):
            raise SystemExit(f"malformed row {lineno} in {path.name}: {line!r}")
        count += 1
        for net in nets:
            yield cc, net, count


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sources-dir", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--version", type=int, required=True,
                    help="monotonic list version chosen by the release process")
    args = ap.parse_args()

    by_country: dict[str, list[ipaddress.IPv4Network]] = {}
    manifest_entries = []
    for name in RIR_FILES:
        src = args.sources_dir / name
        if not src.exists():
            raise SystemExit(f"missing source file: {src}")
        data = src.read_bytes()
        # Header: version|registry|serial|records|startdate|enddate|UTCoffset
        # Record serial + dates so anyone rebuilding can fetch the matching
        # dated archive file instead of today's "-latest".
        header = None
        for line in data.decode("utf-8").splitlines():
            if line.startswith("#") or not line.strip():
                continue
            header = line.split("|")
            break
        if header is None or len(header) < 7:
            raise SystemExit(f"malformed header in {src.name}: {header!r}")
        records = 0
        for cc, net, records in parse_delegations(src):
            by_country.setdefault(cc, []).append(net)
        manifest_entries.append({
            "file": name,
            "serial": header[2],
            "start_date": header[4],
            "end_date": header[5],
            "sha256": hashlib.sha256(data).hexdigest(),
            "ipv4_records": records,
        })

    if args.out.exists() and any(args.out.iterdir()):
        raise SystemExit(f"output directory is not empty: {args.out}")

    out_countries = args.out / "countries"
    out_countries.mkdir(parents=True, exist_ok=True)
    index_countries = {}
    # Validate everything before writing anything, so a failed build never
    # leaves a half-written output tree.
    for cc in sorted(by_country):
        for net in by_country[cc]:
            for bad in FORBIDDEN_NETWORKS:
                if net.overlaps(bad):
                    raise SystemExit(
                        f"special-use range in source data for {cc}: {net}"
                    )

    for cc in sorted(by_country):
        agg = sorted(
            ipaddress.collapse_addresses(by_country[cc]),
            key=lambda n: (int(n.network_address), n.prefixlen),
        )
        payload = json.dumps(
            {"country": cc, "ranges": [str(n) for n in agg]},
            separators=(",", ":"), sort_keys=True,
        ).encode()
        (out_countries / f"{cc}.json").write_bytes(payload)
        index_countries[cc] = {
            "ranges": len(agg),
            "sha256": hashlib.sha256(payload).hexdigest(),
        }

    index = {
        "type": "rvpn-bypass-list",
        "format": 1,
        "version": args.version,
        "countries": index_countries,
    }
    (args.out / "index.json").write_bytes(
        json.dumps(index, separators=(",", ":"), sort_keys=True).encode()
    )
    (args.out / "manifest.json").write_bytes(
        json.dumps({"sources": manifest_entries}, indent=2).encode() + b"\n"
    )
    print(f"wrote {len(index_countries)} countries, version {args.version}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
