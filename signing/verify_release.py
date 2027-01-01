#!/usr/bin/env python3
"""Pure-stdlib + OpenSSL 3 verifier for signed rvpn-bypass-list releases.

Requires OpenSSL 3 for Ed25519 `pkeyutl -verify -rawin` (LibreSSL is rejected by
preflight). Set OPENSSL3=/path/to/openssl3 to override binary discovery.

Exit codes: 0 = verified (status "ok"), 3 = already-known version (status "noop"),
1 = verification failure.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

PAYLOAD_PREFIX = b"rvpn-bypass-list/v1\n"
SPKI_DER_PREFIX = bytes.fromhex("302a300506032b6570032100")
MAX_INDEX_BYTES = 64 * 1024
SIG_ENVELOPE_BYTES = 126
MAX_COUNTRY_BYTES = 1024 * 1024
HOMEBREW_OPENSSL3 = "/opt/homebrew/opt/openssl@3/bin/openssl"

FORBIDDEN_NETWORKS = [
    ipaddress.ip_network(c)
    for c in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
    )
]


class VerifyError(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class RollbackError(VerifyError):
    pass


def _is_openssl3(binary: str) -> bool:
    try:
        res = subprocess.run([binary, "version"], capture_output=True, text=True, timeout=10)
    except OSError:
        return False
    fields = (res.stdout or "").strip().split()
    if res.returncode == 0 and len(fields) >= 2 and fields[0] == "OpenSSL":
        major = fields[1].split(".")[0]
        return major.isdigit() and int(major) >= 3
    return False


def find_openssl3() -> str:
    env_bin = os.environ.get("OPENSSL3")
    if env_bin:
        resolved = env_bin if os.path.dirname(env_bin) else shutil.which(env_bin)
        if resolved and os.path.isfile(resolved) and os.access(resolved, os.X_OK) and _is_openssl3(resolved):
            return resolved
        raise VerifyError(
            f"OPENSSL3 ({env_bin}) is not an executable OpenSSL 3 binary (LibreSSL is not supported)"
        )

    candidates = [HOMEBREW_OPENSSL3]
    path_bin = shutil.which("openssl")
    if path_bin:
        candidates.append(path_bin)

    for cand in candidates:
        resolved = cand if os.path.dirname(cand) else shutil.which(cand)
        if not resolved or not os.path.isfile(resolved) or not os.access(resolved, os.X_OK):
            continue
        try:
            res = subprocess.run(
                [resolved, "version"], capture_output=True, text=True, timeout=10
            )
        except OSError:
            continue
        fields = (res.stdout or "").strip().split()
        if res.returncode == 0 and len(fields) >= 2 and fields[0] == "OpenSSL":
            major = fields[1].split(".")[0]
            if major.isdigit() and int(major) >= 3:
                return resolved
    raise VerifyError(
        "OpenSSL 3 is required (LibreSSL is not supported); set OPENSSL3=/path/to/openssl3"
    )


def _no_duplicate_keys(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise VerifyError(f"duplicate JSON key: {k}")
        out[k] = v
    return out


def _reject_constant(value):
    raise VerifyError(f"non-standard JSON constant refused: {value}")


def _strict_json_loads(raw: bytes, label: str):
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise VerifyError(f"{label}: not valid UTF-8")
    try:
        return json.loads(
            text,
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except json.JSONDecodeError:
        raise VerifyError(f"{label}: invalid JSON")


def load_trusted_keys(path: Path) -> dict:
    p = Path(path)
    try:
        raw = p.read_bytes()
    except OSError as exc:
        raise VerifyError(f"cannot read trusted keys file {p}: {exc.strerror}")
    data = _strict_json_loads(raw, "trusted_keys.json")
    if not isinstance(data, dict) or not isinstance(data.get("keys"), dict):
        raise VerifyError('trusted_keys.json must be an object with a "keys" object')
    return data["keys"]


def _pinned_raw_pubkey(entry) -> bytes:
    if isinstance(entry, (bytes, bytearray)):
        raw = bytes(entry)
    elif isinstance(entry, str):
        try:
            raw = base64.b64decode(entry, validate=True)
        except (binascii.Error, ValueError):
            raise VerifyError("pinned public key is not valid base64")
    else:
        raise VerifyError("pinned public key has invalid type")
    if len(raw) != 32:
        raise VerifyError("pinned raw Ed25519 public key must be 32 bytes")
    return raw


def _verify_signature_openssl(openssl: str, raw_pub: bytes, raw_index: bytes, sig: bytes) -> None:
    if len(raw_pub) != 32:
        raise VerifyError("pinned raw Ed25519 public key must be 32 bytes")
    spki_der = SPKI_DER_PREFIX + raw_pub
    try:
        with tempfile.TemporaryDirectory(prefix="rvpn-pub-verify-") as td:
            d = Path(td)
            der_path = d / "pub.der"
            payload_path = d / "payload.bin"
            sig_path = d / "sig.bin"
            der_path.write_bytes(spki_der)
            payload_path.write_bytes(PAYLOAD_PREFIX + raw_index)
            sig_path.write_bytes(sig)
            res = subprocess.run(
                [
                    openssl, "pkeyutl", "-verify", "-rawin", "-pubin",
                    "-inkey", str(der_path), "-keyform", "DER",
                    "-in", str(payload_path),
                    "-sigfile", str(sig_path),
                ],
                capture_output=True,
                timeout=30,
            )
            if res.returncode != 0:
                raise VerifyError("Ed25519 signature verification failed")
    except subprocess.TimeoutExpired:
        raise VerifyError("signature verification timed out")


def _parse_envelope(raw_sig: bytes) -> tuple[str, bytes]:
    if len(raw_sig) != SIG_ENVELOPE_BYTES:
        raise VerifyError(f"index.json.sig must be exactly {SIG_ENVELOPE_BYTES} bytes")
    env = _strict_json_loads(raw_sig, "index.json.sig")
    if not isinstance(env, dict) or set(env) != {"key_id", "sig"}:
        raise VerifyError('index.json.sig must have exactly keys "key_id" and "sig"')
    key_id = env["key_id"]
    sig_b64 = env["sig"]
    if not isinstance(key_id, str) or not re.fullmatch(r"[0-9a-f]{16}", key_id):
        raise VerifyError("key_id must be 16 lowercase hex characters")
    if not isinstance(sig_b64, str) or not re.fullmatch(r"[A-Za-z0-9+/]{86}==", sig_b64):
        raise VerifyError("sig must be 88-char standard base64 ending in ==")
    try:
        sig = base64.b64decode(sig_b64, validate=True)
    except (binascii.Error, ValueError):
        raise VerifyError("sig is not valid base64")
    if len(sig) != 64 or base64.b64encode(sig).decode("ascii") != sig_b64:
        raise VerifyError("sig must be canonical base64 of a 64-byte signature")
    canonical = json.dumps(env, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if canonical != raw_sig:
        raise VerifyError("index.json.sig is not canonical JSON")
    return key_id, sig


def _validate_index_schema(obj) -> dict:
    if not isinstance(obj, dict) or set(obj) != {"type", "format", "version", "countries"}:
        raise VerifyError('index.json must have exactly keys "type", "format", "version", "countries"')
    if obj["type"] != "rvpn-bypass-list" or not isinstance(obj["type"], str):
        raise VerifyError('index "type" must be "rvpn-bypass-list"')
    if type(obj["format"]) is not int or obj["format"] != 1:
        raise VerifyError('index "format" must be integer 1')
    if type(obj["version"]) is not int or obj["version"] < 1:
        raise VerifyError('index "version" must be an integer >= 1')
    countries = obj["countries"]
    if not isinstance(countries, dict) or not countries:
        raise VerifyError('index "countries" must be a non-empty object')
    for cc, entry in countries.items():
        if not isinstance(cc, str) or not re.fullmatch(r"[A-Z]{2}", cc):
            raise VerifyError(f"invalid country code key: {cc!r}")
        if not isinstance(entry, dict) or set(entry) != {"ranges", "sha256"}:
            raise VerifyError(f"country entry {cc} must have exactly keys ranges and sha256")
        if type(entry["ranges"]) is not int or entry["ranges"] < 0:
            raise VerifyError(f"country entry {cc} ranges must be an integer >= 0")
        if not isinstance(entry["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", entry["sha256"]):
            raise VerifyError(f"country entry {cc} sha256 must be 64 lowercase hex characters")
    return obj


def _as_networks(items, label: str):
    nets = []
    for item in items or ():
        try:
            if isinstance(item, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
                net = item
            elif isinstance(item, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
                net = ipaddress.ip_network(f"{item}/{'32' if item.version == 4 else '128'}", strict=False)
            else:
                s = str(item)
                if "/" not in s:
                    addr = ipaddress.ip_address(s)
                    s = f"{addr}/{32 if addr.version == 4 else 128}"
                net = ipaddress.ip_network(s, strict=False)
        except ValueError as exc:
            raise VerifyError(f"invalid {label} value {item!r}: {exc}")
        nets.append(net)
    return nets


def _verify_country_bytes(cc: str, entry: dict, data: bytes, server_nets, local_nets) -> None:
    if hashlib.sha256(data).hexdigest() != entry["sha256"]:
        raise VerifyError(f"country sha256 mismatch for {cc}")
    cobj = _strict_json_loads(data, f"countries/{cc}.json")
    if not isinstance(cobj, dict) or set(cobj) != {"country", "ranges"}:
        raise VerifyError(f"countries/{cc}.json must have exactly keys country and ranges")
    if cobj["country"] != cc or not isinstance(cobj["country"], str):
        raise VerifyError(f"countries/{cc}.json country field mismatch (expected {cc})")
    ranges = cobj["ranges"]
    if not isinstance(ranges, list) or not all(isinstance(s, str) for s in ranges):
        raise VerifyError(f"countries/{cc}.json ranges must be a list of strings")

    nets = []
    for s in ranges:
        if "/" not in s:
            raise VerifyError(f"missing prefix length in CIDR {s!r} for {cc}")
        try:
            net = ipaddress.IPv4Network(s, strict=False)
        except ValueError:
            raise VerifyError(f"invalid IPv4 CIDR {s!r} in {cc}")
        if str(net) != s:
            raise VerifyError(f"non-canonical IPv4 CIDR {s!r} in {cc} (expected {net})")
        if net.prefixlen == 0 or net == ipaddress.IPv4Network("0.0.0.0/0"):
            raise VerifyError(f"default route 0.0.0.0/0 is forbidden in {cc}")
        nets.append(net)

    canonical = [
        str(n)
        for n in sorted(
            ipaddress.collapse_addresses(nets),
            key=lambda n: (int(n.network_address), n.prefixlen),
        )
    ]
    if ranges != canonical:
        raise VerifyError(f"ranges for {cc} are not sorted canonical non-overlapping CIDRs")

    if entry["ranges"] != len(ranges):
        raise VerifyError(
            f"ranges count mismatch for {cc}: index says {entry['ranges']}, file has {len(ranges)}"
        )

    overlaps = sorted({str(bad) for net in nets for bad in FORBIDDEN_NETWORKS if net.overlaps(bad)})
    if overlaps:
        raise VerifyError(f"forbidden network overlap in {cc}: {', '.join(overlaps)}")

    server_overlaps = sorted({
        str(sn) for net in nets for sn in server_nets if sn.version == 4 and net.overlaps(sn)
    })
    if server_overlaps:
        raise VerifyError(f"server IP overlap in {cc}: {', '.join(server_overlaps)}")

    local_overlaps = sorted({
        str(ln) for net in nets for ln in local_nets if ln.version == 4 and net.overlaps(ln)
    })
    if local_overlaps:
        raise VerifyError(f"local network overlap in {cc}: {', '.join(local_overlaps)}")


def _read_bounded(path: Path, limit: int, label: str) -> bytes:
    path = Path(path)
    if path.is_symlink():
        raise VerifyError(f"{label} must not be a symlink")
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise VerifyError(f"cannot open {label}: {exc.strerror or type(exc).__name__}") from None
    try:
        with os.fdopen(fd, "rb") as fh:
            return fh.read(limit + 1)
    except OSError as exc:
        raise VerifyError(f"cannot read {label}: {exc.strerror or type(exc).__name__}") from None


def _stage_verified(stage_to: Path, verified_files: dict[str, bytes]) -> None:
    """Claim stage_to exclusively via os.mkdir and write per-file atomically.

    The destination directory becomes visible at mkdir time (not an atomic
    directory swap for concurrent readers). Never touches pre-existing paths.
    """
    stage_to = Path(stage_to)
    try:
        stage_to.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise VerifyError(f"cannot create --stage-to parent directory: {exc.strerror}") from None

    try:
        os.mkdir(stage_to)
    except FileExistsError:
        raise VerifyError(f"--stage-to destination already exists (refusing overwrite): {stage_to}") from None
    except OSError as exc:
        raise VerifyError(f"cannot create --stage-to directory {stage_to}: {exc.strerror}") from None

    created_files = []
    created_dirs = []
    try:
        for rel, content in sorted(verified_files.items()):
            target = stage_to / rel
            parent = target.parent
            if parent != stage_to and parent not in created_dirs:
                os.mkdir(parent)
                created_dirs.append(parent)
            fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.tmp-", dir=str(parent))
            tmp_path = Path(tmp_name)
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(content)
                    fh.flush()
                os.chmod(tmp_name, 0o644)
                os.replace(tmp_name, target)
                created_files.append(target)
            finally:
                if tmp_path.exists():
                    try:
                        os.unlink(tmp_path)
                    except OSError:
                        pass
    except Exception as exc:
        for p in reversed(created_files):
            try:
                p.unlink()
            except OSError:
                pass
        for d in sorted(created_dirs, key=lambda p: len(p.parts), reverse=True):
            try:
                os.rmdir(d)
            except OSError:
                pass
        try:
            os.rmdir(stage_to)
        except OSError:
            pass
        if isinstance(exc, VerifyError):
            raise
        raise VerifyError(f"failed to write staged files into {stage_to}: {exc}") from None


def verify_release(
    root,
    trusted_keys: dict,
    last_accepted: int = 0,
    bundled: int = 0,
    server_ips=(),
    local_networks=(),
    stage_to=None,
) -> dict:
    root = Path(root)
    for label, v in (("last_accepted", last_accepted), ("bundled", bundled)):
        if type(v) is not int or v < 0:
            raise VerifyError(f"{label} must be a non-negative integer")

    index_path = root / "index.json"
    sig_path = root / "index.json.sig"

    raw_sig = _read_bounded(sig_path, SIG_ENVELOPE_BYTES, "index.json.sig")
    if len(raw_sig) != SIG_ENVELOPE_BYTES:
        raise VerifyError(f"index.json.sig must be exactly {SIG_ENVELOPE_BYTES} bytes")

    raw_index = _read_bounded(index_path, MAX_INDEX_BYTES, "index.json")
    if len(raw_index) > MAX_INDEX_BYTES:
        raise VerifyError(f"index.json exceeds size cap of {MAX_INDEX_BYTES} bytes")

    key_id, sig = _parse_envelope(raw_sig)
    if key_id not in trusted_keys:
        raise VerifyError(f"unknown key_id: {key_id}")
    raw_pub = _pinned_raw_pubkey(trusted_keys[key_id])

    openssl = find_openssl3()
    _verify_signature_openssl(openssl, raw_pub, raw_index, sig)

    index = _validate_index_schema(_strict_json_loads(raw_index, "index.json"))
    version = index["version"]
    floor = max(last_accepted, bundled)
    if version < floor:
        raise RollbackError(f"rollback rejected: version {version} is below max(last_accepted, bundled)={floor}")
    if version == floor:
        return {"status": "noop", "version": version}

    server_nets = _as_networks(server_ips, "--server-ip")
    local_nets = _as_networks(local_networks, "--local-network")

    countries = index["countries"]
    countries_dir = root / "countries"
    if not countries_dir.is_dir():
        raise VerifyError("missing countries directory")
    resolved_root = root.resolve()
    resolved_countries = countries_dir.resolve()
    if not resolved_countries.is_relative_to(resolved_root):
        raise VerifyError("countries directory escapes release root")

    verified_files = {
        "index.json": raw_index,
        "index.json.sig": raw_sig,
    }
    for cc in sorted(countries):
        entry = countries[cc]
        cpath = countries_dir / f"{cc}.json"
        if cpath.is_symlink():
            raise VerifyError(f"symlink country file refused: {cc}")
        resolved = cpath.resolve()
        if resolved.parent != resolved_countries or not resolved.is_relative_to(resolved_countries):
            raise VerifyError(f"country file escapes countries directory: {cc}")
        data = _read_bounded(cpath, MAX_COUNTRY_BYTES, f"countries/{cc}.json")
        if len(data) > MAX_COUNTRY_BYTES:
            raise VerifyError(f"country file {cc} exceeds size cap of {MAX_COUNTRY_BYTES} bytes")
        _verify_country_bytes(cc, entry, data, server_nets, local_nets)
        verified_files[f"countries/{cc}.json"] = data

    if stage_to is not None:
        _stage_verified(Path(stage_to), verified_files)

    return {"status": "ok", "version": version}


def main(argv=None) -> int:
    default_trusted = Path(__file__).resolve().parent / "trusted_keys.json"
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", type=Path, default=Path("."),
                    help="directory containing index.json, index.json.sig, countries/")
    ap.add_argument("--trusted-keys", type=Path, default=default_trusted,
                    help='JSON file of the form {"keys": {"<key_id>": "<pubkey_base64>"}}')
    ap.add_argument("--last-accepted", type=int, default=0)
    ap.add_argument("--bundled", type=int, default=0)
    ap.add_argument("--server-ip", action="append", default=[], dest="server_ips",
                    help="active VPN server IPv4 address or CIDR (repeatable)")
    ap.add_argument("--local-network", action="append", default=[], dest="local_networks",
                    help="local LAN CIDR (repeatable)")
    ap.add_argument("--stage-to", type=Path, default=None,
                    help="exclusively create this non-existing directory (via os.mkdir) and write verified files into it")
    args = ap.parse_args(argv)

    try:
        trusted = load_trusted_keys(args.trusted_keys)
        result = verify_release(
            root=args.root,
            trusted_keys=trusted,
            last_accepted=args.last_accepted,
            bundled=args.bundled,
            server_ips=args.server_ips,
            local_networks=args.local_networks,
            stage_to=args.stage_to,
        )
    except VerifyError as exc:
        print(f"error: {exc.reason}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(result, sort_keys=True))
    return 3 if result["status"] == "noop" else 0


if __name__ == "__main__":
    sys.exit(main())
