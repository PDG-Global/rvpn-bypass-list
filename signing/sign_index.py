#!/usr/bin/env python3
"""Sign index.json with an OpenSSL-encrypted Ed25519 key.

The private key is decrypted in memory only; plaintext private key material is
never written to disk. Passphrases are read from a non-terminal file descriptor
(--pass-fd, e.g. an anonymous pipe fed by getpass), never from a tty, argv, or
environment variables. Python immutable bytes/str objects (passphrase, PEM bytes,
loaded key objects) cannot be reliably zeroed in RAM and may remain in interpreter
memory until GC/exit; zeroing of the decrypted-PEM bytearray is best-effort only.
The signer requires the Python 'cryptography' package (imported lazily only when
decoding/signing a key) and OpenSSL 3 (LibreSSL is not supported).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HAS_CRYPTOGRAPHY = importlib.util.find_spec("cryptography") is not None

PAYLOAD_PREFIX = b"rvpn-bypass-list/v1\n"
DEFAULT_ENCRYPTED_KEY = ".config/pdg-release/rvpn-bypass-list-signing.key.enc"
DEFAULT_TRUSTED_KEYS = Path(__file__).resolve().parent / "trusted_keys.json"
HOMEBREW_OPENSSL3 = "/opt/homebrew/opt/openssl@3/bin/openssl"


class SignError(Exception):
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
        raise SignError(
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
        if _is_openssl3(resolved):
            return resolved
    raise SignError(
        "OpenSSL 3 is required (LibreSSL is not supported); set OPENSSL3=/path/to/openssl3"
    )


def read_passphrase(fd: int) -> bytes:
    data = bytearray()
    try:
        while True:
            if os.isatty(fd):
                raise SignError(
                    "refusing to read passphrase from a terminal (tty) fd: "
                    "pipe it from a hidden getpass wrapper over an anonymous pipe fd"
                )
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            nl = chunk.find(b"\n")
            if nl != -1:
                data.extend(chunk[:nl])
                break
            data.extend(chunk)
    except OSError as exc:
        raise SignError(f"could not read passphrase from --pass-fd {fd}: {exc.strerror}")
    return bytes(data).rstrip(b"\r")


def decrypt_private_key(openssl: str, enc_path: Path, passphrase: bytes) -> bytearray:
    if not enc_path.is_file():
        raise SignError(f"encrypted key file not found: {enc_path}")
    ciphertext = enc_path.read_bytes()
    rfd, wfd = os.pipe()
    proc = None
    try:
        proc = subprocess.Popen(
            [
                openssl, "enc", "-d", "-aes-256-cbc", "-pbkdf2", "-iter", "600000",
                "-pass", f"fd:{rfd}",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            pass_fds=(rfd,),
        )
        os.close(rfd)
        rfd = -1
        payload = passphrase + b"\n"
        view = memoryview(payload)
        while view:
            written = os.write(wfd, view)
            view = view[written:]
        os.close(wfd)
        wfd = -1
        out, _err = proc.communicate(input=ciphertext, timeout=60)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        raise SignError("key decryption timed out")
    finally:
        if rfd != -1:
            os.close(rfd)
        if wfd != -1:
            os.close(wfd)
    if proc.returncode != 0 or not out:
        raise SignError("failed to decrypt signing key (wrong passphrase or corrupt key file)")
    return bytearray(out)


def _load_ed25519_private_key(pem_bytes: bytes):
    if not HAS_CRYPTOGRAPHY:
        raise SignError("Python package 'cryptography' is required for signing")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        PublicFormat,
        load_pem_private_key,
    )
    try:
        priv = load_pem_private_key(pem_bytes, password=None)
    except Exception as exc:
        raise SignError(f"decrypted key could not be loaded as a PEM private key ({type(exc).__name__})")
    if not isinstance(priv, Ed25519PrivateKey):
        raise SignError("signing key must be an Ed25519 private key")
    pub = priv.public_key()
    raw_pub = pub.public_bytes(encoding=Encoding.Raw, format=PublicFormat.Raw)
    pub_pem = pub.public_bytes(encoding=Encoding.PEM, format=PublicFormat.SubjectPublicKeyInfo)
    return priv, raw_pub, pub_pem


def _reject_dup_keys(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise SignError(f"duplicate JSON key in trusted keys file: {k}")
        out[k] = v
    return out


def load_trusted_keys_map(path: Path) -> dict:
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise SignError(f"cannot read trusted keys file {path}: {exc.strerror}")
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_dup_keys)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SignError(f"invalid JSON in trusted keys file: {type(exc).__name__}")
    if not isinstance(data, dict) or not isinstance(data.get("keys"), dict):
        raise SignError('trusted keys file must be an object with a "keys" object')
    return data["keys"]


def _preflight_index(raw: bytes) -> dict:
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise SignError("index.json is not valid UTF-8 JSON")
    if not isinstance(obj, dict):
        raise SignError("index.json must be a JSON object")
    if obj.get("type") != "rvpn-bypass-list":
        raise SignError('index.json "type" must be "rvpn-bypass-list"')
    if type(obj.get("format")) is not int or obj["format"] != 1:
        raise SignError('index.json "format" must be integer 1')
    if type(obj.get("version")) is not int or obj["version"] < 1:
        raise SignError('index.json "version" must be a positive integer')
    if set(obj) != {"type", "format", "version", "countries"}:
        raise SignError("index.json has missing or unexpected fields")
    canonical = json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if canonical != raw:
        raise SignError("index.json is not canonical compact sorted-key JSON without trailing newline")
    return obj


def _cross_verify_openssl(openssl: str, pub_pem: bytes, payload: bytes, sig: bytes) -> None:
    tmpdir = tempfile.TemporaryDirectory(prefix="rvpn-sign-verify-")
    try:
        d = Path(tmpdir.name)
        pub_path = d / "pub.pem"
        payload_path = d / "payload.bin"
        sig_path = d / "sig.bin"
        pub_path.write_bytes(pub_pem)
        payload_path.write_bytes(payload)
        sig_path.write_bytes(sig)
        res = subprocess.run(
            [
                openssl, "pkeyutl", "-verify", "-rawin", "-pubin",
                "-inkey", str(pub_path),
                "-in", str(payload_path),
                "-sigfile", str(sig_path),
            ],
            capture_output=True,
            timeout=30,
        )
        if res.returncode != 0:
            raise SignError("OpenSSL cross-verification of generated signature failed")
    except subprocess.TimeoutExpired:
        raise SignError("OpenSSL cross-verification timed out")
    finally:
        tmpdir.cleanup()


def _write_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, path)
        tmp_name = None
    finally:
        if tmp_name is not None and os.path.exists(tmp_name):
            os.unlink(tmp_name)


def sign_file(
    index_path: Path,
    out_path: Path | None = None,
    encrypted_key: Path | None = None,
    pass_fd: int = 0,
    expect_key_id: str | None = None,
    expect_pubkey_b64: str | None = None,
    trusted_keys_path: Path | None = None,
    trusted_keys: dict | None = None,
) -> dict:
    """Sign canonical index.json after checking key identity and pinning rules.

    Pinning rules: if expect_key_id is omitted, derived key_id must be present in
    trusted keys (default signing/trusted_keys.json). Whenever derived key_id is
    present in trusted keys, derived public key base64 must equal its entry.
    """
    index_path = Path(index_path)
    out_path = Path(out_path) if out_path else index_path.parent / "index.json.sig"
    encrypted_key = Path(encrypted_key) if encrypted_key else (
        Path.home() / DEFAULT_ENCRYPTED_KEY
    )

    raw_index = index_path.read_bytes()
    _preflight_index(raw_index)

    openssl = find_openssl3()
    passphrase = read_passphrase(pass_fd)
    if not HAS_CRYPTOGRAPHY:
        raise SignError("Python package 'cryptography' is required for signing")
    pem_buf = decrypt_private_key(openssl, encrypted_key, passphrase)
    try:
        priv, raw_pub, pub_pem = _load_ed25519_private_key(bytes(pem_buf))
        key_id = hashlib.sha256(raw_pub).hexdigest()[:16]
        pub_b64 = base64.b64encode(raw_pub).decode("ascii")

        if expect_key_id is not None and key_id != expect_key_id:
            raise SignError(f"key_id mismatch: derived {key_id}, expected {expect_key_id}")
        if expect_pubkey_b64 is not None:
            if pub_b64 != expect_pubkey_b64.strip():
                raise SignError("public key mismatch: derived key does not match --expect-pubkey-b64")

        if trusted_keys is not None:
            pins = trusted_keys
        else:
            pins = load_trusted_keys_map(trusted_keys_path or DEFAULT_TRUSTED_KEYS)
        if expect_key_id is None and key_id not in pins:
            raise SignError(
                f"derived key_id {key_id} is not pinned in trusted keys; pass --expect-key-id explicitly "
                "or add the key to trusted keys"
            )
        if key_id in pins and pins[key_id] != pub_b64:
            raise SignError(f"derived public key does not match pinned public key for {key_id} in trusted keys")

        payload = PAYLOAD_PREFIX + raw_index
        sig = priv.sign(payload)
        if len(sig) != 64:
            raise SignError(f"unexpected signature length {len(sig)}")

        _cross_verify_openssl(openssl, pub_pem, payload, sig)
    finally:
        pem_buf[:] = b"\x00" * len(pem_buf)
        del pem_buf
        passphrase = b""

    envelope = {
        "key_id": key_id,
        "sig": base64.b64encode(sig).decode("ascii"),
    }
    raw_sig = json.dumps(envelope, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if len(raw_sig) != 126:
        raise SignError(f"internal error: envelope is {len(raw_sig)} bytes, expected 126")
    if json.loads(raw_sig.decode("utf-8")) != envelope:
        raise SignError("internal error: envelope round-trip mismatch")

    _write_atomic(out_path, raw_sig)
    return envelope


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--index", required=True, type=Path, help="path to canonical index.json")
    ap.add_argument("--out", type=Path, default=None,
                    help="output signature path (default: sibling index.json.sig)")
    ap.add_argument("--encrypted-key", type=Path, default=None,
                    help="OpenSSL-encrypted private key file "
                         "(default: ~/.config/pdg-release/rvpn-bypass-list-signing.key.enc)")
    ap.add_argument("--pass-fd", required=True, type=int,
                    help="non-terminal fd to read passphrase from (refused if a tty)")
    ap.add_argument("--expect-key-id", default=None,
                    help="expected key_id (default: derived key_id must be in --trusted-keys)")
    ap.add_argument("--expect-pubkey-b64", default=None,
                    help="refuse to sign if derived raw public key (base64) differs")
    ap.add_argument("--trusted-keys", type=Path, default=None,
                    help=f"trusted keys JSON with a \"keys\" map (default: {DEFAULT_TRUSTED_KEYS})")
    args = ap.parse_args(argv)

    try:
        sign_file(
            index_path=args.index,
            out_path=args.out,
            encrypted_key=args.encrypted_key,
            pass_fd=args.pass_fd,
            expect_key_id=args.expect_key_id,
            expect_pubkey_b64=args.expect_pubkey_b64,
            trusted_keys_path=args.trusted_keys,
        )
    except SignError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
