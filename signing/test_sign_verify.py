#!/usr/bin/env python3
"""Unit tests for generator format field, signer, verifier, and version check."""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import pty
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

SIGNING_DIR = Path(__file__).resolve().parent
REPO_ROOT = SIGNING_DIR.parent
sys.path.insert(0, str(SIGNING_DIR))
sys.path.insert(0, str(REPO_ROOT / "generator"))

import check_version_bump  # noqa: F401  (import sanity)
import generate as gen  # noqa: E402
import sign_index as si  # noqa: E402
import verify_release as vr  # noqa: E402

SIGNER_PY = SIGNING_DIR / "sign_index.py"
VERIFIER_PY = SIGNING_DIR / "verify_release.py"
BUMP_PY = SIGNING_DIR / "check_version_bump.py"
GUIDE_MD = REPO_ROOT / "VERIFICATION.md"
OSSL = vr.find_openssl3()
PAYLOAD_PREFIX = b"rvpn-bypass-list/v1\n"
PASSPHRASE = b"unit-test-passphrase-7f3a"


def canonical(obj) -> bytes:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("utf-8")


def make_envelope(key_id: str, sig: bytes) -> bytes:
    return canonical({"key_id": key_id, "sig": base64.b64encode(sig).decode("ascii")})


class BaseTest(unittest.TestCase):
    def setUp(self):
        self.tmp_ctx = tempfile.TemporaryDirectory(prefix="rvpn-test-")
        self.tmp = Path(self.tmp_ctx.name)
        self.addCleanup(self.tmp_ctx.cleanup)
        self.priv_pem, self.raw_pub = self._gen_ed25519_key()
        self.priv_pem_path = self.tmp / "key.pem"
        self.priv_pem_path.write_bytes(self.priv_pem)
        os.chmod(self.priv_pem_path, 0o600)
        self.key_id = hashlib.sha256(self.raw_pub).hexdigest()[:16]
        self.pub_b64 = base64.b64encode(self.raw_pub).decode("ascii")
        self.trusted = {self.key_id: self.pub_b64}
        self.test_trusted_path = self.tmp / "test-signer-trusted-keys.json"
        self.test_trusted_path.write_bytes(canonical({"keys": self.trusted}))

    def _gen_ed25519_key(self):
        proc = subprocess.run([OSSL, "genpkey", "-algorithm", "Ed25519"],
                              capture_output=True, check=True)
        pem = proc.stdout
        der = self._pub_der_from_pem(pem)
        assert der[:12] == vr.SPKI_DER_PREFIX and len(der) == 44
        return pem, der[12:]

    def _pub_der_from_pem(self, pem: bytes) -> bytes:
        kf = self.tmp / "derive-pub.pem"
        kf.write_bytes(pem)
        res = subprocess.run(
            [OSSL, "pkey", "-in", str(kf), "-pubout", "-outform", "DER"],
            capture_output=True, check=True,
        )
        return res.stdout

    def openssl_sign(self, payload: bytes, pem: bytes | None = None) -> bytes:
        kf = self.tmp / "sign-tmp.pem"
        pf = self.tmp / "sign-payload.bin"
        kf.write_bytes(pem if pem is not None else self.priv_pem)
        pf.write_bytes(payload)
        res = subprocess.run(
            [OSSL, "pkeyutl", "-sign", "-rawin", "-inkey", str(kf), "-in", str(pf)],
            capture_output=True, check=True,
        )
        assert len(res.stdout) == 64
        return res.stdout

    def encrypt_key_fixture(self, out_path: Path, passphrase: bytes = PASSPHRASE, pem: bytes | None = None) -> Path:
        rfd, wfd = os.pipe()
        try:
            proc = subprocess.Popen(
                [OSSL, "enc", "-aes-256-cbc", "-pbkdf2", "-iter", "600000", "-salt",
                 "-pass", f"fd:{rfd}"],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                pass_fds=(rfd,),
            )
            os.close(rfd)
            rfd = -1
            os.write(wfd, passphrase + b"\n")
            os.close(wfd)
            wfd = -1
            out, err = proc.communicate(input=pem if pem is not None else self.priv_pem, timeout=30)
            assert proc.returncode == 0, err
        finally:
            if rfd != -1:
                os.close(rfd)
            if wfd != -1:
                os.close(wfd)
        out_path.write_bytes(out)
        os.chmod(out_path, 0o600)
        return out_path

    def run_signer(self, extra_args, passphrase: bytes = PASSPHRASE, pass_fd_mode="pipe",
                   include_default_trusted=True):
        args = list(extra_args)
        if include_default_trusted and "--trusted-keys" not in args:
            args.extend(["--trusted-keys", str(self.test_trusted_path)])
        if pass_fd_mode == "pipe":
            rfd, wfd = os.pipe()
            os.write(wfd, passphrase)
            os.close(wfd)
            try:
                res = subprocess.run(
                    [sys.executable, str(SIGNER_PY), *args, "--pass-fd", str(rfd)],
                    capture_output=True, pass_fds=(rfd,), timeout=60,
                )
            finally:
                os.close(rfd)
        else:
            f = self.tmp / "pass.txt"
            f.write_bytes(passphrase + b"\n")
            with open(f, "rb") as fh:
                res = subprocess.run(
                    [sys.executable, str(SIGNER_PY), *args, "--pass-fd", str(fh.fileno())],
                    capture_output=True, pass_fds=(fh.fileno(),), timeout=60,
                )
        return res

    def default_ranges(self):
        return {"JP": ["1.0.16.0/20", "1.0.64.0/18"], "SG": ["1.32.0.0/16"]}

    def write_release(self, root: Path, version=5, ranges_by_cc=None, index_obj=None,
                      raw_index=None, envelope=None, sign_index=True,
                      key_pem=None, envelope_key_id=None):
        root.mkdir(parents=True, exist_ok=True)
        cdir = root / "countries"
        cdir.mkdir(exist_ok=True)
        if index_obj is None and raw_index is None:
            ranges_map = self.default_ranges() if ranges_by_cc is None else ranges_by_cc
            countries = {}
            for cc in sorted(ranges_map):
                body = canonical({"country": cc, "ranges": ranges_map[cc]})
                (cdir / f"{cc}.json").write_bytes(body)
                countries[cc] = {"ranges": len(ranges_map[cc]), "sha256": hashlib.sha256(body).hexdigest()}
            index_obj = {
                "type": "rvpn-bypass-list", "format": 1, "version": version, "countries": countries,
            }
        if raw_index is None:
            raw_index = canonical(index_obj)
        (root / "index.json").write_bytes(raw_index)
        if envelope is None:
            if sign_index:
                sig = self.openssl_sign(PAYLOAD_PREFIX + raw_index, pem=key_pem)
            else:
                sig = b"\x00" * 64
            envelope = make_envelope(envelope_key_id or self.key_id, sig)
        (root / "index.json.sig").write_bytes(envelope)
        return raw_index, envelope

    def rewrite_country_and_resign(self, root: Path, cc: str, raw_country: bytes,
                                   index_override=None, ranges_count=None):
        raw_index, env = self.write_release(root)
        cpath = root / "countries" / f"{cc}.json"
        cpath.write_bytes(raw_country)
        obj = json.loads(raw_index)
        obj["countries"][cc] = {
            "ranges": len(json.loads(raw_country).get("ranges", [])) if ranges_count is None else ranges_count,
            "sha256": hashlib.sha256(raw_country).hexdigest(),
        }
        if index_override:
            obj.update(index_override)
        new_raw = canonical(obj)
        (root / "index.json").write_bytes(new_raw)
        (root / "index.json.sig").write_bytes(make_envelope(self.key_id, self.openssl_sign(PAYLOAD_PREFIX + new_raw)))
        return new_raw

    def run_verifier_cli(self, root: Path, extra_args=(), python_bin=None, env=None, trusted_map=None):
        tk_path = self.tmp / "trusted-test-keys.json"
        tk_path.write_bytes(canonical({"keys": self.trusted if trusted_map is None else trusted_map}))
        cmd = [
            python_bin or sys.executable, str(VERIFIER_PY),
            "--root", str(root), "--trusted-keys", str(tk_path), *extra_args,
        ]
        return subprocess.run(cmd, capture_output=True, env=env, timeout=60)


class ForbiddenTableTests(unittest.TestCase):
    def test_forbidden_networks_match_generator_exactly(self):
        self.assertEqual(len(vr.FORBIDDEN_NETWORKS), 15)
        self.assertEqual(vr.FORBIDDEN_NETWORKS, gen.FORBIDDEN_NETWORKS)
        self.assertEqual([str(n) for n in vr.FORBIDDEN_NETWORKS], [str(n) for n in gen.FORBIDDEN_NETWORKS])
        self.assertIn(__import__("ipaddress").IPv4Network("192.88.99.0/24"), vr.FORBIDDEN_NETWORKS)


class PassphraseAndCryptoAvailabilityTests(BaseTest):
    """Pure stdlib tests that must run even when cryptography is not installed."""

    def test_read_passphrase_refuses_tty_direct(self):
        master, slave = pty.openpty()
        try:
            self.assertTrue(os.isatty(slave))
            with self.assertRaises(si.SignError) as ctx:
                si.read_passphrase(slave)
            msg = str(ctx.exception).lower()
            self.assertTrue("terminal" in msg or "tty" in msg, msg)
        finally:
            os.close(master)
            os.close(slave)

    def test_read_passphrase_cli_refuses_tty_with_pass_fds(self):
        root = self.tmp / "rel-tty"
        self.write_release(root)
        (root / "index.json.sig").unlink()
        master, slave = pty.openpty()
        try:
            res = subprocess.run(
                [sys.executable, str(SIGNER_PY), "--index", str(root / "index.json"),
                 "--encrypted-key", str(self.tmp / "nonexistent.enc"),
                 "--pass-fd", str(slave)],
                capture_output=True, pass_fds=(slave,), timeout=15,
            )
        finally:
            os.close(master)
            os.close(slave)
        self.assertNotEqual(res.returncode, 0)
        msg = res.stderr.lower()
        self.assertTrue(b"terminal" in msg or b"tty" in msg, res.stderr)
        self.assertFalse((root / "index.json.sig").exists())

    def test_read_passphrase_pipe_works_direct(self):
        rfd, wfd = os.pipe()
        try:
            os.write(wfd, b"  pass with spaces\r\nignored-after-newline")
            os.close(wfd)
            wfd = -1
            self.assertEqual(si.read_passphrase(rfd), b"  pass with spaces")
        finally:
            os.close(rfd)
            if wfd != -1:
                os.close(wfd)

        r2, w2 = os.pipe()
        try:
            os.write(w2, b"eof-terminated-pass")
            os.close(w2)
            w2 = -1
            self.assertEqual(si.read_passphrase(r2), b"eof-terminated-pass")
        finally:
            os.close(r2)
            if w2 != -1:
                os.close(w2)

    def test_cli_missing_cryptography_clean_error_on_system_python(self):
        if not Path("/usr/bin/python3").exists():
            self.skipTest("/usr/bin/python3 not present")
        probe = subprocess.run(
            ["/usr/bin/python3", "-c", "import cryptography"],
            capture_output=True, timeout=15,
        )
        if probe.returncode == 0:
            self.skipTest("/usr/bin/python3 has cryptography installed")

        root = self.tmp / "rel-sys"
        self.write_release(root)
        (root / "index.json.sig").unlink()
        enc = self.encrypt_key_fixture(self.tmp / "sys.key.enc")
        rfd, wfd = os.pipe()
        os.write(wfd, PASSPHRASE + b"\n")
        os.close(wfd)
        try:
            res = subprocess.run(
                ["/usr/bin/python3", str(SIGNER_PY), "--index", str(root / "index.json"),
                 "--encrypted-key", str(enc), "--pass-fd", str(rfd)],
                capture_output=True, pass_fds=(rfd,), timeout=30,
            )
        finally:
            os.close(rfd)
        self.assertEqual(res.returncode, 1, res.stderr)
        self.assertIn(b"cryptography", res.stderr)
        self.assertFalse((root / "index.json.sig").exists())


class GeneratorTests(BaseTest):
    def _write_sources(self, src_dir: Path):
        src_dir.mkdir(parents=True, exist_ok=True)
        contents = {
            "delegated-apnic-latest": [
                "2|apnic|1700000001|20|20260101|20261231|+1000",
                "# comment line",
                "apnic|*|ipv4|*|3|summary",
                "apnic|JP|ipv4|1.0.16.0|4096|20260101|allocated",
                "apnic|JP|ipv4|1.0.64.0|16384|20260101|assigned",
                "apnic|JP|ipv4|1.1.1.0|256|20260101|available",
                "apnic|AU|ipv4|1.32.0.0|65536|20260101|allocated",
                "apnic|AU|ipv6|2001:db8::|32|20260101|allocated",
            ],
            "delegated-arin-extended-latest": [
                "2.3|arin|1798725624061|10|19700101|20261231|-0500",
                "arin|US|ipv4|8.8.8.0|256|20260101|allocated|abcdef",
                "arin|AU|ipv4|1.32.0.0|32768|20260101|allocated|fedcba",
            ],
            "delegated-ripencc-latest": [
                "2|ripencc|1798757999|10|19700101|20261231|+0100",
                "ripencc|DE|ipv4|2.56.0.0|2048|20260101|allocated",
            ],
            "delegated-lacnic-latest": [
                "2|lacnic|20261231|10|19870101|20261230|-0300",
                "lacnic|BR|ipv4|45.164.0.0|1024|20260101|allocated",
            ],
            "delegated-afrinic-latest": [
                "2|afrinic|1798758000|10|20000101|20261231|+0200",
                "afrinic|ZA|ipv4|41.0.0.0|256|20260101|allocated",
            ],
        }
        for name, lines in contents.items():
            (src_dir / name).write_text("\n".join(lines) + "\n", encoding="utf-8")

    def test_generator_deterministic_and_format_field(self):
        src = self.tmp / "sources"
        self._write_sources(src)
        out1, out2 = self.tmp / "out1", self.tmp / "out2"
        for out in (out1, out2):
            res = subprocess.run(
                [sys.executable, str(REPO_ROOT / "generator" / "generate.py"),
                 "--sources-dir", str(src), "--out", str(out), "--version", "7"],
                capture_output=True, timeout=60,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
        files1 = sorted(p.relative_to(out1) for p in out1.rglob("*") if p.is_file())
        files2 = sorted(p.relative_to(out2) for p in out2.rglob("*") if p.is_file())
        self.assertEqual(files1, files2)
        for rel in files1:
            self.assertEqual((out1 / rel).read_bytes(), (out2 / rel).read_bytes(), str(rel))

        raw_index = (out1 / "index.json").read_bytes()
        index = json.loads(raw_index)
        self.assertEqual(index["format"], 1)
        self.assertIs(type(index["format"]), int)
        self.assertEqual(index["type"], "rvpn-bypass-list")
        self.assertEqual(index["version"], 7)
        self.assertFalse(raw_index.endswith(b"\n"))
        self.assertEqual(canonical(index), raw_index)
        self.assertIn("AU", index["countries"])
        manifest = json.loads((out1 / "manifest.json").read_bytes())
        self.assertEqual(len(manifest["sources"]), 5)
        apnic_entry = next(s for s in manifest["sources"] if s["file"] == "delegated-apnic-latest")
        self.assertEqual(apnic_entry["serial"], "1700000001")
        self.assertEqual(apnic_entry["start_date"], "20260101")
        self.assertEqual(apnic_entry["end_date"], "20261231")
        self.assertEqual(apnic_entry["ipv4_records"], 3)

        gen_root = self.tmp / "gen-release"
        shutil.copytree(out1, gen_root)
        (gen_root / "index.json.sig").write_bytes(
            make_envelope(self.key_id, self.openssl_sign(PAYLOAD_PREFIX + raw_index))
        )
        res = vr.verify_release(gen_root, self.trusted)
        self.assertEqual(res, {"status": "ok", "version": 7})

    def test_guide_rebuild_walkthrough_blocks_execute(self):
        src = self.tmp / "sources"
        self._write_sources(src)
        gen_out = self.tmp / "gen-out"
        res = subprocess.run(
            [sys.executable, str(REPO_ROOT / "generator" / "generate.py"),
             "--sources-dir", str(src), "--out", str(gen_out), "--version", "4"],
            capture_output=True, timeout=60,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        wd = self.tmp / "walkthrough"
        wd.mkdir()
        (wd / "generator").mkdir()
        shutil.copy2(REPO_ROOT / "generator" / "generate.py", wd / "generator" / "generate.py")
        shutil.copy2(gen_out / "manifest.json", wd / "manifest.json")
        shutil.copy2(gen_out / "index.json", wd / "index.json")
        shutil.copytree(src, wd / "sources")

        text = GUIDE_MD.read_text(encoding="utf-8")
        sec_c = text.split("### C. Byte-identical rebuild from RIR source snapshots", 1)[1]
        blocks = [textwrap.dedent(m) for m in re.findall(r"^ *```bash\n(.*?)^ *```", sec_c, flags=re.S | re.M)]
        self.assertGreaterEqual(len(blocks), 3)
        for block in blocks[:3]:
            proc = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", block],
                cwd=str(wd), capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)

    def test_trusted_keys_repo_file_shape(self):
        data = json.loads((SIGNING_DIR / "trusted_keys.json").read_bytes())
        self.assertIsInstance(data, dict)
        self.assertIsInstance(data.get("keys"), dict)
        self.assertEqual(len(data["keys"]), 2)


@unittest.skipUnless(si.HAS_CRYPTOGRAPHY, "cryptography package not installed (signer tests skipped)")
class SignIndexTests(BaseTest):
    def test_positive_sign_canonical_envelope_and_permissions(self):
        root = self.tmp / "rel"
        self.write_release(root, version=3)
        (root / "index.json.sig").unlink()
        enc = self.encrypt_key_fixture(self.tmp / "signing.key.enc")

        # No --expect-key-id: matches entry in temp --trusted-keys default path for run_signer.
        res = self.run_signer([
            "--index", str(root / "index.json"), "--encrypted-key", str(enc),
        ])
        self.assertEqual(res.returncode, 0, res.stderr)
        sig_path = root / "index.json.sig"
        raw_sig = sig_path.read_bytes()
        self.assertEqual(len(raw_sig), 126)
        self.assertFalse(raw_sig.endswith(b"\n"))
        env = json.loads(raw_sig.decode("utf-8"))
        self.assertEqual(set(env), {"key_id", "sig"})
        self.assertEqual(env["key_id"], self.key_id)
        self.assertEqual(base64.b64decode(env["sig"]), self.openssl_sign(PAYLOAD_PREFIX + (root / "index.json").read_bytes()))
        self.assertEqual(stat.S_IMODE(sig_path.stat().st_mode), 0o644)
        self.assertEqual(vr.verify_release(root, self.trusted), {"status": "ok", "version": 3})

        custom_out = root / "custom.sig"
        rfd, wfd = os.pipe()
        os.write(wfd, PASSPHRASE + b"\n")
        os.close(wfd)
        try:
            out_env = si.sign_file(
                root / "index.json", out_path=custom_out, encrypted_key=enc,
                pass_fd=rfd, expect_key_id=self.key_id, expect_pubkey_b64=self.pub_b64,
                trusted_keys_path=self.test_trusted_path,
            )
        finally:
            os.close(rfd)
        self.assertEqual(custom_out.read_bytes(), raw_sig)
        self.assertEqual(out_env, env)

    def test_trusted_keys_pinning_rules(self):
        root = self.tmp / "rel-pin"
        self.write_release(root, version=1)
        (root / "index.json.sig").unlink()
        enc = self.encrypt_key_fixture(self.tmp / "pin.key.enc")

        # 1. Unpinned key with --expect-key-id omitted is refused (explicit --trusted-keys).
        other_pem, other_pub = self._gen_ed25519_key()
        other_kid = hashlib.sha256(other_pub).hexdigest()[:16]
        other_b64 = base64.b64encode(other_pub).decode("ascii")
        other_tk = self.tmp / "other-tk.json"
        other_tk.write_bytes(canonical({"keys": {other_kid: other_b64}}))
        res = self.run_signer([
            "--index", str(root / "index.json"), "--encrypted-key", str(enc),
            "--trusted-keys", str(other_tk),
        ], include_default_trusted=False)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn(b"not pinned", res.stderr)
        self.assertFalse((root / "index.json.sig").exists())

        # 2. Default repo trusted_keys.json (not overridden) also refuses random test key without --expect-key-id.
        res_def = self.run_signer([
            "--index", str(root / "index.json"), "--encrypted-key", str(enc),
        ], include_default_trusted=False)
        self.assertNotEqual(res_def.returncode, 0)
        self.assertIn(b"not pinned", res_def.stderr)
        self.assertFalse((root / "index.json.sig").exists())

        # 3. Wrong pubkey under matching key_id in trusted_keys is refused with AND without --expect-key-id.
        bad_pin = self.tmp / "bad-pin.json"
        bad_pin.write_bytes(canonical({"keys": {self.key_id: base64.b64encode(b"\x07" * 32).decode()}}))
        for extra in ([], ["--expect-key-id", self.key_id]):
            r_bad = self.run_signer([
                "--index", str(root / "index.json"), "--encrypted-key", str(enc),
                "--trusted-keys", str(bad_pin), *extra,
            ], include_default_trusted=False)
            self.assertNotEqual(r_bad.returncode, 0)
            self.assertIn(b"does not match pinned public key", r_bad.stderr)
            self.assertFalse((root / "index.json.sig").exists())

        # 4. Explicit --expect-key-id allows a key not present in trusted_keys (with pubkey pin via --expect-pubkey-b64).
        empty_tk = self.tmp / "empty-tk.json"
        empty_tk.write_bytes(canonical({"keys": {}}))
        r_exp = self.run_signer([
            "--index", str(root / "index.json"), "--encrypted-key", str(enc),
            "--trusted-keys", str(empty_tk), "--expect-key-id", self.key_id,
            "--expect-pubkey-b64", self.pub_b64,
        ], include_default_trusted=False)
        self.assertEqual(r_exp.returncode, 0, r_exp.stderr)
        self.assertTrue((root / "index.json.sig").exists())

        # 5. Two-key trusted_keys file with explicit --expect-key-id works for second key.
        (root / "index.json.sig").unlink()
        enc2 = self.encrypt_key_fixture(self.tmp / "pin2.key.enc", pem=other_pem)
        two_tk = self.tmp / "two-tk.json"
        two_tk.write_bytes(canonical({"keys": {self.key_id: self.pub_b64, other_kid: other_b64}}))
        r_two = self.run_signer([
            "--index", str(root / "index.json"), "--encrypted-key", str(enc2),
            "--trusted-keys", str(two_tk), "--expect-key-id", other_kid,
        ], include_default_trusted=False)
        self.assertEqual(r_two.returncode, 0, r_two.stderr)
        self.assertEqual(json.loads((root / "index.json.sig").read_bytes())["key_id"], other_kid)

    def test_guide_manual_openssl_snippet_verifies_current_and_next(self):
        text = GUIDE_MD.read_text(encoding="utf-8")
        sec_b = text.split("### B. Manual Ed25519 verification with OpenSSL 3", 1)[1].split("### C.", 1)[0]
        blocks = re.findall(r"```bash\n(.*?)\n```", sec_b, flags=re.S)
        self.assertGreaterEqual(len(blocks), 1)
        self.assertIn("pkeyutl", blocks[0])

        next_pem, next_pub = self._gen_ed25519_key()
        next_kid = hashlib.sha256(next_pub).hexdigest()[:16]
        next_b64 = base64.b64encode(next_pub).decode("ascii")
        two_pins_py = f"pins = [({self.key_id!r}, {self.pub_b64!r}), ({next_kid!r}, {next_b64!r})]"

        env = dict(os.environ)
        env["PATH"] = str(Path(OSSL).parent) + os.pathsep + env.get("PATH", "")

        for label, pem, kid in (("current", self.priv_pem, self.key_id), ("next", next_pem, next_kid)):
            root = self.tmp / f"manual-{label}"
            self.write_release(root, version=9)
            (root / "index.json.sig").unlink()
            enc = self.encrypt_key_fixture(self.tmp / f"manual-{label}.enc", pem=pem)
            res = self.run_signer([
                "--index", str(root / "index.json"), "--encrypted-key", str(enc),
                "--expect-key-id", kid,
            ])
            self.assertEqual(res.returncode, 0, res.stderr)

            script = blocks[0]
            start = script.index("pins = [")
            end = script.index("]", start) + 1
            script = script[:start] + two_pins_py + script[end:]
            proc = subprocess.run(["bash", "-c", script], cwd=str(root), env=env,
                                  capture_output=True, text=True, timeout=30)
            self.assertEqual(proc.returncode, 0, f"{label}: {proc.stderr}")
            self.assertIn("Signature Verified Successfully", proc.stdout)
            self.assertEqual((root / "pubkey.der").stat().st_size, 44)
            self.assertEqual((root / "sig.bin").stat().st_size, 64)

        # Unknown third slot must be refused by snippet assertion before openssl runs.
        third_pem, third_pub = self._gen_ed25519_key()
        third_kid = hashlib.sha256(third_pub).hexdigest()[:16]
        root_u = self.tmp / "manual-unknown"
        self.write_release(root_u, version=9, key_pem=third_pem, envelope_key_id=third_kid)
        script = blocks[0]
        start = script.index("pins = [")
        end = script.index("]", start) + 1
        script = script[:start] + two_pins_py + script[end:]
        proc_u = subprocess.run(["bash", "-c", script], cwd=str(root_u), env=env,
                                capture_output=True, text=True, timeout=30)
        self.assertNotEqual(proc_u.returncode, 0)

    def test_wrong_passphrase_fails_without_sig_or_leak(self):
        root = self.tmp / "rel"
        self.write_release(root)
        (root / "index.json.sig").unlink()
        enc = self.encrypt_key_fixture(self.tmp / "signing.key.enc")
        res = self.run_signer([
            "--index", str(root / "index.json"), "--encrypted-key", str(enc),
        ], passphrase=b"wrong-passphrase-secret")
        self.assertNotEqual(res.returncode, 0)
        self.assertFalse((root / "index.json.sig").exists())
        self.assertIn(b"decrypt", res.stderr.lower())
        self.assertNotIn(b"wrong-passphrase-secret", res.stderr)
        self.assertEqual(sorted(p.name for p in root.iterdir()), ["countries", "index.json"])

    def test_wrong_expected_key_or_pubkey_refused(self):
        root = self.tmp / "rel"
        self.write_release(root)
        sig_path = root / "index.json.sig"
        sig_path.unlink()
        enc = self.encrypt_key_fixture(self.tmp / "signing.key.enc")
        res = self.run_signer([
            "--index", str(root / "index.json"), "--encrypted-key", str(enc),
            "--expect-key-id", "0000000000000000",
        ])
        self.assertNotEqual(res.returncode, 0)
        self.assertIn(b"key_id mismatch", res.stderr)
        self.assertFalse(sig_path.exists())

        res2 = self.run_signer([
            "--index", str(root / "index.json"), "--encrypted-key", str(enc),
            "--expect-pubkey-b64", base64.b64encode(b"\x01" * 32).decode(),
        ])
        self.assertNotEqual(res2.returncode, 0)
        self.assertFalse(sig_path.exists())

    def test_noncanonical_index_refused_before_decrypt(self):
        root = self.tmp / "rel"
        raw_index, _ = self.write_release(root, version=2)
        noncanon = raw_index.replace(b'"version":', b'"version": ', 1)
        self.assertNotEqual(noncanon, raw_index)
        (root / "index.json").write_bytes(noncanon)
        (root / "index.json.sig").unlink()
        enc = self.encrypt_key_fixture(self.tmp / "signing.key.enc")
        res = self.run_signer([
            "--index", str(root / "index.json"), "--encrypted-key", str(enc),
        ], passphrase=b"wrong-too")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn(b"canonical", res.stderr)
        self.assertFalse((root / "index.json.sig").exists())

        (root / "index.json").write_bytes(raw_index + b"\n")
        res2 = self.run_signer([
            "--index", str(root / "index.json"), "--encrypted-key", str(enc),
        ])
        self.assertNotEqual(res2.returncode, 0)
        self.assertFalse((root / "index.json.sig").exists())

    def test_bad_index_fields_refused(self):
        root = self.tmp / "rel"
        enc = self.encrypt_key_fixture(self.tmp / "signing.key.enc")
        base_obj = {
            "type": "rvpn-bypass-list", "format": 1, "version": 1,
            "countries": {"JP": {"ranges": 1, "sha256": "0" * 64}},
        }
        mutations = [
            {"type": "other"},
            {"format": 2}, {"format": "1"}, {"format": True}, {"format": 1.0},
            {"version": 0}, {"version": -1}, {"version": True}, {"version": "1"},
        ]
        for mut in mutations:
            obj = dict(base_obj)
            obj.update(mut)
            (root / "index.json").parent.mkdir(parents=True, exist_ok=True)
            (root / "index.json").write_bytes(canonical(obj))
            res = self.run_signer(["--index", str(root / "index.json"), "--encrypted-key", str(enc)])
            self.assertNotEqual(res.returncode, 0, f"unexpectedly signed {mut}")
            self.assertFalse((root / "index.json.sig").exists())


class VerifyReleaseTests(BaseTest):
    def test_positive_verify_and_cli(self):
        root = self.tmp / "rel"
        self.write_release(root, version=4)
        (root / "manifest.json").write_bytes(b'{"sources":[]}')
        result = vr.verify_release(root, self.trusted, last_accepted=1, bundled=2)
        self.assertEqual(result, {"status": "ok", "version": 4})

        res = self.run_verifier_cli(root)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(json.loads(res.stdout), {"status": "ok", "version": 4})
        self.assertEqual(res.stderr, b"")

    def test_two_slot_current_and_next_verify(self):
        next_pem, next_pub = self._gen_ed25519_key()
        next_kid = hashlib.sha256(next_pub).hexdigest()[:16]
        next_b64 = base64.b64encode(next_pub).decode("ascii")
        two_map = {self.key_id: self.pub_b64, next_kid: next_b64}
        two_file = self.tmp / "two-slot-trusted.json"
        two_file.write_bytes(canonical({"keys": two_map}))
        loaded = vr.load_trusted_keys(two_file)
        self.assertEqual(loaded, two_map)

        # Release signed by current slot verifies against two-slot map.
        root_cur = self.tmp / "rel-cur"
        self.write_release(root_cur, version=5)
        self.assertEqual(vr.verify_release(root_cur, loaded)["status"], "ok")

        # Release signed by next slot verifies against two-slot map (dict and CLI file), not current-only map.
        root_next = self.tmp / "rel-next"
        self.write_release(root_next, version=6, key_pem=next_pem, envelope_key_id=next_kid)
        self.assertEqual(vr.verify_release(root_next, loaded), {"status": "ok", "version": 6})
        self.assertEqual(vr.verify_release(root_next, two_map)["status"], "ok")
        res_cli = self.run_verifier_cli(root_next, trusted_map=loaded)
        self.assertEqual(res_cli.returncode, 0, res_cli.stderr)
        self.assertEqual(json.loads(res_cli.stdout), {"status": "ok", "version": 6})

        with self.assertRaises(vr.VerifyError) as ctx:
            vr.verify_release(root_next, self.trusted)
        self.assertIn("unknown key_id", ctx.exception.reason)

        # Unknown third key_id fails against the two-slot map.
        third_pem, third_pub = self._gen_ed25519_key()
        third_kid = hashlib.sha256(third_pub).hexdigest()[:16]
        root_third = self.tmp / "rel-third"
        self.write_release(root_third, version=7, key_pem=third_pem, envelope_key_id=third_kid)
        with self.assertRaises(vr.VerifyError) as ctx2:
            vr.verify_release(root_third, two_map)
        self.assertIn("unknown key_id", ctx2.exception.reason)
        self.assertEqual(self.run_verifier_cli(root_third, trusted_map=two_map).returncode, 1)

        # Envelope claiming next slot key_id but signed with current private key fails signature check.
        root_bad = self.tmp / "rel-wrong-signer"
        self.write_release(root_bad, version=8, key_pem=self.priv_pem, envelope_key_id=next_kid)
        with self.assertRaises(vr.VerifyError) as ctx3:
            vr.verify_release(root_bad, two_map)
        self.assertIn("signature", ctx3.exception.reason.lower())

    def test_system_python3_cli_verifies(self):
        root = self.tmp / "rel"
        self.write_release(root, version=6)
        res = self.run_verifier_cli(root, python_bin="/usr/bin/python3")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(json.loads(res.stdout), {"status": "ok", "version": 6})

    def test_trusted_keys_file_loading(self):
        tk_path = self.tmp / "tk.json"
        tk_path.write_bytes(canonical({"keys": {self.key_id: self.pub_b64}}))
        loaded = vr.load_trusted_keys(tk_path)
        self.assertEqual(loaded[self.key_id], self.pub_b64)
        root = self.tmp / "rel"
        self.write_release(root, version=2)
        self.assertEqual(vr.verify_release(root, {self.key_id: self.raw_pub})["status"], "ok")

    def test_tampered_index_byte_fails_signature(self):
        root = self.tmp / "rel"
        raw, _ = self.write_release(root, version=5)
        tampered = raw.replace(b'"version":5', b'"version":6')
        self.assertEqual(len(tampered), len(raw))
        (root / "index.json").write_bytes(tampered)
        with self.assertRaises(vr.VerifyError) as ctx:
            vr.verify_release(root, self.trusted)
        self.assertIn("signature", ctx.exception.reason.lower())
        self.assertEqual(self.run_verifier_cli(root).returncode, 1)

    def test_tampered_sig_valid_canonical_envelope_fails_signature(self):
        root = self.tmp / "rel"
        _, env_raw = self.write_release(root, version=5)
        env = json.loads(env_raw)
        sig_bytes = bytearray(base64.b64decode(env["sig"]))
        sig_bytes[0] ^= 0x01
        env["sig"] = base64.b64encode(bytes(sig_bytes)).decode("ascii")
        new_env_raw = canonical(env)
        self.assertEqual(len(new_env_raw), 126)
        (root / "index.json.sig").write_bytes(new_env_raw)
        with self.assertRaises(vr.VerifyError) as ctx:
            vr.verify_release(root, self.trusted)
        self.assertIn("signature", ctx.exception.reason.lower())

    def test_unknown_key_id_and_wrong_pinned_key(self):
        root = self.tmp / "rel"
        _, _ = self.write_release(root)
        other_key_id = hashlib.sha256(b"other-public-key-32-bytes-padding!!"[:32]).hexdigest()[:16]
        sig64 = self.openssl_sign(PAYLOAD_PREFIX + (root / "index.json").read_bytes())
        (root / "index.json.sig").write_bytes(make_envelope(other_key_id, sig64))
        with self.assertRaises(vr.VerifyError) as ctx:
            vr.verify_release(root, self.trusted)
        self.assertIn("unknown key_id", ctx.exception.reason)

        other_pem, other_pub = self._gen_ed25519_key()
        other_id = hashlib.sha256(other_pub).hexdigest()[:16]
        sig2 = self.openssl_sign(PAYLOAD_PREFIX + (root / "index.json").read_bytes(), pem=other_pem)
        (root / "index.json.sig").write_bytes(make_envelope(other_id, sig2))
        with self.assertRaises(vr.VerifyError) as ctx2:
            vr.verify_release(root, {other_id: self.pub_b64})
        self.assertIn("signature", ctx2.exception.reason.lower())

    def test_envelope_canonical_and_base64_rejections(self):
        root = self.tmp / "rel"
        raw_index, env_raw = self.write_release(root, version=5)
        env = json.loads(env_raw)
        key_id, sig_b64 = env["key_id"], env["sig"]

        unsorted_raw = ('{"sig":"' + sig_b64 + '","key_id":"' + key_id + '"}').encode()
        self.assertEqual(len(unsorted_raw), 126)
        extra_space = env_raw[:-1] + b" }"
        cases = {
            "trailing newline": env_raw + b"\n",
            "trailing space": env_raw + b" ",
            "extra space": extra_space,
            "unsorted keys": unsorted_raw,
            "duplicate keys": canonical({"key_id": key_id, "sig": sig_b64})[:-1] + b',"key_id":"' + key_id.encode() + b'"}',
            "non-alphabet char in sig": canonical({"key_id": key_id, "sig": sig_b64[:10] + "-" + sig_b64[11:]}),
            "bad padding": canonical({"key_id": key_id, "sig": sig_b64[:-2] + "A="}),
            "uppercase key_id": canonical({"key_id": key_id.upper() if key_id.upper() != key_id else "ABCDEF0123456789", "sig": sig_b64}),
            "short key_id": canonical({"key_id": key_id[:15], "sig": sig_b64}),
            "one byte short": env_raw[:-1],
            "one byte long": env_raw + b"x",
        }
        for label, blob in cases.items():
            with self.subTest(label=label):
                (root / "index.json.sig").write_bytes(blob)
                with self.assertRaises(vr.VerifyError):
                    vr.verify_release(root, self.trusted)

        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        idx = alphabet.index(sig_b64[85])
        alt = alphabet[(idx & 0b111100) | ((idx + 1) & 0b11)]
        self.assertNotEqual(alt, sig_b64[85])
        pad_b64 = sig_b64[:85] + alt + "=="
        decoded = base64.b64decode(pad_b64, validate=True)
        self.assertEqual(decoded, base64.b64decode(sig_b64))
        pad_env = canonical({"key_id": key_id, "sig": pad_b64})
        self.assertEqual(len(pad_env), 126)
        (root / "index.json.sig").write_bytes(pad_env)
        with self.assertRaises(vr.VerifyError):
            vr.verify_release(root, self.trusted)

    def test_verify_before_parse_proof(self):
        root = self.tmp / "rel"
        bogus_env = make_envelope(self.key_id, b"\x11" * 64)
        self.assertEqual(len(bogus_env), 126)
        self.write_release(root, raw_index=b"\xff\xfe{not json", envelope=bogus_env)
        with self.assertRaises(vr.VerifyError) as ctx:
            vr.verify_release(root, self.trusted)
        reason = ctx.exception.reason.lower()
        self.assertIn("signature", reason)
        self.assertNotIn("utf-8", reason)
        self.assertNotIn("json", reason)

        self.write_release(root, raw_index=b"{not json", envelope=bogus_env)
        with self.assertRaises(vr.VerifyError) as ctx2:
            vr.verify_release(root, self.trusted)
        self.assertIn("signature", ctx2.exception.reason.lower())

        bad_utf8 = b"\xff\xfe"
        valid_sig = self.openssl_sign(PAYLOAD_PREFIX + bad_utf8)
        self.write_release(root, raw_index=bad_utf8, envelope=make_envelope(self.key_id, valid_sig))
        with self.assertRaises(vr.VerifyError) as ctx3:
            vr.verify_release(root, self.trusted)
        self.assertIn("UTF-8", ctx3.exception.reason)

    def test_index_schema_rejections_with_valid_signatures(self):
        root = self.tmp / "rel"
        base = {
            "type": "rvpn-bypass-list", "format": 1, "version": 5,
            "countries": {"JP": {"ranges": 1, "sha256": "a" * 64}},
        }
        objs = []
        for mut in (
            {"type": "wrong"},
            {"format": 2}, {"format": "1"}, {"format": True}, {"format": 1.0},
            {"version": 0}, {"version": -1}, {"version": True}, {"version": 5.0},
            {"countries": {}}, {"countries": []},
            {"countries": {"jp": {"ranges": 0, "sha256": "a" * 64}}},
            {"countries": {"JPN": {"ranges": 0, "sha256": "a" * 64}}},
            {"countries": {"JP": {"ranges": True, "sha256": "a" * 64}}},
            {"countries": {"JP": {"ranges": -1, "sha256": "a" * 64}}},
            {"countries": {"JP": {"ranges": 0, "sha256": "A" * 64}}},
            {"countries": {"JP": {"ranges": 0, "sha256": "a" * 63}}},
            {"countries": {"JP": {"ranges": 0, "sha256": "a" * 64, "extra": 1}}},
        ):
            o = json.loads(json.dumps(base))
            o.update(mut)
            objs.append(canonical(o))
        o_missing = dict(base)
        del o_missing["version"]
        objs.append(canonical(o_missing))
        o_extra = dict(base, extra=1)
        objs.append(canonical(o_extra))

        for raw in objs:
            self.write_release(root, raw_index=raw)
            with self.assertRaises(vr.VerifyError, msg=raw):
                vr.verify_release(root, self.trusted)
            self.assertEqual(self.run_verifier_cli(root).returncode, 1, raw)

    def test_duplicate_keys_rejected_after_valid_signature(self):
        root = self.tmp / "rel"
        dup_index = (
            b'{"type":"rvpn-bypass-list","type":"rvpn-bypass-list","format":1,"version":5,'
            b'"countries":{"JP":{"ranges":1,"sha256":"' + b'a' * 64 + b'"}}}'
        )
        self.write_release(root, raw_index=dup_index)
        with self.assertRaises(vr.VerifyError) as ctx:
            vr.verify_release(root, self.trusted)
        self.assertIn("duplicate JSON key", ctx.exception.reason)

        raw_country = b'{"country":"JP","country":"JP","ranges":["1.0.16.0/20"]}'
        root2 = self.tmp / "rel-dup-country"
        self.write_release(root2)
        self.rewrite_country_and_resign(root2, "JP", raw_country, ranges_count=1)
        with self.assertRaises(vr.VerifyError) as ctx2:
            vr.verify_release(root2, self.trusted)
        self.assertIn("duplicate JSON key", ctx2.exception.reason)

    def test_version_monotonic_ok_noop_rollback(self):
        root = self.tmp / "rel"
        self.write_release(root, version=5)
        self.assertEqual(vr.verify_release(root, self.trusted, last_accepted=5, bundled=3),
                         {"status": "noop", "version": 5})
        self.assertEqual(vr.verify_release(root, self.trusted, last_accepted=1, bundled=5),
                         {"status": "noop", "version": 5})
        self.assertEqual(vr.verify_release(root, self.trusted, last_accepted=5, bundled=5),
                         {"status": "noop", "version": 5})

        stage_noop = self.tmp / "noop-stage"
        res_noop = self.run_verifier_cli(root, ["--last-accepted", "5", "--stage-to", str(stage_noop)])
        self.assertEqual(res_noop.returncode, 3, res_noop.stderr)
        self.assertEqual(json.loads(res_noop.stdout), {"status": "noop", "version": 5})
        self.assertFalse(stage_noop.exists())

        with self.assertRaises(vr.RollbackError) as ctx:
            vr.verify_release(root, self.trusted, last_accepted=6)
        self.assertIsInstance(ctx.exception, vr.VerifyError)
        self.assertIn("rollback", ctx.exception.reason.lower())
        res_rb = self.run_verifier_cli(root, ["--bundled", "6", "--last-accepted", "0"])
        self.assertEqual(res_rb.returncode, 1)
        self.assertEqual(res_rb.stdout, b"")

        (root / "index.json.sig").write_bytes(make_envelope(self.key_id, b"\x00" * 64))
        with self.assertRaises(vr.VerifyError):
            vr.verify_release(root, self.trusted, last_accepted=5)
        self.assertEqual(self.run_verifier_cli(root, ["--last-accepted", "5"]).returncode, 1)

    def test_size_caps_checked_before_parse_or_signature(self):
        root = self.tmp / "rel"
        self.write_release(root)
        (root / "index.json").write_bytes(b" " * (65536 + 1))
        with self.assertRaises(vr.VerifyError) as ctx:
            vr.verify_release(root, self.trusted)
        self.assertIn("size cap", ctx.exception.reason)
        self.assertEqual(self.run_verifier_cli(root).returncode, 1)

        root2 = self.tmp / "big-country"
        self.write_release(root2)
        big = b" " * (1024 * 1024 + 1)
        cpath = root2 / "countries" / "JP.json"
        cpath.write_bytes(big)
        idx = json.loads((root2 / "index.json").read_bytes())
        idx["countries"]["JP"]["sha256"] = hashlib.sha256(big).hexdigest()
        new_raw = canonical(idx)
        (root2 / "index.json").write_bytes(new_raw)
        (root2 / "index.json.sig").write_bytes(make_envelope(self.key_id, self.openssl_sign(PAYLOAD_PREFIX + new_raw)))
        with self.assertRaises(vr.VerifyError) as ctx2:
            vr.verify_release(root2, self.trusted)
        self.assertIn("size cap", ctx2.exception.reason)

    def test_bounded_read_and_o_nofollow_symlink_swap(self):
        # Direct helper refuses symlinks.
        target = self.tmp / "target.bin"
        target.write_bytes(b"hello")
        link = self.tmp / "link.bin"
        link.symlink_to(target)
        with self.assertRaises(vr.VerifyError) as ctx:
            vr._read_bounded(link, 10, "test-link")
        self.assertIn("symlink", ctx.exception.reason)

        # Simulated symlink swap after is_symlink() check: O_NOFOLLOW kernel guard still refuses.
        if hasattr(os, "O_NOFOLLOW"):
            root = self.tmp / "swap-rel"
            self.write_release(root)
            cpath = root / "countries" / "JP.json"
            outside = self.tmp / "outside-swap.json"
            shutil.copy2(cpath, outside)
            cpath.unlink()
            cpath.symlink_to(outside)
            with mock.patch.object(Path, "is_symlink", return_value=False):
                with self.assertRaises(vr.VerifyError):
                    vr.verify_release(root, self.trusted)

    def test_symlink_index_and_sig_rejected(self):
        for name in ("index.json", "index.json.sig"):
            root = self.tmp / f"sym-{name.replace('.', '-')}"
            self.write_release(root)
            target = self.tmp / f"real-{name}"
            target.write_bytes((root / name).read_bytes())
            (root / name).unlink()
            (root / name).symlink_to(target)
            with self.assertRaises(vr.VerifyError) as ctx:
                vr.verify_release(root, self.trusted)
            self.assertIn("symlink", ctx.exception.reason.lower())
            self.assertEqual(self.run_verifier_cli(root).returncode, 1)

    def test_country_sha_and_count_mismatch(self):
        root = self.tmp / "rel"
        self.write_release(root)
        cpath = root / "countries" / "JP.json"
        cpath.write_bytes(cpath.read_bytes() + b" ")
        with self.assertRaises(vr.VerifyError) as ctx:
            vr.verify_release(root, self.trusted)
        self.assertIn("sha256 mismatch", ctx.exception.reason)

        self.write_release(root)
        bad_count = canonical({"country": "JP", "ranges": ["1.0.16.0/20"]})
        self.rewrite_country_and_resign(root, "JP", bad_count, ranges_count=99)
        with self.assertRaises(vr.VerifyError) as ctx2:
            vr.verify_release(root, self.trusted)
        self.assertIn("count mismatch", ctx2.exception.reason)

    def test_symlink_country_file_rejected(self):
        root = self.tmp / "rel"
        self.write_release(root)
        outside = self.tmp / "outside-JP.json"
        original = (root / "countries" / "JP.json").read_bytes()
        outside.write_bytes(original)
        cpath = root / "countries" / "JP.json"
        cpath.unlink()
        cpath.symlink_to(outside)
        with self.assertRaises(vr.VerifyError) as ctx:
            vr.verify_release(root, self.trusted)
        self.assertIn("symlink", ctx.exception.reason.lower())

    def test_country_cidr_rules_and_structure(self):
        cases = {
            "ipv6": ["2001:db8::/32"],
            "host_bits": ["1.2.3.4/24"],
            "no_prefix": ["1.2.3.4"],
            "unsorted": ["1.1.0.0/16", "1.0.0.0/16"],
            "overlap": ["1.0.0.0/16", "1.0.1.0/24"],
            "int_entry": [12345],
        }
        for label, rlist in cases.items():
            with self.subTest(label=label):
                root = self.tmp / f"cidr-{label}"
                self.write_release(root)
                body = canonical({"country": "JP", "ranges": rlist})
                self.rewrite_country_and_resign(root, "JP", body)
                with self.assertRaises(vr.VerifyError, msg=label):
                    vr.verify_release(root, self.trusted)
                self.assertEqual(self.run_verifier_cli(root).returncode, 1)

        root = self.tmp / "country-name"
        self.write_release(root)
        body = canonical({"country": "SG", "ranges": ["1.0.16.0/20"]})
        self.rewrite_country_and_resign(root, "JP", body)
        with self.assertRaises(vr.VerifyError):
            vr.verify_release(root, self.trusted)

        root2 = self.tmp / "country-extra-key"
        self.write_release(root2)
        body2 = canonical({"country": "JP", "ranges": ["1.0.16.0/20"], "extra": True})
        self.rewrite_country_and_resign(root2, "JP", body2)
        with self.assertRaises(vr.VerifyError):
            vr.verify_release(root2, self.trusted)

    def test_forbidden_networks_and_default_route_rejected(self):
        samples = [
            "10.0.0.0/8", "127.0.0.1/32", "192.168.1.0/24", "100.64.0.1/32",
            "0.0.0.0/0", "192.88.99.1/32", "192.88.99.0/24",
        ]
        for sample in samples:
            with self.subTest(sample=sample):
                root = self.tmp / ("forb-" + hashlib.sha256(sample.encode()).hexdigest()[:8])
                self.write_release(root)
                body = canonical({"country": "JP", "ranges": [sample]})
                self.rewrite_country_and_resign(root, "JP", body)
                with self.assertRaises(vr.VerifyError) as ctx:
                    vr.verify_release(root, self.trusted)
                r = ctx.exception.reason.lower()
                self.assertTrue("forbidden" in r or "0.0.0.0/0" in r, r)

        # One overlapping sample inside every one of the 15 forbidden networks.
        for bad in vr.FORBIDDEN_NETWORKS:
            sample = str(bad.network_address + 1) + "/32"
            body = canonical({"country": "SG", "ranges": [sample]})
            root = self.tmp / f"all-forb-{sample.replace('/', '_')}"
            self.write_release(root)
            self.rewrite_country_and_resign(root, "SG", body)
            with self.assertRaises(vr.VerifyError, msg=str(bad)) as ctx:
                vr.verify_release(root, self.trusted)
            self.assertIn("forbidden network overlap", ctx.exception.reason)

    def test_server_ip_and_local_network_overlap(self):
        root = self.tmp / "rel"
        self.write_release(root, ranges_by_cc={"JP": ["1.2.3.0/24"]})
        with self.assertRaises(vr.VerifyError) as ctx1:
            vr.verify_release(root, self.trusted, server_ips=["1.2.3.99"])
        self.assertIn("server IP overlap", ctx1.exception.reason)
        with self.assertRaises(vr.VerifyError) as ctx2:
            vr.verify_release(root, self.trusted, server_ips=["1.2.3.99/32"])
        self.assertIn("server IP overlap", ctx2.exception.reason)
        with self.assertRaises(vr.VerifyError) as ctx3:
            vr.verify_release(root, self.trusted, local_networks=["1.2.3.0/23"])
        self.assertIn("local network overlap", ctx3.exception.reason)
        self.assertEqual(vr.verify_release(root, self.trusted, server_ips=["8.8.8.8"])["status"], "ok")

        res_cli = self.run_verifier_cli(root, ["--server-ip", "1.2.3.99", "--server-ip", "8.8.8.8"])
        self.assertEqual(res_cli.returncode, 1)
        res_cli2 = self.run_verifier_cli(root, ["--local-network", "1.2.3.0/24"])
        self.assertEqual(res_cli2.returncode, 1)
        res_ok = self.run_verifier_cli(root, ["--server-ip", "8.8.8.8", "--local-network", "10.0.0.0/8"])
        self.assertEqual(res_ok.returncode, 0, res_ok.stderr)

    def test_atomic_stage_to_semantics(self):
        root = self.tmp / "rel"
        self.write_release(root, version=8)
        (root / "manifest.json").write_bytes(b'{"unverified": true}')
        stage = self.tmp / "staged"
        res = vr.verify_release(root, self.trusted, stage_to=stage)
        self.assertEqual(res, {"status": "ok", "version": 8})
        rel_files = sorted(str(p.relative_to(stage)) for p in stage.rglob("*") if p.is_file())
        self.assertEqual(rel_files, ["countries/JP.json", "countries/SG.json", "index.json", "index.json.sig"])
        for rel in rel_files:
            self.assertEqual((stage / rel).read_bytes(), (root / rel).read_bytes())
        self.assertFalse((stage / "manifest.json").exists())
        self.assertEqual(vr.verify_release(stage, self.trusted, last_accepted=8)["status"], "noop")
        self.assertEqual(vr.verify_release(stage, self.trusted, last_accepted=7)["status"], "ok")

        # Re-running into existing non-empty destination refuses and alters nothing.
        before = {str(p.relative_to(stage)): p.read_bytes() for p in stage.rglob("*") if p.is_file()}
        with self.assertRaises(vr.VerifyError) as ctx:
            vr.verify_release(root, self.trusted, stage_to=stage)
        self.assertIn("already exists", ctx.exception.reason)
        after = {str(p.relative_to(stage)): p.read_bytes() for p in stage.rglob("*") if p.is_file()}
        self.assertEqual(before, after)

        # Pre-existing EMPTY directory is refused and stays present and empty.
        empty_dir = self.tmp / "empty-existing"
        empty_dir.mkdir()
        with self.assertRaises(vr.VerifyError) as ctx_e:
            vr.verify_release(root, self.trusted, stage_to=empty_dir)
        self.assertIn("already exists", ctx_e.exception.reason)
        self.assertTrue(empty_dir.is_dir())
        self.assertEqual(list(empty_dir.iterdir()), [])

        # Pre-existing regular file at destination is refused and untouched.
        existing_file = self.tmp / "existing-file"
        existing_file.write_bytes(b"keep me intact")
        with self.assertRaises(vr.VerifyError):
            vr.verify_release(root, self.trusted, stage_to=existing_file)
        self.assertEqual(existing_file.read_bytes(), b"keep me intact")

        # Simulated race: concurrent writer creates dest + sentinel right before our os.mkdir call.
        race_dir = self.tmp / "race-stage"
        real_mkdir = os.mkdir

        def racing_mkdir(p, *args, **kwargs):
            if Path(p) == race_dir and not race_dir.exists():
                real_mkdir(p, *args, **kwargs)
                (race_dir / "sentinel.txt").write_bytes(b"racer data")
            return real_mkdir(p, *args, **kwargs)

        with mock.patch.object(vr.os, "mkdir", side_effect=racing_mkdir):
            with self.assertRaises(vr.VerifyError) as ctx_r:
                vr.verify_release(root, self.trusted, stage_to=race_dir)
        self.assertIn("already exists", ctx_r.exception.reason)
        self.assertEqual((race_dir / "sentinel.txt").read_bytes(), b"racer data")
        self.assertEqual(sorted(p.name for p in race_dir.iterdir()), ["sentinel.txt"])

        # Mid-staging write/rename failure cleans up only created files and rmdir's our dest.
        clean_parent = self.tmp / "clean-parent"
        clean_parent.mkdir()
        fail_mid = clean_parent / "partial-stage"
        real_replace = os.replace
        calls = {"n": 0}

        def failing_replace(src, dst):
            calls["n"] += 1
            if calls["n"] == 2:
                raise OSError("injected disk failure")
            return real_replace(src, dst)

        with mock.patch.object(vr.os, "replace", side_effect=failing_replace):
            with self.assertRaises(vr.VerifyError) as ctx_mid:
                vr.verify_release(root, self.trusted, stage_to=fail_mid)
        self.assertIn("failed to write staged files", ctx_mid.exception.reason)
        self.assertFalse(fail_mid.exists())
        self.assertEqual(list(clean_parent.iterdir()), [])

        # Failed verification leaves destination nonexistent and no temp leftovers.
        root_bad = self.tmp / "bad-sha"
        self.write_release(root_bad)
        cpath = root_bad / "countries" / "SG.json"
        cpath.write_bytes(cpath.read_bytes() + b"\n")
        fail_parent = self.tmp / "stage-parent"
        fail_parent.mkdir()
        fail_stage = fail_parent / "out"
        with self.assertRaises(vr.VerifyError):
            vr.verify_release(root_bad, self.trusted, stage_to=fail_stage)
        self.assertFalse(fail_stage.exists())
        self.assertEqual(list(fail_parent.iterdir()), [])

    def test_openssl3_preflight_rejects_libressl(self):
        fake = self.tmp / "fake-libressl"
        fake.write_text("#!/bin/sh\necho 'LibreSSL 3.3.6'\n", encoding="utf-8")
        fake.chmod(0o755)
        with mock.patch.dict(os.environ, {"OPENSSL3": str(fake)}):
            with mock.patch.object(vr, "HOMEBREW_OPENSSL3", str(self.tmp / "missing")):
                with mock.patch.object(vr.shutil, "which", return_value=str(fake)):
                    with self.assertRaises(vr.VerifyError) as ctx:
                        vr.find_openssl3()
                    self.assertIn("OpenSSL 3", ctx.exception.reason)
                    with self.assertRaises(si.SignError):
                        si.find_openssl3()

    def test_libressl_path_default_on_macos_not_used(self):
        self.assertIn("OpenSSL 3", subprocess.run([OSSL, "version"], capture_output=True, text=True).stdout)


class VersionBumpTests(unittest.TestCase):
    def setUp(self):
        self.tmp_ctx = tempfile.TemporaryDirectory(prefix="rvpn-bump-")
        self.tmp = Path(self.tmp_ctx.name)
        self.addCleanup(self.tmp_ctx.cleanup)

    def run_bump(self, base, cand_obj_or_raw, cwd=None):
        cand = self.tmp / "cand.json"
        if isinstance(cand_obj_or_raw, bytes):
            cand.write_bytes(cand_obj_or_raw)
        else:
            cand.write_bytes(canonical(cand_obj_or_raw))
        args = [sys.executable, str(BUMP_PY), "--base", str(base), "--candidate", str(cand)]
        return subprocess.run(args, capture_output=True, cwd=cwd, timeout=30)

    def write_idx(self, name, version_val):
        p = self.tmp / name
        p.write_bytes(canonical({"type": "rvpn-bypass-list", "format": 1, "version": version_val, "countries": {}}))
        return p

    def test_initial_release_requires_literal_dash_and_version_1(self):
        self.assertEqual(self.run_bump("-", self.write_idx("v1.json", 1).read_bytes()).returncode, 0)
        self.assertNotEqual(self.run_bump("-", self.write_idx("v2.json", 2).read_bytes()).returncode, 0)
        nonexist = self.tmp / "does-not-exist.json"
        r_missing = self.run_bump(nonexist, self.write_idx("v1b.json", 1).read_bytes())
        self.assertNotEqual(r_missing.returncode, 0)
        self.assertIn(b"not found", r_missing.stderr)
        self.assertNotEqual(self.run_bump(nonexist, self.write_idx("v2b.json", 2).read_bytes()).returncode, 0)

    def test_next_release_requires_exact_previous_plus_one(self):
        base = self.write_idx("base.json", 5)
        self.assertEqual(self.run_bump(base, self.write_idx("next6.json", 6).read_bytes()).returncode, 0)
        self.assertNotEqual(self.run_bump(base, self.write_idx("same5.json", 5).read_bytes()).returncode, 0)
        self.assertNotEqual(self.run_bump(base, self.write_idx("low4.json", 4).read_bytes()).returncode, 0)
        self.assertNotEqual(self.run_bump(base, self.write_idx("jump7.json", 7).read_bytes()).returncode, 0)

    def test_non_integer_bool_and_duplicate_key_version_rejected(self):
        base = self.write_idx("base.json", 5)
        for bad_v in (True, "6", 6.0, None):
            self.assertNotEqual(self.run_bump(base, {"version": bad_v}).returncode, 0)
        bad_base = self.write_idx("badbase.json", True)
        self.assertNotEqual(self.run_bump(bad_base, {"version": 2}).returncode, 0)
        self.assertNotEqual(self.run_bump("-", b"{not json").returncode, 0)

        dup_base = self.tmp / "dup-base.json"
        dup_base.write_bytes(b'{"version":5,"version":5}')
        self.assertNotEqual(self.run_bump(dup_base, {"version": 6}).returncode, 0)
        self.assertNotEqual(
            self.run_bump(base, b'{"type":"rvpn-bypass-list","version":6,"version":6}').returncode, 0,
        )
        self.assertNotEqual(self.run_bump("-", b'{"version":1,"version":1}').returncode, 0)

    def test_runs_from_repo_root_and_other_cwd(self):
        base = self.write_idx("base-cwd.json", 5)
        cand = self.write_idx("cand-cwd.json", 6).read_bytes()
        self.assertEqual(self.run_bump(base, cand, cwd=REPO_ROOT).returncode, 0)
        self.assertEqual(self.run_bump(base, cand, cwd=self.tmp).returncode, 0)
        # Also with relative script path from repo root like CI does.
        r_rel = subprocess.run(
            [sys.executable, "signing/check_version_bump.py", "--base", str(base),
             "--candidate", str(self.tmp / "cand.json")],
            cwd=REPO_ROOT, capture_output=True, timeout=30,
        )
        self.assertEqual(r_rel.returncode, 0, r_rel.stderr)


class GuideConsistencyTests(unittest.TestCase):
    def test_synthetic_example_envelope_is_126_bytes(self):
        text = GUIDE_MD.read_text(encoding="utf-8")
        lines = [ln for ln in text.splitlines() if ln.startswith('{"key_id":"')]
        self.assertTrue(lines)
        self.assertTrue(any(len(ln) == 126 for ln in lines))
        target = next(ln for ln in lines if len(ln) == 126)
        env = json.loads(target)
        self.assertEqual(canonical(env).decode(), target)
        raw_sig = base64.b64decode(env["sig"], validate=True)
        self.assertEqual(len(raw_sig), 64)

    def test_guide_mentions_all_forbidden_cidrs_and_slots(self):
        text = GUIDE_MD.read_text(encoding="utf-8")
        for net in gen.FORBIDDEN_NETWORKS:
            self.assertIn(f"| `{net}` |", text)
        self.assertIn("15 forbidden networks", text)
        self.assertNotIn("14 forbidden networks", text)
        self.assertIn("b\"rvpn-bypass-list/v1\\n\"", text)
        self.assertIn("https://raw.githubusercontent.com/PDG-Global/rvpn-bypass-list/main/", text)
        pins_m = re.search(r"pins = \[(.*?)\]", text, flags=re.S)
        self.assertIsNotNone(pins_m)
        pins_txt = pins_m.group(1)
        self.assertIn("9fab5edb540ced68", pins_txt)
        self.assertRegex(pins_txt, r'"__NEXT_KEY_ID__"|[0-9a-f]{16}')
        self.assertRegex(pins_txt, r'"__NEXT_PUBKEY_B64__"|"[A-Za-z0-9+/]{43}="')

    def test_guide_states_protection_and_ci_advisory_facts(self):
        text = GUIDE_MD.read_text(encoding="utf-8")
        self.assertIn("`protected: false`", text)
        self.assertIn("not currently enforced by", text)
        self.assertIn("advisory", text)
        self.assertRegex(text, r"Require branches to[\s*]+be up to date before merging")
        self.assertIn("CODEOWNERS", text)
        self.assertNotIn("check_version_bump.py` enforces", text)
        self.assertNotIn("protected `main`", text)
        self.assertNotIn("stty -echo", text)


if __name__ == "__main__":
    unittest.main()
