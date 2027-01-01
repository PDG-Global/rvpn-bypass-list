# Verification guide

This repository publishes signed per-country IPv4 bypass lists. Anyone can check a
release independently, rebuild it byte-for-byte from the five Regional Internet
Registry (RIR) delegation files, and verify the Ed25519 signature without trusting
this repository's CI or tooling.

## 1. Trust anchor and signed payload

The trust anchor is the **Ed25519 public key** pinned below (and embedded in the
app). `index.json` is the signed root document: it binds every country file by
SHA-256 and prefix count. `countries/<CC>.json` files are authenticated by their
entry in `index.json`. `manifest.json` is **not** signed: it only records source
hints for reproducibility, and is cross-checked when you rebuild.

- **Signed bytes (exact):** `b"rvpn-bypass-list/v1\n" + <exact raw index.json bytes>`
  - The domain prefix is the ASCII string `rvpn-bypass-list/v1` followed by **one**
    newline byte `0x0A` (`\n`).
  - Immediately after that single `0x0A` byte come the exact raw bytes of
    `index.json`, with **no** added trailing newline and no other modification.
- **Signature algorithm:** Ed25519 (RFC 8032), producing a **64-byte** detached
  signature. There is no pre-hash and no context string beyond the domain prefix
  above.

## 2. `index.json` and country files

`index.json` is serialized as UTF-8 JSON with `separators=(",", ":")` and
`sort_keys=True`, and **no trailing newline**. It contains exactly these four
top-level fields and no others:

| Field | Value |
| --- | --- |
| `type` | string `"rvpn-bypass-list"` |
| `format` | integer `1` (strictly an integer, never boolean or string) |
| `version` | positive integer (`>= 1`), starts at `1` for the first release and increases by exactly `1` per release |
| `countries` | non-empty object mapping two-letter uppercase country codes (`^[A-Z]{2}$`) to `{"ranges": <int>, "sha256": "<64 lowercase hex>"}` |

`index.json` contains **no timestamps and no URLs**. `ranges` is the number of CIDR
strings in the corresponding country file, and `sha256` is the lowercase hex
SHA-256 of the exact raw bytes of `countries/<CC>.json`.

Each `countries/<CC>.json` is compact sorted-key UTF-8 JSON (no trailing newline):

```json
{"country":"JP","ranges":["1.0.16.0/20","1.0.64.0/18"]}
```

`ranges` are IPv4 CIDR strings in canonical form (zero host bits, explicit
`/prefix`), aggregated with `ipaddress.collapse_addresses` and sorted by
`(int(network_address), prefixlen)` so they are strictly increasing and
non-overlapping.

## 3. `index.json.sig` canonical envelope and `key_id`

The signature file is a canonical compact JSON object with sorted keys, UTF-8
encoded, and **no trailing newline**:

```python
json.dumps(
    {"key_id": "<16 lowercase hex>", "sig": "<standard base64 of 64-byte sig>"},
    separators=(",", ":"), sort_keys=True,
).encode("utf-8")
```

- `key_id` is the **first 16 hex characters** of the hex-encoded SHA-256 digest of
  the **raw 32-byte Ed25519 public key bytes** (`pub.public_bytes(Raw, Raw)`), i.e.
  `sha256(raw_32_byte_pubkey).hexdigest()[:16]`. It is **not** the SHA-256 of the
  SubjectPublicKeyInfo (SPKI) DER or PEM encoding.
- `sig` is **standard base64** (RFC 4648 alphabet `A-Z`, `a-z`, `0-9`, `+`, `/`,
  with `==` padding and no line breaks) of the 64-byte signature. 64 bytes encode
  to exactly **88 characters** ending in `==`.

Because `key_id` is always 16 ASCII characters and `sig` is always 88 base64
characters, the canonical JSON is always **exactly 126 bytes**:

`{` `"key_id"` `:` `"..."` `,` `"sig"` `:` `"..."` `}` with 16 + 88 string
characters plus 26 fixed punctuation/quote/key-name characters = 126 bytes.

**Example format (synthetic throwaway key, not the published key):** the line
below is exactly 126 characters and decodes to a valid 64-byte signature over a
synthetic payload:

```text
{"key_id":"88a54140de2e391b","sig":"J2MU0FTQY8w8s/PTEbuzUFFMfLB+IQGm6EEOOae4j0yDD5P6tlq2BAUj0TCcWGYYDVkn40txn2rQ8+BGlkGJCg=="}
```

## 4. Published public keys (`current` and `next` slots) and `key_id`

Two public key slots are pinned for this list — in the app binary and in
`signing/trusted_keys.json`. Both are labeled **`current`** and **`next`**:

- **`current` slot** (active release-signing key):
  - `key_id`: `9fab5edb540ced68`
  - raw public key (`pubkey_base64`): `RYrigcMYBiuqdqotbfeAoHTr2hHemJukwhmEATmA8p4=`
- **`next` slot** (offline standby key, held offline under the same encrypted-key
  custody flow as `current`; ready to sign if `current` is lost or compromised):
  - `key_id`: `73ed24d796a98b29`
  - raw public key (`pubkey_base64`): `74WjWL03JEXGqvYKnrcZ5YV1QS+LA66qtbfsN3lLD48=`

`signing/trusted_keys.json` maps `key_id` to `pubkey_base64` under `"keys"` and has
one entry for each slot:

```json
{
  "keys": {
    "9fab5edb540ced68": "RYrigcMYBiuqdqotbfeAoHTr2hHemJukwhmEATmA8p4=",
    "73ed24d796a98b29": "74WjWL03JEXGqvYKnrcZ5YV1QS+LA66qtbfsN3lLD48="
  }
}
```

- `pubkey_base64` is the standard-base64 encoding of the **raw 32-byte** Ed25519
  public key (44 characters ending in `=`).
- `key_id` is `sha256(raw_32_byte_pubkey).hexdigest()[:16]` (first 16 hex chars of
  SHA-256 over the raw 32-byte key, **not** SPKI DER). You can confirm `key_id`
  matches `pubkey_base64` with Python 3 standard library (shown for `current`;
  substitute the `next` slot's `pubkey_base64` to check `next`):

  ```bash
  python3 -c 'import base64,hashlib; b=base64.b64decode("RYrigcMYBiuqdqotbfeAoHTr2hHemJukwhmEATmA8p4=",validate=True); assert len(b)==32; print(hashlib.sha256(b).hexdigest()[:16])'
  ```

  For `current` this prints `9fab5edb540ced68`. The manual OpenSSL verification
  snippet in section 7 checks an envelope against either pinned slot.

`signing/trusted_keys.json` (or a custom file passed with `--trusted-keys`) is used
by `signing/verify_release.py` to select the pinned public key matching the
signature envelope's `key_id`. An envelope naming any other `key_id` is rejected.

### OpenSSL 3 requirement

All manual signature checks and both `signing/sign_index.py` and
`signing/verify_release.py` require **OpenSSL 3** (`openssl pkeyutl -rawin` with
Ed25519). LibreSSL (for example macOS `/usr/bin/openssl`) does **not** support this
mode and is rejected by preflight. Both scripts resolve OpenSSL 3 as follows:

1. If `OPENSSL3` is set in the environment, that binary is used as an
   authoritative override: it must exist, be executable, and report OpenSSL major
   version 3 or newer — otherwise the scripts fail with an error rather than
   falling back to another binary.
2. Otherwise `/opt/homebrew/opt/openssl@3/bin/openssl` (Homebrew on Apple Silicon
   macOS, when present and executable) is tried next.
3. Otherwise `openssl` from `PATH` (e.g. Linux distributions and
   Homebrew-on-Intel installs linked onto `PATH`) is tried.

Every non-override candidate is checked with `openssl version`; the version
string must report `OpenSSL` major version `3` or newer. On macOS with Homebrew
you can also run:

```bash
export OPENSSL3="$(brew --prefix openssl@3)/bin/openssl"
```

## 5. Application verification rules

The app must enforce all of the following locally on the device:

1. **Fixed URL, fetched over the tunnel, never from data**
   - Base URL is a compile-time constant in the app binary:
     `https://raw.githubusercontent.com/PDG-Global/rvpn-bypass-list/main/`
   - Never read the base URL (or any override) from a profile, settings store,
     deep link, or downloaded JSON. `index.json` and country files contain no URLs
     and the app must never follow URLs found in JSON.
   - Fetches are performed **through the VPN tunnel** so GitHub sees the VPN
     server's egress IP rather than the device's personal IP address.
   - Exact files fetched from the fixed base URL: `index.json`, `index.json.sig`,
     and `countries/<CC>.json` where `<CC>` is a key from the verified `countries`
     map validated against `^[A-Z]{2}$` (two uppercase ASCII letters only).

2. **Size caps before parsing, then strict envelope checks**
   - Reject by byte count before parsing JSON:
     - `index.json`: at most `64 * 1024` = **65,536 bytes** (64 KiB).
     - `index.json.sig`: **exactly 126 bytes** (neither shorter nor longer; this
       alone rejects trailing newlines or whitespace).
     - each `countries/<CC>.json`: at most `1024 * 1024` = **1,048,576 bytes** (1 MiB).
   - In `signing/verify_release.py`, files are opened without following symlinks
     (`O_NOFOLLOW` where the OS provides it, after a symlink check) and read with a
     **bounded** `f.read(limit + 1)` (`65,537` bytes for index, `127` bytes for
     signature, `1,048,577` bytes per country file) rather than `stat()` followed
     by an unbounded read — so a swapped or growing file can never make the parser
     read past the cap.
   - Parse `index.json.sig` with duplicate-key rejection. Keys must be exactly
     `key_id` and `sig`; `key_id` must match `^[0-9a-f]{16}$`; `sig` must match
     `^[A-Za-z0-9+/]{86}==$`, decode (strictly, with `validate=True`) to 64 bytes,
     and re-encode identically. Re-serialized canonical JSON must equal the raw
     126 bytes byte-for-byte.

3. **Verify signature BEFORE parsing `index.json` JSON, and bind version**
   - Look up `key_id` in the app's pinned key slots. Unknown `key_id` → reject.
   - Verify the Ed25519 signature over `b"rvpn-bypass-list/v1\n" + raw_index_bytes`
     against that pinned public key **before** calling any JSON parser on
     `index.json`. Malformed or hostile JSON with a bad signature must fail at
     signature verification, never reach JSON parsing.
   - Only after signature success, parse `index.json` with duplicate-key rejection
     at every nesting level. Require exact keys `type`, `format`, `version`,
     `countries`, `type == "rvpn-bypass-list"`, `format` of strict integer type
     `== 1`, and `version` of strict integer type `>= 1` (booleans, floats, and
     strings refused). Require `countries` to be a non-empty object with `^[A-Z]{2}$`
     keys and exact `{"ranges", "sha256"}` entries (`ranges` strict int `>= 0`,
     `sha256` `^[0-9a-f]{64}$`).
   - Compare `version` against `max(last_accepted_version, bundled_version)`:
     - strictly greater → eligible to accept (continue country checks);
     - equal → no-op (already have this version; do not re-store or stage, but only
       after signature verification succeeded — never return no-op for an invalid
       signature);
     - lower → reject as a rollback attempt.
   - Two pinned public key slots live in the app: **current** and **next** (section
     4), each identified by its own `key_id`. `key_id` in the envelope selects
     which slot verifies the signature. Because both slots' public keys are
     already pinned in the app binary, switching signing to the **`next` key**
     after loss or compromise of the `current` private key needs **no app release**
     and **no remote config change**: apps select the `next` slot by `key_id`.
     **Revoking/removing a slot or adding a new key ID still requires an app
     release**; neither slot can be removed or added remotely by any downloaded
     file or config.

4. **Per-country hash before parse, strict CIDRs, and forbidden networks**
   - For every country code in the verified index, check `countries/<CC>.json`
     byte size (`<= 1 MiB`) and verify its SHA-256 equals the signed index `sha256`
     **before** parsing that file's JSON. Refuse symlinks or paths escaping the
     `countries/` directory.
   - Parse each country file with duplicate-key rejection. Require exact keys
     `country` and `ranges`, `country == <CC>`, `ranges` a list of strings, and
     `len(ranges) == index_entry["ranges"]`.
   - Each range string must parse as `ipaddress.IPv4Network(s, strict=False)` and
     satisfy `str(net) == s` (canonical IPv4 CIDR with zero host bits and explicit
     prefix; IPv6 and host-bit forms like `1.2.3.4/24` are rejected). The list must
     equal `collapse_addresses` output sorted by `(int(network_address), prefixlen)`
     (rejects unsorted or overlapping CIDR lists).
   - Reject `0.0.0.0/0` (default route) explicitly, and reject any range that
     overlaps **any** of the 15 forbidden networks:

     | Forbidden CIDR | Meaning |
     | --- | --- |
     | `0.0.0.0/8` | "this network" (RFC 1122) |
     | `10.0.0.0/8` | Private (RFC 1918) |
     | `100.64.0.0/10` | Shared address space / CGNAT (RFC 6598) |
     | `127.0.0.0/8` | Loopback |
     | `169.254.0.0/16` | Link-local |
     | `172.16.0.0/12` | Private (RFC 1918) |
     | `192.0.0.0/24` | IETF protocol assignments |
     | `192.0.2.0/24` | TEST-NET-1 (documentation) |
     | `192.88.99.0/24` | Deprecated 6to4 relay anycast (RFC 7526) |
     | `192.168.0.0/16` | Private (RFC 1918) |
     | `198.18.0.0/15` | Benchmarking (RFC 2544) |
     | `198.51.100.0/24` | TEST-NET-2 (documentation) |
     | `203.0.113.0/24` | TEST-NET-3 (documentation) |
     | `224.0.0.0/4` | Multicast |
     | `240.0.0.0/4` | Reserved |
   - Also reject any range that overlaps **any active VPN server IP address** (as
     `/32` for IPv4, or CIDR if a range is supplied) or **any local LAN network**
     configured on the device. Any overlap with any of these rejects the entire
     release — never partially filter a signed country list.

5. **Atomic local commit, safe fallback, and local-only failure reporting**
   - Store `index.json`, `index.json.sig`, and **all** verified country files
     together in one atomic step (e.g. write a complete new generation into a
     fresh directory and atomically swap/rename into place), and record the new
     `last_accepted_version` only after the complete verified set is in place.
     Never persist a partial set or update `last_accepted_version` early.
   - On any verification or fetch-validation failure, keep the **last verified
     list** already stored on device; if none exists, use the **bundled copy**
     shipped in the app. Never fall back to an unverified download.
   - Log failure reasons **on-device only**, with **no telemetry** and no upload
     of failure events, version numbers, or identifiers to any server.
   - **Freeze / withholding risk is explicitly accepted:** a network attacker or
     upstream outage can withhold newer files so devices stay on their last
     verified version or bundled copy. Monotonic version checks prevent rolling
     back below `max(last_accepted_version, bundled_version)`, but do not by
     themselves force upgrades; freshness depends on clients fetching a newer
     release over time and is bounded by app updates.

### Command-line verifier (`signing/verify_release.py`)

Pure Python 3 standard library plus an OpenSSL 3 binary; no Python packages are
needed to verify:

```bash
python3 signing/verify_release.py \
  --root /path/to/release-dir \
  --trusted-keys signing/trusted_keys.json \
  --last-accepted 3 \
  --bundled 1 \
  --server-ip 203.0.113.10 \
  --local-network 192.168.1.0/24 \
  --stage-to /tmp/verified-snapshot
```

Here `/path/to/release-dir` contains `index.json`, `index.json.sig`, and
`countries/<CC>.json`. `--trusted-keys` defaults to `signing/trusted_keys.json`
next to the script (`{"keys": {"<key_id>": "<pubkey_base64>"}}`).

Exit codes and stdout:

- **0**: signature and all content checks passed and `version` is greater than
  `max(last_accepted, bundled)`; prints JSON `{"status": "ok", "version": N}`.
- **3**: signature, envelope, and index schema passed and `version` equals
  `max(last_accepted, bundled)`; prints JSON `{"status": "noop", "version": N}` and
  never writes `--stage-to` or touches country files.
- **1**: verification failed (size, envelope, unknown `key_id`, bad signature,
  JSON/schema, duplicate keys, version rollback, country hash/count/CIDR/forbidden
  overlap, symlink, or staging refusal); nothing is printed to stdout and the
  concise reason is written to stderr. Rollback raises `RollbackError` (a subclass
  of `VerifyError`) in the Python API `verify_release()`.

When `--stage-to DIR` is given on `status: "ok"`, the verifier writes **the exact
in-memory byte buffers that were hashed and verified** (`index.json`,
`index.json.sig`, and the verified `countries/<CC>.json` files — never unverified
`manifest.json` and never re-read from source) into `DIR`. Staging behavior:

- `DIR` is **claimed exclusively up front with `os.mkdir(DIR)`**. If `DIR` already
  exists in any form — an **empty directory**, a **non-empty directory**, a regular
  file, or a symlink — `os.mkdir` fails and the verifier refuses immediately with
  **no modification or deletion of that pre-existing path or its contents**.
- Inside the newly claimed `DIR`, the verifier creates `countries/` as needed and
  writes each verified file via a temporary sibling file inside `DIR` followed by
  `os.replace` onto its final path, so each individual file appears atomically.
- Because `DIR` becomes visible at `os.mkdir` time, this is **not** an atomic
  whole-directory swap for concurrent readers watching `DIR` mid-write. To read a
  staged snapshot safely, stage it and only then publish/open it as a complete
  unit.
- If writing or renaming any staged file fails mid-staging, the verifier removes
  the files it created, removes the temporary files it made, and best-effort
  `rmdir`s the directories it created (it never recursively deletes anything it
  did not create). Any verification failure before staging leaves no destination
  behind.

## 6. Release process

1. Build deterministic outputs with `python3 generator/generate.py --sources-dir
   <dir> --out <fresh-empty-dir> --version <N>`. `index.json` contains `"format": 1`
   and compact sorted-key JSON with no trailing newline.
2. **Version rule: `version = previous + 1`** for every release (starting at `1`
   for the initial published `index.json`). `signing/check_version_bump.py` checks
   exact `previous + 1` when given an existing base file via `--base <path>`, and
   checks `version == 1` only when `--base -` (the literal hyphen) is passed. A
   nonexistent `--base` file path is an **error**, not an initial release, and
   both files are parsed with duplicate-key-rejecting JSON and strict integer
   `version` (`type(v) is int`).
3. **The CI version check is advisory, not a security boundary.** In
   `.github/workflows/check.yml` it runs only on `pull_request` (not on direct
   pushes to `main`, which therefore bypass it) when `index.json` changes between
   `${{ github.event.pull_request.base.sha }}` and `head.sha` (the SHA values are
   passed via environment variables). Its limits:
   - A pull request can edit `.github/workflows/check.yml` or
     `signing/check_version_bump.py` in its own branch and pass the check.
   - It compares against `base.sha` (the pull request's base commit), which can be
     **stale** relative to a moving `main` branch tip unless "Require branches to
     be up to date before merging" is enabled on `main`.
   - Direct pushes do not run the `pull_request` version check at all.

   Consequently, **the app-side `version` monotonic check on the client against
   `max(last_accepted_version, bundled_version)` is the real anti-rollback
   guard**. CI and repository settings are defense-in-depth only.

4. **Branch protection status and recommended settings (not yet enabled here).**
   At the time of writing, `main` in this repository has **branch protection not
   enabled** (`protected: false` via the GitHub API). That means required reviews,
   required status checks, and require-up-to-date are **not currently enforced by
   GitHub**, and signed commits are **not currently required** by repository
   settings. Direct pushes are not blocked by branch protection today.

   Our intended process is to publish through **reviewed pull requests** with
   human review of every change to `index.json`, `signing/`, `generator/`, and CI
   workflows, with commit signing where configured. To make parts of that process
   enforced rather than advisory, a maintainer can enable these recommended
   settings in **GitHub → Settings → Branches** (rule targeting `main`):

   - **Require a pull request before merging**, with **Require approvals**
     (for example at least 1 approving review);
   - **Require status checks to pass before merging**, selecting the `check` job
     from `.github/workflows/check.yml`, and enable **Require branches to be up to
     date before merging**;
   - **Require review from Code Owners**, with a `CODEOWNERS` file covering
     `signing/` and `.github/` (for example `signing/ @owner` and
     `.github/ @owner`, plus `index.json @owner`);
   - Optionally **Require signed commits** if the maintainers want commit-signature
     enforcement in addition to release signature verification.

5. CI (`.github/workflows/check.yml`) also runs the unit test suite with read-only
   repository token permissions (`permissions: contents: read`).

6. Sign the exact canonical `index.json` offline with an encrypted Ed25519 private
   key (`current` or the offline-held `next` key from section 4). The signer
   requires the Python `cryptography` package (imported lazily only for key
   decoding/signing; `verify_release.py` does **not** need it) and OpenSSL 3. It
   never writes plaintext private key bytes to disk and never takes a passphrase
   in argv or environment variables.

   **Passphrases:** pipe the passphrase over an **anonymous pipe fd** from a hidden
   `getpass` wrapper (or an equivalent non-echoing prompt). `sign_index.py`
   **refuses any terminal (`os.isatty`) fd** for `--pass-fd` — never pass
   `--pass-fd 0` attached to an interactive terminal, even with a shell `stty`
   wrapper. Example hidden `getpass` wrapper over an anonymous pipe:

   ```bash
   python3 - <<'PY'
   import getpass, os, subprocess, sys

   passphrase = getpass.getpass("Signing key passphrase: ").encode("utf-8")
   rfd, wfd = os.pipe()
   try:
       view = memoryview(passphrase + b"\n")
       while view:
           view = view[os.write(wfd, view):]
   finally:
       os.close(wfd)
   try:
       res = subprocess.run(
           [sys.executable, "signing/sign_index.py",
            "--index", "index.json",
            "--expect-key-id", "9fab5edb540ced68",
            "--pass-fd", str(rfd)],
           pass_fds=(rfd,),
           check=False,
       )
   finally:
       os.close(rfd)
   sys.exit(res.returncode)
   PY
   ```

   (For `next`-key signing, pass the `next` slot's `key_id` from section 4 via
   `--expect-key-id` and its encrypted private key via `--encrypted-key`.)

   **Key pinning rules in `sign_index.py`:** `--trusted-keys` defaults to
   `signing/trusted_keys.json` (`{"keys": {"<key_id>": "<pubkey_base64>", ...}}`).
   When `--expect-key-id` is omitted, the derived `key_id` **must** exist in that
   trusted-keys map. Whenever the derived `key_id` is present in that map — even
   when `--expect-key-id` is given — the derived public key base64 must equal the
   map entry's pubkey. An explicit `--expect-key-id` also allows signing with a
   key whose `key_id` is not in `trusted_keys.json` (subject to the pubkey match
   above when its `key_id` is in the map, and `--expect-pubkey-b64` when given).

   The signer writes the 126-byte `index.json.sig` next to `index.json` (or to
   `--out`) atomically via a sibling temp file + `os.replace` (mode `0644`),
   cross-checks its own signature with OpenSSL 3 before writing, and aborts on
   non-canonical `index.json`, wrong passphrase, wrong expected key, or unpinned
   key when `--expect-key-id` is omitted. The encrypted key file is stored
   AES-256-CBC + PBKDF2 (600,000 iterations) at
   `~/.config/pdg-release/rvpn-bypass-list-signing.key.enc` by default. The
   `current` and `next` private keys are each kept offline under the same
   custody flow.

   **RAM hygiene limitation (honest caveat):** plaintext private key material is
   never written to disk, and temporary files used for OpenSSL cross-verification
   contain only the public key, payload, and signature. However, Python immutable
   `bytes`/`str` objects — the passphrase bytes, PEM bytes passed to
   `load_pem_private_key`, and loaded key objects — cannot be reliably zeroed in
   memory and may remain in interpreter memory until garbage collection or
   process exit. Zeroing the decrypted-PEM `bytearray` is **best-effort only**.

## 7. Verify a release yourself

Download `index.json`, `index.json.sig`, and optionally `manifest.json` (for
example from `https://raw.githubusercontent.com/PDG-Global/rvpn-bypass-list/main/`).
Run the checks in any order you like; signature verification does not depend on
rebuilding, and rebuilding does not depend on trusting the signer.

### A. One-command verification with the script

From a checkout of this repository (or with `signing/verify_release.py` and a
trusted-keys file):

```bash
python3 signing/verify_release.py \
  --root /path/to/downloaded-release \
  --trusted-keys signing/trusted_keys.json \
  --last-accepted 0 \
  --bundled 0
```

`signing/trusted_keys.json` contains both the `current` and `next` public keys;
the envelope's `key_id` selects the matching pinned slot. Exit status `0` with
`{"status": "ok", ...}` means the Ed25519 signature, all country hashes, CIDR
rules, and forbidden-network rules passed. Add `--last-accepted
<previous_version>` to confirm rollback protection.

### B. Manual Ed25519 verification with OpenSSL 3

Run these exact commands in a directory containing `index.json` and
`index.json.sig`. Use OpenSSL 3 (e.g. `$(brew --prefix openssl@3)/bin/openssl` on
macOS with Homebrew — **not** macOS's LibreSSL `/usr/bin/openssl`). The `pins`
list below lists both the `current` and `next` slot values from section 4 and
picks the slot matching the envelope's `key_id`:

```bash
python3 - <<'PY'
import base64, hashlib, json
from pathlib import Path

pins = [
    ("9fab5edb540ced68", "RYrigcMYBiuqdqotbfeAoHTr2hHemJukwhmEATmA8p4="),
    ("73ed24d796a98b29", "74WjWL03JEXGqvYKnrcZ5YV1QS+LA66qtbfsN3lLD48="),
]
raw_sig = Path("index.json.sig").read_bytes()
assert len(raw_sig) == 126, f"expected 126-byte signature envelope, got {len(raw_sig)}"
env = json.loads(raw_sig.decode("utf-8"))
assert set(env) == {"key_id", "sig"}
matching = [b64 for kid, b64 in pins if kid == env["key_id"]]
assert len(matching) == 1, f"unknown key_id {env['key_id']}"

raw_pub = base64.b64decode(matching[0], validate=True)
assert len(raw_pub) == 32
assert hashlib.sha256(raw_pub).hexdigest()[:16] == env["key_id"]

raw_index = Path("index.json").read_bytes()
Path("payload.bin").write_bytes(b"rvpn-bypass-list/v1\n" + raw_index)
Path("sig.bin").write_bytes(base64.b64decode(env["sig"], validate=True))
Path("pubkey.der").write_bytes(bytes.fromhex("302a300506032b6570032100") + raw_pub)
PY

openssl pkeyutl -verify -rawin -pubin \
  -inkey pubkey.der -keyform DER \
  -in payload.bin -sigfile sig.bin
```

(`pubkey.der` is the 44-byte SPKI DER built as the fixed 12-byte Ed25519 DER header
`302a300506032b6570032100` plus the 32 raw public-key bytes. If `openssl` on your
`PATH` is not OpenSSL 3, invoke the full OpenSSL 3 path explicitly.)

Success prints:

```text
Signature Verified Successfully
```

Also check that `index.json` is compact canonical JSON with `format: 1`, e.g.:

```bash
python3 -c 'import json; from pathlib import Path; b=Path("index.json").read_bytes(); o=json.loads(b); assert o["type"]=="rvpn-bypass-list" and type(o["format"]) is int and o["format"]==1 and json.dumps(o,separators=(",",":"),sort_keys=True).encode()==b; print("version", o["version"], "countries", len(o["countries"]))'
```

### C. Byte-identical rebuild from RIR source snapshots

`manifest.json` is unsigned; treat it as a convenience pointer to which source
snapshots to fetch. Your trust anchor is the signed `index.json` you verified
above: a genuine byte-identical rebuild must reproduce `index.json` (and thus all
country SHA-256 hashes in it) exactly.

1. Download `manifest.json` into a fresh directory and inspect its `sources`
   array. Each entry has:
   - `file`: local input filename expected by the generator
     (`delegated-apnic-latest`, `delegated-arin-extended-latest`,
     `delegated-ripencc-latest`, `delegated-lacnic-latest`, `delegated-afrinic-latest`);
   - `serial`: RIR header field 3 (serial number string);
   - `start_date`, `end_date`: RIR header fields 5 and 6 as `YYYYMMDD` strings.
     Note these are registry header fields, not guesses: some registries use an
     epoch start date (e.g. `19700101`) or an `end_date` one day before the date in
     the filename. Match them **literally** against the file's header rather than
     assuming a date offset;
   - `sha256`: lowercase hex SHA-256 of the exact source file bytes;
   - `ipv4_records`: count of live IPv4 delegation rows counted by the generator
     (not necessarily the total record count in header field 4).

2. Fetch the matching dated archive files (do not blindly use `-latest`, which
   changes daily). The five RIR public HTTPS archive bases below were verified to
   respond with HTTP 200 (directory listing and dated-file `HEAD` requests):

   | RIR | Archive directory base URL (verified HTTP 200) | Dated filename pattern | Save locally as (`manifest.sources[].file`) |
   | --- | --- | --- | --- |
   | APNIC | `https://ftp.apnic.net/stats/apnic/` | `delegated-apnic-YYYYMMDD` | `delegated-apnic-latest` |
   | ARIN | `https://ftp.arin.net/pub/stats/arin/` | `delegated-arin-extended-YYYYMMDD` (note `-extended`) | `delegated-arin-extended-latest` |
   | RIPE NCC | `https://ftp.ripe.net/pub/stats/ripencc/` | `delegated-ripencc-YYYYMMDD` | `delegated-ripencc-latest` |
   | LACNIC | `https://ftp.lacnic.net/pub/stats/lacnic/` | `delegated-lacnic-YYYYMMDD` | `delegated-lacnic-latest` |
   | AFRINIC | `https://ftp.afrinic.net/pub/stats/afrinic/` | `delegated-afrinic-YYYYMMDD` | `delegated-afrinic-latest` |

   Dated examples confirmed to exist over HTTPS during verification included
   `delegated-apnic-20270101`, `delegated-arin-extended-20261231`,
   `delegated-ripencc-20261231`, `delegated-lacnic-20261231`, and
   `delegated-afrinic-20270101`. AFRINIC's server can be slow during TLS or body
   transfer; allow a generous timeout (e.g. `--max-time 120`).

   To find the exact dated filename for a manifest entry: list the archive base
   directory (`curl -fsSL "<base>"`), pick the snapshot date near the release date
   (trying `end_date` and adjacent days if needed), download with
   `curl -fSL --retry 3 --max-time 120 -o <sources-dir>/<expected-file> <base><dated-name>`,
   and keep it **only if** its SHA-256 and header fields match `manifest.json`.
   Never rename an unverified download into place without running the checks below.

   Put the five downloaded files under `manifest.sources[].file` names in a fresh
   directory (e.g. `sources/`), then verify hashes and header fields with stdlib
   Python before building:

   ```bash
   python3 - <<'PY'
   import hashlib, json
   from pathlib import Path

   manifest = json.loads(Path("manifest.json").read_text(encoding="utf-8"))
   src_dir = Path("sources")
   for s in manifest["sources"]:
       p = src_dir / s["file"]
       raw = p.read_bytes()
       digest = hashlib.sha256(raw).hexdigest()
       assert digest == s["sha256"], f"sha256 mismatch for {s['file']}: {digest} != {s['sha256']}"
       header = None
       for line in raw.decode("utf-8").splitlines():
           if line.startswith("#") or not line.strip():
               continue
           header = line.split("|")
           break
       assert header and len(header) >= 7, f"missing header in {s['file']}"
       assert header[2] == s["serial"], f"serial mismatch in {s['file']}: {header[2]} != {s['serial']}"
       assert header[4] == s["start_date"], f"start_date mismatch in {s['file']}: {header[4]} != {s['start_date']}"
       assert header[5] == s["end_date"], f"end_date mismatch in {s['file']}: {header[5]} != {s['end_date']}"
       print(f"OK {s['file']}: serial={s['serial']} sha256={digest[:16]}...")
   PY
   ```

3. Run the generator into a **fresh empty** output directory, passing the exact
   `version` from the verified `index.json` (versions are part of the signed
   output, so rebuilding with a different `--version` cannot match):

   ```bash
   VERSION="$(python3 -c 'import json; print(json.load(open("index.json"))["version"])')"
   python3 generator/generate.py \
     --sources-dir sources \
     --out rebuilt \
     --version "$VERSION"
   ```

4. Confirm `index.json` is byte-identical and every rebuilt country file matches
   the signed SHA-256 in `index.json`:

   ```bash
   cmp rebuilt/index.json index.json && echo "index.json is byte-identical"
   python3 - <<'PY'
   import hashlib, json
   from pathlib import Path

   downloaded = json.loads(Path("index.json").read_bytes())
   rebuilt_index_raw = Path("rebuilt/index.json").read_bytes()
   assert rebuilt_index_raw == Path("index.json").read_bytes()
   rebuilt_index = json.loads(rebuilt_index_raw)
   assert set(rebuilt_index["countries"]) == set(downloaded["countries"])
   for cc in sorted(downloaded["countries"]):
       data = Path("rebuilt", "countries", f"{cc}.json").read_bytes()
       assert hashlib.sha256(data).hexdigest() == downloaded["countries"][cc]["sha256"], cc
   print(f"all {len(downloaded['countries'])} rebuilt country files match signed SHA-256 hashes")
   PY
   ```

   Because `index.json` was byte-identical (`cmp`) and its country `sha256` values
   match the SHA-256 of every rebuilt `countries/<CC>.json` file byte-for-byte,
   the entire signed dataset is proven byte-identical. You can also compare the
   fresh run's unsigned `rebuilt/manifest.json` with the downloaded
   `manifest.json` (`cmp rebuilt/manifest.json manifest.json`); equality there is
   a reproducibility cross-check, not a trust decision.
