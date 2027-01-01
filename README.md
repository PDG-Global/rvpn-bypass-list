# rvpn-bypass-list

Public, signed country IP lists for rVPN's split-tunnel bypass.

The rVPN apps decide locally, on-device, which destinations bypass the VPN
tunnel. The data those decisions are based on lives here in the open:

- **Generator** — builds per-country IP range lists from the five regional
  internet registry (RIR) delegation files. Deterministic: the same source
  snapshots always produce byte-identical output.
- **Source manifest** — every published list will name the exact source
  snapshots (with SHA-256) it was built from.
- **Signed lists** — each list will be signed (Ed25519) by PDG Global
  Limited. The apps will verify the signature and a monotonically increasing
  version before using a downloaded list, and fall back to the bundled copy
  if verification fails.
- **Public key + verification guide** — anyone can check a list themselves;
  see [VERIFICATION.md](VERIFICATION.md) for the pinned `current` and `next` public
  keys, signature format, and rebuild steps.

## Verify a list yourself

Once the first list is published:

1. Download a list and its signature from this repository.
2. Rebuild it: run the generator against the source snapshots named in the
   manifest — the output must be byte-identical.
3. Check the Ed25519 signature against the public key in this repository.

Coverage note: the lists follow registry delegation data — who address space
was delegated to — which is not always where it is used. Coverage is
best-effort, not a guarantee.

## License

AGPL-3.0-or-later; see [LICENSE](LICENSE). A commercial licence is also
available; see [LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md).
