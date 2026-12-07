#!/usr/bin/env python3
# SPDX-License-Identifier: EUPL-1.2
"""Check an Android key attestation chain made by Farero, on a computer.

Farero (Hunt > Boot check) asks the secure hardware of the phone to make a new key and to
sign a record about the phone: verified boot state, bootloader lock, the key of the system
that booted, patch levels. The chain of certificates goes from that key up to a Google root.
A phone with a hacked Android cannot make a valid chain that says "verified and locked",
unless its secure hardware is broken too. This script checks the chain away from the phone:

1. Each certificate is signed by the next one.
2. The last certificate is a Google attestation root (attestation/google-roots.json).
3. No certificate is on Google's revocation list (downloaded, or --status FILE, or --offline).
4. The record comes from secure hardware (TEE or StrongBox), not from software.
5. The challenge is the code you gave the person (--challenge), so the file is new.
6. Verified boot is "verified" and the bootloader is locked.

    python3 scripts/verify_attestation.py farero-attestation.pem --challenge 7KQ2-93LD
    python3 scripts/verify_attestation.py chain.pem --offline --json
    python3 scripts/verify_attestation.py --update-roots     # download the Google roots again

Exit code: 0 all checks pass, 1 a check fails, 2 the file cannot be read.
Source of the format and the roots:
https://developer.android.com/privacy-and-security/security-key-attestation
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import pathlib
import sys
import urllib.request

from cryptography import x509
from cryptography.hazmat.primitives import serialization

REPO = pathlib.Path(__file__).resolve().parent.parent
ROOTS = REPO / "attestation" / "google-roots.json"
ROOTS_URL = "https://android.googleapis.com/attestation/root"
STATUS_URL = "https://android.googleapis.com/attestation/status"
OID = "1.3.6.1.4.1.11129.2.1.17"

LEVELS = {0: "software", 1: "tee", 2: "strongbox"}
BOOT = {0: "verified", 1: "self-signed", 2: "unverified", 3: "failed"}


# --- A small DER reader (same logic as the Kotlin one in farero-collector) -----------------

def _read(b: bytes, i: int) -> tuple[int, int, int]:
    """-> (tag, value start, value end). High tag numbers: tag = class bits | 0x1F | n << 8."""
    def nxt() -> int:
        nonlocal i
        if i >= len(b):
            raise ValueError("element runs past the end")
        v = b[i]
        i += 1
        return v
    first = nxt()
    tag = first
    if first & 0x1F == 0x1F:
        n = 0
        while True:
            x = nxt()
            n = (n << 7) | (x & 0x7F)
            if n >= 1 << 20:
                raise ValueError("tag too big")
            if not x & 0x80:
                break
        tag = (first & 0xE0) | 0x1F | (n << 8)
    ln = nxt()
    if ln & 0x80:
        k = ln & 0x7F
        if not 1 <= k <= 3:
            raise ValueError("bad length")
        ln = 0
        for _ in range(k):
            ln = (ln << 8) | nxt()
    if i + ln > len(b):
        raise ValueError("element runs past the end")
    return tag, i, i + ln


def _children(b: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    out, i = [], start
    while i < end:
        t = _read(b, i)
        if t[2] > end:
            raise ValueError("child runs past its parent")
        out.append(t)
        i = t[2]
    return out


def _int(b: bytes, t: tuple[int, int, int]) -> int:
    return int.from_bytes(b[t[1]:t[2]], "big", signed=True)


def _num(tag: int) -> int:
    return tag >> 8 if tag & 0x1F == 0x1F else tag & 0x1F


def parse_key_description(ext: bytes) -> dict:
    top = _read(ext, 0)
    if top[0] == 0x04:  # wrapped in an OCTET STRING
        ext = ext[top[1]:top[2]]
        top = _read(ext, 0)
    if top[0] != 0x30:
        raise ValueError("not a key description")
    f = _children(ext, top[1], top[2])
    if len(f) < 8:
        raise ValueError("key description too short")

    def auth(t):
        return {_num(c[0]): _read(ext, c[1]) for c in _children(ext, t[1], t[2]) if c[0] & 0x80}
    sw, hw = auth(f[6]), auth(f[7])

    def pick(n):
        return hw.get(n) or sw.get(n)
    rec: dict = {
        "attestation_version": _int(ext, f[0]),
        "attestation_level": LEVELS.get(_int(ext, f[1]), "unknown"),
        "key_level": LEVELS.get(_int(ext, f[3]), "unknown"),
        "challenge": ext[f[4][1]:f[4][2]],
    }
    rot = pick(704)
    if rot:
        r = _children(ext, rot[1], rot[2])
        rec["boot_key"] = ext[r[0][1]:r[0][2]].hex()
        rec["locked"] = ext[r[1][1]] != 0 if r[1][2] > r[1][1] else None
        rec["boot_state"] = BOOT.get(_int(ext, r[2]), "unknown")
        if len(r) > 3:
            rec["boot_hash"] = ext[r[3][1]:r[3][2]].hex()
    for name, n in (("os_version", 705), ("os_patch", 706), ("vendor_patch", 718), ("boot_patch", 719)):
        if pick(n):
            rec[name] = _int(ext, pick(n))
    app = sw.get(709) or hw.get(709)
    rec["packages"] = []
    if app:
        try:
            a = ext[app[1]:app[2]]
            top_a = _read(a, 0)
            infos = _children(a, top_a[1], top_a[2])[0]
            for info in _children(a, infos[1], infos[2]):
                name = _children(a, info[1], info[2])[0]
                rec["packages"].append(a[name[1]:name[2]].decode("utf-8", "replace"))
        except (ValueError, IndexError):
            pass
    return rec


# --- Checks --------------------------------------------------------------------------------

def _spki(cert: x509.Certificate) -> bytes:
    return cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def load_roots(path: pathlib.Path) -> set[bytes]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return {_spki(x509.load_pem_x509_certificate(p.encode())) for p in data["roots"]}


def _patch(v: int | None) -> str | None:
    s = str(v) if v else ""
    return f"{s[:4]}-{s[4:6]}" if len(s) >= 6 else None


def verify(chain: list[x509.Certificate], roots: set[bytes], status: dict | None,
           challenge: bytes | None) -> dict:
    out: dict = {"certificates": len(chain), "checks": {}, "problems": []}
    c, p = out["checks"], out["problems"]
    if len(chain) < 2:
        p.append("The chain has fewer than 2 certificates.")
    sig_ok = True
    for i, cert in enumerate(chain):
        issuer = chain[i + 1] if i + 1 < len(chain) else cert
        try:
            cert.verify_directly_issued_by(issuer)
        except Exception:  # noqa: BLE001 (any failure means the link is broken)
            sig_ok = False
            p.append(f"Certificate {i + 1} is not signed by certificate {min(i + 2, len(chain))}.")
    c["signatures"] = sig_ok
    c["google_root"] = bool(chain) and _spki(chain[-1]) in roots
    if not c["google_root"]:
        p.append("The chain does not end at a Google attestation root: an emulator, a software key, or a fake chain.")
    if status is not None:
        entries = status.get("entries", {})
        revoked = [format(x.serial_number, "x") for x in chain if format(x.serial_number, "x") in entries]
        c["not_revoked"] = not revoked
        if revoked:
            p.append("Google revoked a certificate of the chain: " + ", ".join(revoked) + ".")
    try:
        ext = chain[0].extensions.get_extension_for_oid(x509.ObjectIdentifier(OID)).value
        rec = parse_key_description(ext.value)
    except (x509.ExtensionNotFound, ValueError, IndexError) as e:
        p.append(f"No readable attestation record in the first certificate ({e}).")
        return out
    chal = rec.pop("challenge")
    out["record"] = rec | {"challenge": chal.decode("utf-8", "replace"),
                           "os_patch_text": _patch(rec.get("os_patch")),
                           "vendor_patch_text": _patch(rec.get("vendor_patch")),
                           "boot_patch_text": _patch(rec.get("boot_patch"))}
    c["hardware"] = rec["attestation_level"] in ("tee", "strongbox")
    if not c["hardware"]:
        p.append("The record comes from software, not from the secure hardware: it proves nothing.")
    if challenge is not None:
        c["challenge"] = chal == challenge
        if not c["challenge"]:
            p.append("The challenge is not the code you gave: the file can be old or from another phone.")
    c["boot_verified"] = rec.get("boot_state") == "verified"
    if not c["boot_verified"]:
        p.append(f"Verified boot state: {rec.get('boot_state', 'not given')}. The phone does not run the system its maker signed.")
    c["locked"] = rec.get("locked") is True
    if not c["locked"]:
        p.append("The bootloader is not locked.")
    out["ok"] = not p
    return out


def _fetch(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=60) as r:  # noqa: S310 (fixed Google URLs)
        return r.read()


def update_roots(path: pathlib.Path) -> int:
    pems = json.loads(_fetch(ROOTS_URL))
    for pem in pems:
        x509.load_pem_x509_certificate(pem.encode())  # each must parse
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"source": ROOTS_URL, "fetched": dt.date.today().isoformat(), "roots": pems},
                               indent=1) + "\n", encoding="utf-8")
    print(f"{len(pems)} Google attestation roots written to {path}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("chain", nargs="?", type=pathlib.Path, help="PEM file from Farero (first certificate first)")
    ap.add_argument("--challenge", help="the code you gave the person to type in Farero")
    ap.add_argument("--roots", type=pathlib.Path, default=ROOTS, help="Google roots JSON (default: attestation/google-roots.json)")
    ap.add_argument("--status", type=pathlib.Path, help="Google revocation list JSON (default: download)")
    ap.add_argument("--offline", action="store_true", help="do not download the revocation list")
    ap.add_argument("--json", action="store_true", help="print JSON")
    ap.add_argument("--update-roots", action="store_true", help="download the Google roots to --roots and stop")
    a = ap.parse_args()
    if a.update_roots:
        return update_roots(a.roots)
    if not a.chain:
        ap.error("give the PEM file")
    try:
        chain = x509.load_pem_x509_certificates(a.chain.read_bytes())
    except (OSError, ValueError) as e:
        print(f"Cannot read {a.chain}: {e}", file=sys.stderr)
        return 2
    status = None
    if a.status:
        status = json.loads(a.status.read_text(encoding="utf-8"))
    elif not a.offline:
        status = json.loads(_fetch(STATUS_URL))
    res = verify(chain, load_roots(a.roots), status, a.challenge.encode() if a.challenge is not None else None)
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        rec = res.get("record", {})
        print(f"Certificates: {res['certificates']}")
        for k, v in res["checks"].items():
            print(f"  {'ok  ' if v else 'FAIL'} {k}")
        if "not_revoked" not in res["checks"]:
            print("  --   revocation list not checked (--offline)")
        if rec:
            print(f"Record: {rec['attestation_level']}, boot {rec.get('boot_state')}, locked {rec.get('locked')}, "
                  f"Android {rec.get('os_version')}, patch {rec.get('os_patch_text')} (vendor {rec.get('vendor_patch_text')}, "
                  f"boot {rec.get('boot_patch_text')}), apps {', '.join(rec['packages']) or '-'}")
            if rec.get("boot_key"):
                print(f"Boot key: {rec['boot_key']}  (compare with the key of the phone's maker)")
        for line in res["problems"]:
            print("Problem: " + line)
        print("All checks pass." if res.get("ok") else "Some checks fail: see the problems above.")
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
