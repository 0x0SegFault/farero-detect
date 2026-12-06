#!/usr/bin/env python3
# SPDX-License-Identifier: EUPL-1.2
"""Build iocs/android-vulns.json: Android bugs that are exploited in the wild, with the
security patch level that fixes them.

Sources (both free to reuse):
- Android Security Bulletins in OSV format (osv.dev, ecosystem "Android"): the component,
  the type (RCE, EoP), the bug in plain text and the patch level that fixes it.
  Licence: CC BY 4.0, Android Open Source Project.
- CISA Known Exploited Vulnerabilities catalogue: which CVEs are exploited. Licence: CC0.

Only CVEs in both lists are kept. A bug with no Android bulletin record (some GPU or
vendor driver bugs) has no patch level to compare with, so it is left out.

Farero uses the file two ways:
- DEVICE_POSTURE: exploited_fixes_missing, when the phone's patch level is older than the fix.
- A bug in one vendor's code (Qualcomm, Arm Mali GPU, Pixel, MediaTek, Samsung) counts only
  when the phone is known to have it; when Farero does not know, it does not count.
- SYSTEM_CRASH: crash_missing_fix, when a crash is in a part of Android (media, framework,
  kernel...) that has an exploited bug the phone is not patched for. A crash cannot prove
  which bug it was: the alert says the crash matches, not that it is this bug.

    python3 scripts/import_vulns.py                       # downloads both lists
    python3 scripts/import_vulns.py --osv all.zip --kev kev.json   # local files
"""
from __future__ import annotations

import argparse
import datetime as dt
import io
import json
import pathlib
import re
import sys
import urllib.request
import zipfile

REPO = pathlib.Path(__file__).resolve().parent.parent
OUT = REPO / "iocs" / "android-vulns.json"
OSV_URL = "https://osv-vulnerabilities.storage.googleapis.com/Android/all.zip"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# Part of Android -> the OSV package names in it. The processes that run each part are in
# PROCESS_AREAS. Keep both small and plain: they are shown to people.
AREAS = {
    "media": ["platform/frameworks/av", "platform/external/libavc", "platform/external/libhevc",
              "platform/external/libmpeg2", "platform/external/libaom", "platform/external/libvpx"],
    "image": ["platform/external/webp", "platform/external/skia", "platform/external/freetype",
              "platform/external/libpng", "platform/external/giflib", "platform/external/libjpeg-turbo"],
    "framework": ["platform/frameworks/base", "platform/frameworks/native", "platform/system/core",
                  "platform/art", "platform/external/sqlite", "platform/hardware/interfaces"],
    "bluetooth": ["platform/packages/modules/Bluetooth", "platform/system/bt"],
    "radio": ["platform/hardware/ril", "platform/packages/services/Telephony"],
    "nfc": ["platform/packages/apps/Nfc", "platform/system/nfc", "platform/external/libnfc-nci"],
    "kernel": [":linux_kernel:"],
}
# The kernel of a vendor (":linux_kernel:Qualcomm") and vendor kernel sources are kernel too.
KERNEL_HINTS = (":linux_kernel:", "-kernel", "SoCVersion")

# Process name (contains) -> the parts of Android it runs. Image libraries run in every app
# that shows a picture, so messaging apps and the browser sandbox get "image" too.
PROCESS_AREAS = [
    ["media.", ["media", "image"]],
    ["mediaserver", ["media", "image"]],
    ["surfaceflinger", ["framework", "image"]],
    ["system_server", ["framework"]],
    ["com.android.bluetooth", ["bluetooth"]],
    ["bluetooth", ["bluetooth"]],
    ["com.android.nfc", ["nfc"]],
    ["rild", ["radio"]],
    ["com.android.phone", ["radio", "framework"]],
    ["sandboxed_process", ["image"]],
    ["com.google.android.apps.messaging", ["image", "media"]],
    ["com.android.messaging", ["image", "media"]],
    ["com.android.mms", ["image", "media"]],
    ["com.whatsapp", ["image", "media"]],
    ["org.thoughtcrime.securesms", ["image", "media"]],
    ["org.telegram.messenger", ["image", "media"]],
    ["kernel", ["kernel"]],
]

BUG_CLASSES = [
    ("use-after-free", r"use after free|use-after-free"),
    ("out-of-bounds write", r"out of bounds write|heap buffer overflow|stack buffer overflow|buffer overflow"),
    ("out-of-bounds read", r"out of bounds read"),
    ("type confusion", r"type confusion"),
    ("integer overflow", r"integer overflow"),
    ("double free", r"double free"),
    ("race condition", r"race condition"),
    ("logic error", r"logic error|missing permission check|confused deputy|permissions bypass"),
]


def vendor_of(kev: dict) -> str | None:
    """Bugs in one chip vendor's code apply only to phones with it."""
    text = f"{kev.get('vendorProject', '')} {kev.get('product', '')}".lower()
    if "qualcomm" in text:
        return "qualcomm"
    if "mali" in text:
        return "arm-mali"
    if "pixel" in text:
        return "google-pixel"
    if "mediatek" in text:
        return "mediatek"
    if "samsung" in text:
        return "samsung"
    return None


def area_of(package: str) -> str | None:
    for area, pkgs in AREAS.items():
        if package in pkgs:
            return area
    if any(h in package for h in KERNEL_HINTS):
        return "kernel"
    return None


def bug_class(details: str) -> str | None:
    low = details.lower()
    return next((name for name, rx in BUG_CLASSES if re.search(rx, low)), None)


def fixed_levels(affected: list[dict]) -> dict[str, str]:
    """Android version (or "" for any) -> the patch level date that fixes the bug."""
    out: dict[str, str] = {}
    for a in affected:
        for r in a.get("ranges", []):
            for e in r.get("events", []):
                fixed = e.get("fixed")
                if not fixed or ":" not in fixed:
                    continue
                version, date = fixed.rsplit(":", 1)
                if not re.fullmatch(r"\d{4}-\d\d-\d\d", date):
                    continue
                key = "" if version in ("", "SoCVersion") else version
                out[key] = min(out.get(key, date), date)
    return out


def build(osv_zip: bytes, kev: dict) -> dict:
    exploited = {v["cveID"]: v for v in kev["vulnerabilities"]}
    vulns = []
    with zipfile.ZipFile(io.BytesIO(osv_zip)) as z:
        for name in sorted(z.namelist()):
            d = json.loads(z.read(name))
            cves = [a for a in d.get("aliases", []) if a in exploited]
            if not cves:
                continue
            fixed = fixed_levels(d.get("affected", []))
            if not fixed:
                continue
            packages = sorted({a["package"]["name"] for a in d.get("affected", [])})
            areas = sorted({x for x in (area_of(p) for p in packages) if x})
            types = sorted({t for a in d.get("affected", []) for t in a.get("ecosystem_specific", {}).get("types", []) if t != "Unknown"})
            k = exploited[cves[0]]
            vulns.append({
                "cve": cves[0], "asb": d["id"], "fixed": fixed, "areas": areas, "types": types,
                "bug": bug_class(d.get("details", "")), "vendor": vendor_of(k), "kev_added": k.get("dateAdded"),
                "name": k.get("vulnerabilityName"),
            })
    vulns.sort(key=lambda v: (min(v["fixed"].values()), v["cve"]))
    return {
        "version": 1,
        "generated": dt.date.today().isoformat(),
        "attribution": [
            {"name": "Android Security Bulletins (OSV)", "url": "https://osv.dev/list?ecosystem=Android", "license": "CC-BY-4.0"},
            {"name": "CISA Known Exploited Vulnerabilities", "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "license": "CC0-1.0"},
        ],
        "process_areas": PROCESS_AREAS,
        "vulns": vulns,
    }


def fetch(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=120) as r:  # noqa: S310 (fixed URLs)
        return r.read()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--osv", type=pathlib.Path, help="OSV Android all.zip (default: download)")
    ap.add_argument("--kev", type=pathlib.Path, help="CISA KEV JSON (default: download)")
    ap.add_argument("-o", "--out", type=pathlib.Path, default=OUT)
    a = ap.parse_args()
    osv = a.osv.read_bytes() if a.osv else fetch(OSV_URL)
    kev = json.loads(a.kev.read_text(encoding="utf-8") if a.kev else fetch(KEV_URL))
    data = build(osv, kev)
    a.out.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    by_area: dict[str, int] = {}
    for v in data["vulns"]:
        for ar in v["areas"] or ["other"]:
            by_area[ar] = by_area.get(ar, 0) + 1
    print(f"{len(data['vulns'])} exploited Android bugs with a fix level: {by_area}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
