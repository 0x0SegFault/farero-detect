#!/usr/bin/env python3
# SPDX-License-Identifier: EUPL-1.2
"""Download the preset indicator files (iocs/presets.yml) from their authors.

Writes one IOC pack per preset to iocs/downloaded/ (not committed). hunt.py uses every
pack in that folder. These files have no licence that lets Farero ship them, so they are
never part of a release: you download them for your own use, as with `mvt download-iocs`.

    python3 scripts/fetch_presets.py              # all presets
    python3 scripts/fetch_presets.py amnesty_novispy
    python3 scripts/fetch_presets.py --list

The script reads only the STIX files. It never resolves or contacts an IOC.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys
import urllib.request

import yaml

from import_stix import convert
from iocpack import make_pack, print_report, write_pack

REPO = pathlib.Path(__file__).resolve().parent.parent
PRESETS = REPO / "iocs" / "presets.yml"
OUT = REPO / "iocs" / "downloaded"


def presets() -> list[dict]:
    return yaml.safe_load(PRESETS.read_text(encoding="utf-8"))["presets"]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("ids", nargs="*", help="preset ids (default: all)")
    ap.add_argument("--list", action="store_true", help="list the presets and stop")
    a = ap.parse_args()
    all_presets = presets()
    if a.list:
        for p in all_presets:
            print(f"{p['id']:28} {p['name']}")
        return 0
    chosen = [p for p in all_presets if not a.ids or p["id"] in a.ids]
    unknown = set(a.ids) - {p["id"] for p in all_presets}
    if unknown:
        print(f"error: unknown presets {sorted(unknown)}", file=sys.stderr)
        return 2
    OUT.mkdir(parents=True, exist_ok=True)
    for p in chosen:
        with urllib.request.urlopen(p["url"], timeout=120) as r:  # noqa: S310 (fixed URLs in presets.yml)
            bundle = json.loads(r.read())
        b = convert(bundle, p["name"])
        lists = b.lists()
        attribution = [{"name": p["name"], "url": p["source"], "license": "none stated; downloaded for own use, not redistributed"}]
        write_pack(OUT / f"{p['id']}.json", make_pack(lists, attribution, REPO))
        print_report(f"{p['id']}: {b.count()} IOCs", lists, b.rejected)
    return 0


if __name__ == "__main__":
    sys.exit(main())
