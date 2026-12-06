#!/usr/bin/env python3
# SPDX-License-Identifier: EUPL-1.2
"""Build iocs/mvt-indicators.json from the STIX files of mvt-project/mvt-indicators.

Farero ships these indicators as a built-in feed, on by default: the farero_feed_* rules
use them on the phone, in Hunt and in hunt.py. Only the files hosted in the
mvt-project/mvt-indicators repository are used (MIT licence). The MVT index also names
files in other repositories (for example AmnestyTech/investigations for Pegasus). Those
have no licence that allows us to ship them: import them yourself as a feed.

    gh api repos/mvt-project/mvt-indicators/commits/main --jq .sha
    python3 scripts/import_mvt.py --commit <sha>          # downloads from GitHub
    python3 scripts/import_mvt.py --dir mvt-indicators/   # a local clone, no network

The script reads only the STIX files. It never resolves or contacts an IOC.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys
import urllib.request

from import_stix import convert
from iocpack import FEED_LIST_BY_TYPE, Builder, make_pack, print_report, write_pack

REPO = pathlib.Path(__file__).resolve().parent.parent
OUT = REPO / "iocs" / "mvt-indicators.json"
GITHUB = "https://github.com/mvt-project/mvt-indicators"
RAW = "https://raw.githubusercontent.com/mvt-project/mvt-indicators/{commit}/{path}"
TREE = "https://api.github.com/repos/mvt-project/mvt-indicators/git/trees/{commit}?recursive=1"


def fetch(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=60) as r:  # noqa: S310 (fixed GitHub URL)
        return r.read()


def bundles_from_github(commit: str) -> list[tuple[str, dict]]:
    tree = json.loads(fetch(TREE.format(commit=commit)))
    paths = sorted(t["path"] for t in tree["tree"] if t["path"].endswith(".stix2"))
    return [(p, json.loads(fetch(RAW.format(commit=commit, path=p)))) for p in paths]


def bundles_from_dir(root: pathlib.Path) -> list[tuple[str, dict]]:
    return [(str(p.relative_to(root)), json.loads(p.read_text(encoding="utf-8")))
            for p in sorted(root.rglob("*.stix2"))]


def merge(bundles: list[tuple[str, dict]]) -> Builder:
    out = Builder()
    for path, bundle in bundles:
        b = convert(bundle, default_family=pathlib.Path(path).stem)
        for ioc_type in FEED_LIST_BY_TYPE:
            for value, families in b.values[ioc_type].items():
                for family in families:
                    out.add(ioc_type, value, family)
        out.rejected += b.rejected
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--commit", help="mvt-indicators commit to download")
    src.add_argument("--dir", type=pathlib.Path, help="a local copy of mvt-indicators")
    ap.add_argument("-o", "--out", type=pathlib.Path, default=OUT)
    a = ap.parse_args()
    bundles = bundles_from_github(a.commit) if a.commit else bundles_from_dir(a.dir)
    if not bundles:
        print("no .stix2 file found", file=sys.stderr)
        return 1
    b = merge(bundles)
    lists = b.lists()
    attribution = [{
        "name": "MVT indicators (mvt-project/mvt-indicators)",
        "url": GITHUB,
        "license": "MIT",
        "commit": a.commit or "local copy",
    }]
    write_pack(a.out, make_pack(lists, attribution, REPO))
    print_report(f"mvt-indicators: {b.count()} IOCs from {len(bundles)} files", lists, b.rejected)
    return 0


if __name__ == "__main__":
    sys.exit(main())
