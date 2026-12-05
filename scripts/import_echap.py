#!/usr/bin/env python3
# SPDX-License-Identifier: EUPL-1.2
"""Import the Echap stalkerware indicators into Farero IOC lists.

Echap (https://github.com/AssoEchap/stalkerware-indicators) publishes stalkerware
indicators under CC-BY-4.0. This script reads `ioc.yaml` and `samples.csv` at one pinned
commit and writes:

  iocs/farero-iocs.json   the IOC pack the phone reads (contract v0.2 format)
  feeds/<list name>       the same values, one per line, for the SIEM pipelines

The data is committed. CI does not run this script. To refresh the data, a person runs it
by hand with a new commit and reviews the diff:

    gh api repos/AssoEchap/stalkerware-indicators/commits/master --jq .sha
    python3 scripts/import_echap.py --commit <sha>

The script only downloads two files from GitHub. It never resolves or contacts an IOC.
Use --ioc-yaml and --samples-csv to convert local copies with no network access.
"""
from __future__ import annotations

import argparse
import csv
import io
import ipaddress
import json
import pathlib
import re
import sys
import urllib.request

import yaml

from iocpack import (DOMAIN_RE, ECHAP_LISTS, FEED_LISTS, PACK_VERSION, PACKAGE_RE, SHA256_RE,
                     SHARED_PLATFORMS, CERT_SHA1_RE, head_ref, ip_text, is_public, is_shared_cdn,
                     norm_domain)

ECHAP_REPO = "AssoEchap/stalkerware-indicators"
ECHAP_URL = f"https://github.com/{ECHAP_REPO}"
ECHAP_COMMIT = "426156175adc84af7fbdd41486c046f9ecb40436"
RAW = "https://raw.githubusercontent.com/" + ECHAP_REPO + "/{commit}/{name}"
# Contract list name -> IOC type. The order here is the order in the pack.
LISTS = ECHAP_LISTS


class Lists:
    """IOC value -> set of family names, per list. Rejected values are kept for the report."""

    def __init__(self) -> None:
        self.values: dict[str, dict[str, set[str]]] = {name: {} for name in LISTS}
        self.rejected: list[tuple[str, str, str]] = []

    def add(self, list_name: str, value: str, family: str) -> None:
        self.values[list_name].setdefault(value, set()).add(family)

    def reject(self, what: str, value: str, family: str) -> None:
        self.rejected.append((what, str(value), family))

    def entries(self, list_name: str) -> dict[str, str]:
        # A value seen in more than one family keeps all names, e.g. "Cocospy / Spyier".
        return {v: " / ".join(sorted(fams)) for v, fams in sorted(self.values[list_name].items())}


def as_list(value) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def add_ip(lists: Lists, ip: str, family: str, what: str) -> None:
    addr = ipaddress.ip_address(ip)
    if not is_public(addr):
        lists.reject(f"{what}: not a public address", ip, family)
    elif is_shared_cdn(addr):
        lists.reject(f"{what}: shared CDN address", ip, family)
    else:
        lists.add("farero_stalkerware_ip", ip, family)


def add_host(lists: Lists, value, family: str, what: str) -> None:
    """A web site, C2 or download host: an IP goes to the IP list, a name to the domain list."""
    raw = str(value).strip()
    if "://" in raw or "/" in raw:
        # A URL such as a GitHub project page. Its host is a shared platform, so skip it.
        lists.reject(f"{what}: url", raw, family)
        return
    ip = ip_text(raw)
    if ip:
        add_ip(lists, ip, family, what)
        return
    d = norm_domain(raw)
    if not DOMAIN_RE.match(d):
        lists.reject(f"{what}: not a domain", raw, family)
    elif d in SHARED_PLATFORMS:
        lists.reject(f"{what}: shared platform", raw, family)
    else:
        lists.add("farero_stalkerware_domain", d, family)


def convert(ioc_entries: list, samples_rows: list[dict] | None = None) -> Lists:
    """Echap ioc.yaml entries (+ samples.csv rows) -> Farero IOC lists."""
    lists = Lists()
    alias = {}
    for e in ioc_entries:
        family = str(e["name"]).strip()
        alias[family.lower()] = family
        for other in as_list(e.get("names")):
            alias.setdefault(str(other).strip().lower(), family)

        for p in as_list(e.get("packages")):
            p = str(p).strip()
            if PACKAGE_RE.match(p):
                lists.add("farero_stalkerware_pkg", p, family)
            else:
                lists.reject("package", p, family)

        for c in as_list(e.get("certificates")):
            c = str(c).strip().replace(":", "").upper()
            if CERT_SHA1_RE.match(c):
                lists.add("farero_stalkerware_cert_sha1", c, family)
            else:
                lists.reject("certificate", c, family)

        for w in as_list(e.get("websites")):
            add_host(lists, w, family, "website")
        c2 = e.get("c2") or {}
        for d in as_list(c2.get("domains")):
            add_host(lists, d, family, "c2 domain")
        # Echap uses "ips" and, in a few entries, "ip".
        for ip in as_list(c2.get("ips")) + as_list(c2.get("ip")):
            text = ip_text(ip)
            if text:
                add_ip(lists, text, family, "c2 ip")
            else:
                lists.reject("c2 ip", ip, family)
        for d in as_list(e.get("distribution")):
            add_host(lists, d, family, "distribution")

    # samples.csv also lists watchware (parental-control apps). Keep only samples of a
    # stalkerware family from ioc.yaml, found by its name or one of its other names.
    for row in samples_rows or []:
        family = alias.get(str(row.get("App", "")).strip().lower())
        sha = str(row.get("SHA256", "")).strip().lower()
        if family is None:
            lists.reject("sample: not a stalkerware family", sha, str(row.get("App")))
        elif SHA256_RE.match(sha):
            lists.add("farero_known_bad_apk", sha, family)
        else:
            lists.reject("sample sha256", sha, family)
    return lists


def pack(lists: Lists, commit: str, source_ref: str) -> dict:
    return {
        "version": PACK_VERSION,
        "source_ref": source_ref,
        "lists": {
            **{name: {"type": t, "entries": lists.entries(name)} for name, t in LISTS.items()},
            # Filled on the phone from the user's threat-intel feeds; empty here.
            **{name: {"type": t, "entries": {}} for name, t in FEED_LISTS.items()},
        },
        "attribution": [{
            "name": "Echap stalkerware-indicators",
            "url": ECHAP_URL,
            "license": "CC-BY-4.0",
            "commit": commit,
        }],
    }


def feed_text(entries: dict[str, str]) -> str:
    # One value per line, no comment lines: pySigma file_placeholders reads every line.
    return "".join(v + "\n" for v in entries)


def fetch(commit: str, name: str) -> str:
    url = RAW.format(commit=commit, name=name)
    with urllib.request.urlopen(url, timeout=60) as r:  # noqa: S310 (fixed https host)
        return r.read().decode("utf-8")


def write(repo: pathlib.Path, lists: Lists, commit: str) -> dict:
    data = pack(lists, commit, head_ref(repo))
    (repo / "iocs").mkdir(exist_ok=True)
    (repo / "iocs" / "farero-iocs.json").write_text(
        json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (repo / "feeds").mkdir(exist_ok=True)
    for name in LISTS:
        (repo / "feeds" / name).write_text(
            feed_text(data["lists"][name]["entries"]), encoding="utf-8")
    return data


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--commit", default=ECHAP_COMMIT,
                    help="Echap commit sha to read (default: the pinned one)")
    ap.add_argument("--ioc-yaml", type=pathlib.Path, help="read this local ioc.yaml, no download")
    ap.add_argument("--samples-csv", type=pathlib.Path,
                    help="read this local samples.csv, no download")
    ap.add_argument("--repo", type=pathlib.Path,
                    default=pathlib.Path(__file__).resolve().parent.parent,
                    help="farero-detect checkout to write into")
    args = ap.parse_args()
    if not re.fullmatch(r"[0-9a-f]{40}", args.commit):
        print("error: --commit must be a full 40-character commit sha", file=sys.stderr)
        return 2

    ioc_text = (args.ioc_yaml.read_text(encoding="utf-8") if args.ioc_yaml
                else fetch(args.commit, "ioc.yaml"))
    samples_text = (args.samples_csv.read_text(encoding="utf-8") if args.samples_csv
                    else fetch(args.commit, "samples.csv"))
    entries = yaml.safe_load(ioc_text)
    if not isinstance(entries, list):
        print("error: ioc.yaml is not a list of families", file=sys.stderr)
        return 2
    lists = convert(entries, list(csv.DictReader(io.StringIO(samples_text))))
    data = write(args.repo, lists, args.commit)

    print(f"Echap {args.commit}: {len(entries)} families")
    for name, lst in data["lists"].items():
        print(f"  {name:30} {len(lst['entries']):5}")
    if lists.rejected:
        print(f"skipped {len(lists.rejected)} values:", file=sys.stderr)
        by_kind: dict[str, int] = {}
        for what, _, _ in lists.rejected:
            by_kind[what] = by_kind.get(what, 0) + 1
        for what, n in sorted(by_kind.items()):
            print(f"  {what}: {n}", file=sys.stderr)
        for what, value, family in lists.rejected:
            if not what.startswith("sample: not"):
                print(f"    {what}: {value} ({family})", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
