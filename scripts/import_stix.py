#!/usr/bin/env python3
# SPDX-License-Identifier: EUPL-1.2
"""Build a Farero IOC pack from a STIX 2.1 bundle (for example an MVT .stix2 file).

Reads the indicators of a bundle and writes the farero_feed_* lists of contract v0.2:

    domain-name:value                 -> farero_feed_domain
    url:value                         -> farero_feed_domain (the host) or farero_feed_ip
    ipv4-addr:value, ipv6-addr:value  -> farero_feed_ip
    app:id                            -> farero_feed_package
    file:hashes.'SHA-256'             -> farero_feed_apk_sha256
    x509-certificate:hashes.'SHA-1'   -> farero_feed_cert_sha1
    x509-certificate:hashes.'SHA-256' -> farero_feed_cert_sha256

The family name is the name of the malware, intrusion set or threat actor that the
indicator "indicates" (a STIX relationship); else the indicator name. Revoked and expired
indicators are skipped. Other patterns (email, process, ...) are skipped and counted.

    python3 scripts/import_stix.py pegasus.stix2 -o my-iocs.json
    python3 scripts/import_stix.py https://example.org/iocs.stix2 -o my-iocs.json --feeds-dir lookups/

The output works for the phone (import it in the app) and for the SIEM (--feeds-dir writes
one file per list, for the Splunk lookups or the Elastic enrich index). The script reads
only the bundle you give it. It never resolves or contacts an IOC.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import pathlib
import re
import sys
import urllib.request

from iocpack import Builder, make_pack, print_report, write_feeds, write_pack

FAMILY_TYPES = ("malware", "intrusion-set", "threat-actor", "campaign", "tool")
# Preference when an indicator indicates several objects: the most specific one first.
FAMILY_ORDER = {"malware": 0, "tool": 1, "intrusion-set": 2, "threat-actor": 3, "campaign": 4}

# One comparison in a STIX pattern: object-type:path = 'value'. Only "=" is used:
# a LIKE or MATCHES comparison is not a single value the phone can look up.
COMPARISON_RE = re.compile(
    r"([a-z0-9-]+):([A-Za-z0-9_.'\-]+)\s*=\s*'((?:[^'\\]|\\.)*)'")


def _hash_kind(path: str) -> str | None:
    """hashes.'SHA-256' / hashes.SHA256 / hashes.sha256 -> 'sha256'."""
    m = re.fullmatch(r"hashes\.'?([A-Za-z0-9-]+)'?", path)
    return m.group(1).lower().replace("-", "") if m else None


def add_comparison(b: Builder, obj: str, path: str, value: str, family: str) -> bool:
    value = value.replace("\\'", "'").replace("\\\\", "\\")
    if obj == "domain-name" and path == "value":
        return b.add("domain", value, family)
    if obj == "url" and path == "value":
        return b.add_url(value, family)
    if obj in ("ipv4-addr", "ipv6-addr") and path == "value":
        if "/" in value:
            ip, _, bits = value.partition("/")
            if bits not in ("32", "128"):
                b.reject("ip: network range", value, family)
                return False
            value = ip
        return b.add("ip", value, family)
    if obj == "app" and path == "id":  # MVT extension object for Android apps
        return b.add("package", value, family)
    if obj == "file" and _hash_kind(path) == "sha256":
        return b.add("apk_sha256", value, family)
    if obj == "x509-certificate" and _hash_kind(path) in ("sha1", "sha256"):
        return b.add("cert_" + _hash_kind(path), value, family)
    b.reject(f"pattern not used: {obj}:{path}", value, family)
    return False


def _parse_time(text: str | None):
    if not text:
        return None
    try:
        return dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None


def families(objects: list) -> dict[str, str]:
    """indicator id -> family name, from the "indicates" relationships."""
    names = {o["id"]: (o.get("type"), o.get("name")) for o in objects
             if o.get("type") in FAMILY_TYPES and o.get("name")}
    best: dict[str, tuple[int, str]] = {}
    for o in objects:
        if o.get("type") != "relationship" or o.get("relationship_type") != "indicates":
            continue
        target = names.get(o.get("target_ref"))
        if not target:
            continue
        rank = (FAMILY_ORDER[target[0]], target[1])
        src = o.get("source_ref")
        if src not in best or rank < best[src]:
            best[src] = rank
    return {k: v[1] for k, v in best.items()}


def convert(bundle: dict, default_family: str = "", now: dt.datetime | None = None) -> Builder:
    objects = bundle.get("objects", []) if isinstance(bundle, dict) else []
    now = now or dt.datetime.now(dt.timezone.utc)
    fam = families(objects)
    b = Builder()
    for o in objects:
        if o.get("type") != "indicator":
            continue
        family = fam.get(o.get("id")) or o.get("name") or default_family
        if o.get("revoked"):
            b.reject("indicator revoked", o.get("pattern", ""), family)
            continue
        until = _parse_time(o.get("valid_until"))
        if until and until < now:
            b.reject("indicator expired", o.get("pattern", ""), family)
            continue
        if o.get("pattern_type", "stix") != "stix":
            b.reject(f"pattern type {o.get('pattern_type')}", o.get("pattern", ""), family)
            continue
        found = COMPARISON_RE.findall(o.get("pattern", ""))
        if not found:
            b.reject("pattern without a value", o.get("pattern", ""), family)
        for obj, path, value in found:
            add_comparison(b, obj, path, value, family)
    return b


def read_source(src: str) -> tuple[dict, str | None]:
    if re.match(r"^https?://", src):
        with urllib.request.urlopen(src, timeout=60) as r:  # noqa: S310 (URL given by the user)
            return json.loads(r.read().decode("utf-8")), src
    return json.loads(pathlib.Path(src).read_text(encoding="utf-8")), None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("source", help="STIX 2.1 bundle: a file, or an http(s) URL")
    ap.add_argument("-o", "--out", required=True, type=pathlib.Path, help="IOC pack to write")
    ap.add_argument("--feeds-dir", type=pathlib.Path,
                    help="also write one file per list here, one value per line (for the SIEM)")
    ap.add_argument("--name", help="source name for the attribution (default: the file name)")
    ap.add_argument("--url", help="source URL for the attribution")
    ap.add_argument("--license", default="unspecified", help="licence of the source data")
    ap.add_argument("--family", default="", help="family name when the bundle gives none")
    args = ap.parse_args()

    bundle, fetched = read_source(args.source)
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
        print("error: the source is not a STIX bundle", file=sys.stderr)
        return 2
    name = args.name or pathlib.Path(args.source).name
    b = convert(bundle, args.family or name)
    lists = b.lists()
    attribution = [{"name": name, "license": args.license}]
    if args.url or fetched:
        attribution[0]["url"] = args.url or fetched
    repo = pathlib.Path(__file__).resolve().parent.parent
    write_pack(args.out, make_pack(lists, attribution, repo))
    if args.feeds_dir:
        write_feeds(args.feeds_dir, lists)
    print_report(f"{name}: {b.count()} IOCs", lists, b.rejected)
    return 0


if __name__ == "__main__":
    sys.exit(main())
