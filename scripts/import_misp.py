#!/usr/bin/env python3
# SPDX-License-Identifier: EUPL-1.2
"""Build a Farero IOC pack from MISP data.

Input, one or more of:
  - a MISP event JSON file ({"Event": {...}}), as from the event export or a MISP feed;
  - a restSearch result ({"response": {"Attribute": [...]}} or {"response": [{"Event": ...}]});
  - a MISP feed directory (manifest.json and one <uuid>.json file per event).

Attribute types and the farero_feed_* lists of contract v0.2:

    domain, hostname                  -> farero_feed_domain
    domain|ip                         -> farero_feed_domain and farero_feed_ip
    ip-dst, ip-src, ip-dst|port, ...  -> farero_feed_ip
    url                               -> farero_feed_domain (the host) or farero_feed_ip
    sha256, filename|sha256           -> farero_feed_apk_sha256
    x509-fingerprint-sha1 / -sha256   -> farero_feed_cert_sha1 / farero_feed_cert_sha256
    android-app object: appid -> package, certificate -> cert (by length),
                        domain -> domain, sha256 -> apk_sha256

The family name comes from a misp-galaxy tag (on the attribute, else on the event, e.g.
misp-galaxy:malpedia="Pegasus"), else from the event info. By default only attributes with
to_ids set are used; --all takes every attribute. Deleted attributes are skipped.

    python3 scripts/import_misp.py event.json -o my-iocs.json
    python3 scripts/import_misp.py feed-dir/ -o my-iocs.json --feeds-dir lookups/

The script reads only local files. It never contacts a MISP server or an IOC.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys

from iocpack import Builder, make_pack, print_report, write_feeds, write_pack

GALAXY_RE = re.compile(r'^misp-galaxy:[^=]+="(.+)"$')
IP_TYPES = {"ip-dst", "ip-src", "ip-dst|port", "ip-src|port"}


def galaxy_family(tags) -> str | None:
    names = []
    for t in tags or []:
        m = GALAXY_RE.match(str(t.get("name", "")) if isinstance(t, dict) else str(t))
        if m and m.group(1) not in names:
            names.append(m.group(1))
    return " / ".join(names) or None


def event_family(event: dict) -> str:
    fam = galaxy_family(event.get("Tag"))
    if not fam:
        clusters = [c.get("value") for g in event.get("Galaxy") or []
                    for c in g.get("GalaxyCluster") or [] if c.get("value")]
        fam = " / ".join(dict.fromkeys(clusters)) or None
    return fam or str(event.get("info") or "").strip() or "unknown"


def add_attribute(b: Builder, a: dict, family: str, all_attrs: bool) -> None:
    if a.get("deleted"):
        return
    if not all_attrs and not a.get("to_ids"):
        return
    family = galaxy_family(a.get("Tag")) or family
    t, v = str(a.get("type", "")), str(a.get("value", "")).strip()
    relation = str(a.get("object_relation") or "")
    if relation and a.get("_object") == "android-app":
        if relation == "appid":
            b.add("package", v, family)
        elif relation == "certificate":
            cert = v.replace(":", "")
            kind = {40: "cert_sha1", 64: "cert_sha256"}.get(len(cert))
            if kind:
                b.add(kind, cert, family)
            else:
                b.reject("android-app certificate: not SHA-1 or SHA-256", v, family)
        elif relation == "domain":
            b.add("domain", v, family)
        elif relation == "sha256":
            b.add("apk_sha256", v, family)
        return
    if t in ("domain", "hostname"):
        b.add("domain", v, family)
    elif t == "domain|ip":
        dom, _, ip = v.partition("|")
        b.add("domain", dom, family)
        if ip:
            b.add("ip", ip, family)
    elif t in IP_TYPES:
        b.add("ip", v.split("|")[0], family)
    elif t == "url":
        b.add_url(v, family)
    elif t == "sha256":
        b.add("apk_sha256", v, family)
    elif t == "filename|sha256":
        b.add("apk_sha256", v.rpartition("|")[2], family)
    elif t == "x509-fingerprint-sha1":
        b.add("cert_sha1", v, family)
    elif t == "x509-fingerprint-sha256":
        b.add("cert_sha256", v, family)
    else:
        b.reject(f"type not used: {t}", v, family)


def add_event(b: Builder, event: dict, all_attrs: bool) -> None:
    family = event_family(event)
    for a in event.get("Attribute") or []:
        add_attribute(b, a, family, all_attrs)
    for obj in event.get("Object") or []:
        if obj.get("deleted"):
            continue
        for a in obj.get("Attribute") or []:
            add_attribute(b, {**a, "_object": obj.get("name")}, family, all_attrs)


def add_document(b: Builder, doc, all_attrs: bool) -> None:
    """One parsed JSON document: an event, a list of events, or a restSearch result."""
    if isinstance(doc, list):
        for item in doc:
            add_document(b, item, all_attrs)
        return
    if not isinstance(doc, dict):
        return
    if "Event" in doc:
        add_event(b, doc["Event"], all_attrs)
    elif "response" in doc:
        resp = doc["response"]
        if isinstance(resp, dict) and "Attribute" in resp:
            # restSearch on attributes: each attribute carries its event (info, tags).
            for a in resp["Attribute"] or []:
                ev = a.get("Event") or {}
                family = galaxy_family(ev.get("Tag")) or str(ev.get("info") or "").strip() or "unknown"
                add_attribute(b, a, family, all_attrs)
        else:
            add_document(b, resp, all_attrs)


def read_paths(paths: list[pathlib.Path]) -> list:
    docs = []
    for p in paths:
        files = sorted(f for f in p.glob("*.json") if f.name != "manifest.json") if p.is_dir() else [p]
        for f in files:
            docs.append(json.loads(f.read_text(encoding="utf-8")))
    return docs


def convert(docs: list, all_attrs: bool = False) -> Builder:
    b = Builder()
    for d in docs:
        add_document(b, d, all_attrs)
    return b


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("sources", nargs="+", type=pathlib.Path,
                    help="MISP event JSON, restSearch JSON, or a MISP feed directory")
    ap.add_argument("-o", "--out", required=True, type=pathlib.Path, help="IOC pack to write")
    ap.add_argument("--feeds-dir", type=pathlib.Path,
                    help="also write one file per list here, one value per line (for the SIEM)")
    ap.add_argument("--all", action="store_true", help="also use attributes without to_ids")
    ap.add_argument("--name", help="source name for the attribution (default: the first file name)")
    ap.add_argument("--url", help="source URL for the attribution")
    ap.add_argument("--license", default="unspecified", help="licence of the source data")
    args = ap.parse_args()

    b = convert(read_paths(args.sources), args.all)
    lists = b.lists()
    name = args.name or args.sources[0].name
    attribution = [{"name": name, "license": args.license}]
    if args.url:
        attribution[0]["url"] = args.url
    repo = pathlib.Path(__file__).resolve().parent.parent
    write_pack(args.out, make_pack(lists, attribution, repo))
    if args.feeds_dir:
        write_feeds(args.feeds_dir, lists)
    print_report(f"{name}: {b.count()} IOCs", lists, b.rejected)
    return 0


if __name__ == "__main__":
    sys.exit(main())
