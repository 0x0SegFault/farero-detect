# SPDX-License-Identifier: EUPL-1.2
"""Shared code for Farero IOC packs (contract v0.2, docs/contract-v0.2.md).

A pack maps each IOC value to the family name the user sees:

    {"version": "0.2.0", "source_ref": "farero-detect@<sha>",
     "lists": {"<list name>": {"type": "<type>", "entries": {"<value>": "<family>"}}},
     "attribution": [{"name": ..., "url": ..., "license": ..., "commit": ...}]}

Used by import_echap.py, import_stix.py, import_misp.py and export_device_rules.py.
Nothing here resolves or contacts an IOC.
"""
from __future__ import annotations

import ipaddress
import json
import pathlib
import re
import subprocess
from urllib.parse import urlsplit

PACK_VERSION = "0.2.0"

# Lists from Echap, filled in the bundled pack.
ECHAP_LISTS = {
    "farero_stalkerware_pkg": "package",
    "farero_stalkerware_cert_sha1": "cert_sha1",
    "farero_stalkerware_domain": "domain",
    "farero_stalkerware_ip": "ip",
    "farero_known_bad_apk": "apk_sha256",
}
# Lists for user threat-intel feeds, one per type. The phone fills them from feeds; they are
# empty in the bundled pack. import_stix.py and import_misp.py fill them in their own packs.
FEED_LISTS = {
    "farero_feed_domain": "domain",
    "farero_feed_ip": "ip",
    "farero_feed_package": "package",
    "farero_feed_cert_sha1": "cert_sha1",
    "farero_feed_cert_sha256": "cert_sha256",
    "farero_feed_apk_sha256": "apk_sha256",
}
ALL_LISTS = {**ECHAP_LISTS, **FEED_LISTS}
FEED_LIST_BY_TYPE = {t: name for name, t in FEED_LISTS.items()}

# The phone matches a domain entry and all its subdomains. An entry for a shared
# platform would flag every site on it, so these are never accepted as entries.
# A full host name on the platform (e.g. x-1234.firebaseio.com) is fine.
SHARED_PLATFORMS = {
    "amazonaws.com", "appspot.com", "azurewebsites.net", "blogspot.com", "cloudfront.net",
    "digitaloceanspaces.com", "dropbox.com", "firebaseapp.com", "firebaseio.com",
    "github.com", "github.io", "githubusercontent.com", "google.com", "googleapis.com",
    "herokuapp.com", "pages.dev", "web.app", "wordpress.com",
}

# Shared CDN addresses serve many unrelated sites. A connection to one says nothing about
# the threat, so these addresses are never accepted. Cloudflare publishes its ranges at
# https://www.cloudflare.com/ips/.
SHARED_CDN_NETWORKS = [ipaddress.ip_network(n) for n in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
    "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
)]

PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$")
CERT_SHA1_RE = re.compile(r"^[0-9A-F]{40}$")
CERT_SHA256_RE = re.compile(r"^[0-9A-F]{64}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
DOMAIN_RE = re.compile(
    r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+(xn--[a-z0-9-]{1,59}|[a-z]{2,63})$")


def ip_text(value) -> str | None:
    """The IP address as text, or None if the value is not an IP address."""
    try:
        return str(ipaddress.ip_address(str(value).strip().strip("[]")))
    except ValueError:
        return None


def is_ip_text(value: str) -> bool:
    return ip_text(value) == value


def is_public(addr) -> bool:
    """A private, loopback or reserved address would match normal traffic on many phones."""
    return addr.is_global


def is_shared_cdn(addr) -> bool:
    return any(addr in net for net in SHARED_CDN_NETWORKS if net.version == addr.version)


def norm_domain(value) -> str:
    v = str(value).strip().lower()
    if v.startswith("*."):
        v = v[2:]
    return v.rstrip(".")


def host_of(url: str) -> str | None:
    """Host of a URL ("http://a.example/x" -> "a.example"). Also takes a URL without a scheme."""
    u = str(url).strip()
    if "://" not in u:
        u = "http://" + u
    try:
        return urlsplit(u).hostname
    except ValueError:
        return None


# Value check per IOC type, on normalised values.
CHECKS = {
    "package": lambda v: bool(PACKAGE_RE.match(v)),
    "cert_sha1": lambda v: bool(CERT_SHA1_RE.match(v)),
    "cert_sha256": lambda v: bool(CERT_SHA256_RE.match(v)),
    "domain": lambda v: bool(DOMAIN_RE.match(v)),
    "ip": is_ip_text,
    "apk_sha256": lambda v: bool(SHA256_RE.match(v)),
}


def normalise(ioc_type: str, value) -> str:
    v = str(value).strip()
    if ioc_type == "domain":
        return norm_domain(v)
    if ioc_type in ("cert_sha1", "cert_sha256"):
        return v.replace(":", "").upper()
    if ioc_type == "apk_sha256":
        return v.lower()
    if ioc_type == "ip":
        return ip_text(v) or v
    return v


class Builder:
    """Collects IOC values per type for the farero_feed_* lists. Keeps what it skips."""

    def __init__(self) -> None:
        self.values: dict[str, dict[str, set[str]]] = {t: {} for t in FEED_LIST_BY_TYPE}
        self.rejected: list[tuple[str, str, str]] = []

    def reject(self, why: str, value, family: str) -> None:
        self.rejected.append((why, str(value), family))

    def add(self, ioc_type: str, value, family: str) -> bool:
        """Normalise and check one value. A domain that is an IP goes to the IP list."""
        family = (family or "").strip() or "unknown"
        v = normalise(ioc_type, value)
        if ioc_type == "domain" and ip_text(v):
            ioc_type, v = "ip", ip_text(v)
        if not CHECKS[ioc_type](v):
            self.reject(f"{ioc_type}: bad value", value, family)
            return False
        if ioc_type == "domain" and v in SHARED_PLATFORMS:
            self.reject("domain: shared platform", value, family)
            return False
        if ioc_type == "ip":
            addr = ipaddress.ip_address(v)
            if not is_public(addr):
                self.reject("ip: not a public address", value, family)
                return False
            if is_shared_cdn(addr):
                self.reject("ip: shared CDN address", value, family)
                return False
        self.values[ioc_type].setdefault(v, set()).add(family)
        return True

    def add_url(self, url, family: str) -> bool:
        host = host_of(url)
        if not host:
            self.reject("url: no host", url, family)
            return False
        return self.add("domain", host, family)

    def entries(self, ioc_type: str) -> dict[str, str]:
        # A value seen in more than one family keeps all names, e.g. "A / B".
        return {v: " / ".join(sorted(f)) for v, f in sorted(self.values[ioc_type].items())}

    def lists(self) -> dict:
        return {name: {"type": t, "entries": self.entries(t)} for name, t in FEED_LISTS.items()}

    def count(self) -> int:
        return sum(len(v) for v in self.values.values())


def head_ref(repo: pathlib.Path) -> str:
    try:
        sha = subprocess.run(["git", "-C", str(repo), "rev-parse", "--short", "HEAD"],
                             capture_output=True, text=True, check=True).stdout.strip()
        return f"farero-detect@{sha}"
    except (OSError, subprocess.CalledProcessError):
        return "farero-detect@unknown"


def make_pack(lists: dict, attribution: list, repo: pathlib.Path) -> dict:
    return {"version": PACK_VERSION, "source_ref": head_ref(repo), "lists": lists,
            "attribution": attribution}


def write_pack(path: pathlib.Path, pack: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(pack, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def write_feeds(feeds_dir: pathlib.Path, lists: dict) -> None:
    """One file per list, one value per line (the SIEM lookups / placeholders read these)."""
    feeds_dir.mkdir(parents=True, exist_ok=True)
    for name, lst in lists.items():
        (feeds_dir / name).write_text("".join(v + "\n" for v in lst["entries"]), encoding="utf-8")


def print_report(title: str, lists: dict, rejected: list) -> None:
    import sys
    print(title)
    for name, lst in lists.items():
        print(f"  {name:30} {len(lst['entries']):5}")
    if rejected:
        kinds: dict[str, int] = {}
        for why, _, _ in rejected:
            kinds[why] = kinds.get(why, 0) + 1
        print(f"skipped {len(rejected)} values:", file=sys.stderr)
        for why, n in sorted(kinds.items()):
            print(f"  {why}: {n}", file=sys.stderr)
