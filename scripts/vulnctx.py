# SPDX-License-Identifier: EUPL-1.2
"""Vulnerability context: which exploited Android bugs (iocs/android-vulns.json) a phone is
not patched for, and whether a crash is in a part of Android that has one of them.

Adds to DEVICE_POSTURE: exploited_fixes_missing (bool), exploited_fixes_missing_count,
exploited_fixes_missing_cves. Adds to SYSTEM_CRASH: crash_missing_fix (bool) and
crash_missing_cves. Same logic as VulnContext.kt in farero-collector.
"""
from __future__ import annotations

import re

MAX_CVES = 10


def fix_level(fixed: dict, release: str | None) -> str | None:
    """The patch level that fixes a bug on this Android release, or None if it does not apply."""
    if release and release in fixed:
        return fixed[release]
    if "" in fixed:
        return fixed[""]
    return None


def vendors_of(posture: dict) -> set[str]:
    """The chip vendors this phone is known to have (unknown: none)."""
    soc = (posture.get("soc_manufacturer") or "").lower()
    out = set()
    if soc in ("qualcomm", "qti"):
        out.add("qualcomm")
    if soc == "mediatek":
        out.add("mediatek")
    if (posture.get("gpu_driver") or "").lower() == "mali":
        out.add("arm-mali")
    maker = (posture.get("manufacturer") or "").lower()
    if maker == "google":
        out.add("google-pixel")
    if maker == "samsung":
        out.add("samsung")
    return out


def missing(vulns: dict, patch: str | None, release: str | None, vendors: set[str] | None = None) -> list[dict]:
    if not patch or not re.fullmatch(r"\d{4}-\d\d-\d\d", patch):
        return []
    vendors = vendors or set()
    return [v for v in vulns["vulns"]
            if (lvl := fix_level(v["fixed"], release)) and patch < lvl
            and (not v.get("vendor") or v["vendor"] in vendors)]


def areas_of(process: str | None, vulns: dict) -> set[str]:
    if not process:
        return set()
    out: set[str] = set()
    for needle, areas in vulns["process_areas"]:
        if needle in process:
            out.update(areas)
    return out


def enrich(events: list[dict], vulns: dict) -> None:
    posture = next((e for e in events if e.get("tag") == "DEVICE_POSTURE"), None)
    if not posture:
        return
    miss = missing(vulns, posture.get("security_patch"), posture.get("android_release"), vendors_of(posture))
    posture["exploited_fixes_missing"] = bool(miss)
    posture["exploited_fixes_missing_count"] = len(miss)
    if miss:
        posture["exploited_fixes_missing_cves"] = [v["cve"] for v in miss][-MAX_CVES:]
    for e in events:
        if e.get("tag") != "SYSTEM_CRASH":
            continue
        areas = areas_of(e.get("process_name"), vulns)
        hits = [v for v in miss if areas & set(v["areas"])]
        e["crash_missing_fix"] = bool(hits)
        if hits:
            e["crash_missing_cves"] = [v["cve"] for v in hits][-MAX_CVES:]
