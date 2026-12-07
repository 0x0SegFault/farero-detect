#!/usr/bin/env python3
# SPDX-License-Identifier: EUPL-1.2
"""Export the on-device rule subset and the IOC pack for farero-collector.

farero-detect is the single source of truth for detection logic. The phone runs only
simple rules, event_count correlations and temporal_ordered sequences (contract v0.2,
docs/contract-v0.2.md). This
script converts those Sigma rules into the compact JSON that the collector's SigmaMatcher
reads (farero-rules.json), and checks and copies the IOC pack (farero-iocs.json). It stops
with an error on anything the phone cannot run, so a rule can never be dropped or changed
in silence.

    python3 scripts/export_device_rules.py > farero-rules.json
    python3 scripts/export_device_rules.py --collector ../farero-collector
    python3 scripts/export_device_rules.py --check ../farero-collector/app/src/main/assets/farero-rules.json \\
        --check-iocs ../farero-collector/app/src/main/assets/farero-iocs.json
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import subprocess
import sys

import yaml

from iocpack import ALL_LISTS, CHECKS

# Sigma rule id -> on-device rule id. Only these rules run on the phone.
DEVICE_RULES = {
    "7b1e9c2a-0f4d-4a3b-9e21-1a2b3c4d5e6f": "farero_cert_authority_installed",
    "c3d4e5f6-0718-4293-a4b5-c6d7e8f90123": "farero_verified_boot_not_green",
    "d4e5f607-1829-43a4-b5c6-d7e8f9012345": "farero_unknown_sources_restriction_removed",
    "b2c3d4e5-f607-4182-93a4-b5c6d7e8f901": "farero_keyguard_bruteforce",
    "9f3a7b1c-2d8e-4c5f-a1b2-c3d4e5f60718": "farero_pkg_install_stalkerware",
    "2c8f0a1b-3d4e-4f5a-8b6c-7d8e9f0a1b2c": "farero_process_known_bad_apk",
    "a27819dd-1dfb-41b4-b33a-9a136ab0de9f": "farero_dns_stalkerware_domain",
    "b0cbac7c-c526-42ae-8e4a-01f34ecc7c28": "farero_connect_stalkerware_ip",
    "b9cb6d08-e46c-4c52-a481-d6ede3732869": "farero_app_stalkerware_package",
    "b9ab436c-2f1f-4e96-b79f-48a726b87c93": "farero_app_stalkerware_cert",
    "5a1ada3e-f0d2-47aa-8c0b-a8cd9b9ab616": "farero_app_hidden_accessibility",
    "c8852c81-87d3-4316-868c-625f050e59e0": "farero_app_sideloaded_admin",
    "d9b9a3f7-40e6-4c50-bb3e-9fcb654b9563": "farero_posture_adb_enabled",
    "d8162d3d-41e1-47c5-848e-7033ada3d8d3": "farero_input_usb_keyboard",
    "e7fd41ab-dec3-479f-9972-d2717740b9af": "farero_input_bluetooth_keyboard",
    "08ca073e-2b6a-4660-bdc5-b703cc78098b": "farero_bluetooth_connect_burst",
    "67ed2198-7b4b-407b-94ee-e8dd8f87a42e": "farero_posture_exploited_fix_missing",
    "86964cc4-abc2-47e8-a2c7-073fc0a767c6": "farero_crash_memory_missing_fix",
    "9cbabd49-b21a-4de4-b93b-18b0e1de72d6": "farero_crash_memory_attack_surface",
    "978c22fc-bfdc-412b-b138-4b0d18aed42c": "farero_crash_mte_fault",
    "e907dbf0-0d9a-4e9c-afa1-167491d0edb9": "farero_crash_memory_system",
    "e6024600-3b27-47b5-969b-d01363d67945": "farero_crash_burst",
    "6d757f98-75ba-44dc-aa1c-bccddfb54974": "farero_app_adb_installed_accessibility",
    "5da9871c-bedb-4c72-bf8b-0cf910fc45bd": "farero_app_adb_installed_notification",
    "e93255ff-b616-4f0f-b5cc-ab228658b765": "farero_removed_stalkerware",
    "72217919-30e3-4a34-9f25-f032ae0a58ea": "farero_removed_feed_package",
    "61994da5-848c-4df1-800d-9cb2a72a4420": "farero_posture_boot_not_green",
    "2f4edd69-55b7-43c4-93c0-fb223d839372": "farero_app_root_manager",
    "727d4d0a-23ac-4c21-a448-d130135485f5": "farero_app_sideloaded_install_apps",
    "0fb02e0b-200e-4988-9656-f8e5e7f4059a": "farero_app_sideloaded_call_receiver",
    "76f1c902-d596-4330-984d-212d9f16f84c": "farero_app_sideloaded_sms_receiver",
    "0fd526bc-69ac-4395-8014-a1d2f24aa1d0": "farero_posture_patch_outdated",
    "2ca886b5-ee34-4d23-96d1-d8c84bb0175e": "farero_posture_user_ca",
    "a5f60c0a-a9e0-4eaa-b1ad-c50fe52c8fcb": "farero_posture_proxy_set",
    "33f93b32-3e86-4336-b93c-cb42d53bc171": "farero_posture_other_device_owner",
    "cfad46d9-4256-4637-83a3-7412d17e5a09": "farero_crash_tombstone_system",
    # Generic rules on the user's threat-intel feed lists (farero_feed_*).
    "2f0e8546-311d-42a8-a540-dbe765d7c048": "farero_dns_feed_domain",
    "55be0c54-6132-43f4-87c3-13fdd6f96940": "farero_connect_feed_ip",
    "05d8a837-0d19-486e-829c-f0b5ead8b574": "farero_dns_feed_resolved_ip",
    "5bb8fab0-8781-4e53-b65f-fa7e422163a3": "farero_app_feed_package",
    "c1fffeaf-fda9-44a8-96d9-c05faf51a8a1": "farero_app_feed_cert_sha1",
    "9497eea4-e6a8-449f-aa7d-14696a36f877": "farero_app_feed_cert_sha256",
    "e8ac5c5a-ca8e-4fe8-b59d-3069d210c87b": "farero_process_feed_apk",
    # Exploit traces that one event or a count can show (the sequence rules are in the app).
    "ed747798-6233-46c4-9555-6c1c86bb5a73": "farero_app_installed_by_browser",
    "ae9923eb-17bf-41c8-a854-eb77832b6d0d": "farero_restart_burst",
    "2d75ea4d-9147-4e60-8dea-c07c58ea80af": "farero_key_integrity_violation",
    "56185a4a-d132-43b8-aff8-1e7ce85423fe": "farero_crypto_self_test_failed",
    "85341a07-db0e-4917-8d13-032fdbe11776": "farero_logging_stopped",
    # From a bug report or an AndroidQF archive (parsers/).
    "4f6c2a1e-8b3d-4e7a-9c5f-1d2e3f4a5b6c": "farero_appop_sideloaded_mic_camera",
    "7a9e3c5b-2d4f-4b6a-8e1c-3f5a7b9d1e2f": "farero_appop_background_mic_camera",
    "9c1e5a7b-3f2d-4c8e-a6b4-5d7f9e1a3c5b": "farero_crash_system_server",
    "4b2d6f8a-1c3e-4a5b-9d7f-2e4a6c8b0d1f": "farero_app_known_bad_apk",
    "8e0a2c4f-6b1d-4f3e-a5c7-9b1d3f5e7a9c": "farero_app_feed_apk",
    "7c086a97-55f1-41eb-a525-79ed09eb1184": "farero_appop_sideloaded_sms",
    # Banking, NFC relay, fake VPN, SMS role, faked installer, impersonation (2026-12-07).
    "16daf0f5-d2e7-4b99-8ba1-291ca07dbf5c": "farero_app_sideloaded_overlay_accessibility",
    "1d2eaac6-b975-4b60-8db3-4a625aff0087": "farero_app_sideloaded_hce",
    "37bac181-bf22-4b05-8477-2fed0f9e2ab6": "farero_app_sideloaded_vpn",
    "44c46e00-fa95-4115-b50b-ebccdee18377": "farero_app_sideloaded_default_sms",
    "34c3d845-c7d1-465f-88e5-b21c3cde3c8b": "farero_app_installer_spoofed",
    "1425ea8c-ff60-42a7-aaac-4a1c0954b659": "farero_app_impersonation",
    # USB devices from the system log and kernel logs of a bug report (Amnesty, Cellebrite).
    "859ac00b-2b00-47ac-9f80-9980ef9a1f83": "farero_usb_emulated_version",
    "5bd8f819-692b-4656-a6b7-b89e06852914": "farero_usb_exploit_chain_device",
    "8163f85b-2f6e-4a4f-bf8d-4ff26cb02683": "farero_usb_device_connected",
    "d69b5244-0a9c-4678-a4c6-7ae82f0bfca4": "farero_bluetooth_bonded_keyboard",
    # Tamper checks (the collector makes these events).
    "78c00e95-0781-4d76-b356-ba7770fcaa90": "farero_security_log_gap",
    # Links in the SMS of an Android backup (checked in the app's Hunt).
    "acc97724-6e14-49f2-93aa-d51fe3d0a82e": "farero_sms_link_bad_domain",
    "d7f61177-d6d7-47b0-b84a-f63729a0077d": "farero_sms_link_feed_domain",
    # Sequences: one step, then the next, on one device or app, in a time span.
    "23d496d9-8e9e-4a0f-acc0-5293fc900df7": "farero_seq_unknown_sources_then_install",
    "bc07cad3-3881-41d1-9eba-5e82634b1689": "farero_seq_new_app_gets_accessibility",
    "d2adf16b-a606-4394-a674-72265e3c8058": "farero_seq_new_app_gets_device_admin",
}
FORMAT_VERSION = "0.2.0"
UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}

# Logsource (one key besides product: android) -> event tag the logsource implies.
# None = the rule must set `tag` itself (security_log has many tags).
LOGSOURCE_TAGS = {
    ("service", "security_log"): None,
    ("category", "dns_query"): "DNS_QUERY",
    ("category", "network_connection"): "NETWORK_CONNECT",
    ("service", "app_inventory"): "APP_INVENTORY",
    ("service", "net_stats"): "APP_DATA_USAGE",
    ("service", "posture"): "DEVICE_POSTURE",
    ("service", "app_ops"): "APP_OP_USED",
    ("service", "crash_log"): "SYSTEM_CRASH",
    ("service", "app_removed"): "APP_REMOVED",
    ("service", "input_devices"): "INPUT_DEVICE",
    ("service", "usb_devices"): "USB_DEVICE",
    ("service", "bluetooth_devices"): "BLUETOOTH_DEVICE",
    ("service", "sms_backup"): "SMS_LINK",
}
# An IOC match on these fields also matches subdomains of a list entry.
DOMAIN_FIELDS = {"dns_query", "link_domain"}
STRING_MODIFIERS = ("endswith", "startswith", "contains")
# Key order in a rule; the collector does not care, but a stable order gives clean diffs.
RULE_KEYS = ("id", "level", "tag", "equals", "in", "not", "not_in", "ioc", "true", "false", "null",
             "endswith", "startswith", "contains", "correlation")

# IOC pack (contract v0.2): every list the bundled pack must hold, and a check per type.
IOC_LISTS = ALL_LISTS
IOC_CHECKS = CHECKS


class Unsupported(Exception):
    pass


def load_rules(rules_dir: pathlib.Path) -> list:
    docs = []
    for path in sorted(rules_dir.glob("*.yml")):
        for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")):
            if doc:
                doc["_file"] = path.name
                docs.append(doc)
    return docs


def _strings(value, where: str, field: str) -> list:
    values = value if isinstance(value, list) else [value]
    if not values or not all(isinstance(v, (str, int)) and not isinstance(v, bool) for v in values):
        raise Unsupported(f"{where}: '{field}' needs a string or a list of strings")
    return [str(v) for v in values]


def selection(block, where: str) -> dict:
    """A Sigma selection map -> the device keys (equals, in, ioc, true, false, null, ...)."""
    if not isinstance(block, dict):
        raise Unsupported(f"{where}: only a field map can run on the phone")
    out: dict = {}
    for key, value in block.items():
        field, *mods = key.split("|")
        if not mods:
            if value is None:
                out.setdefault("null", []).append(field)
            elif isinstance(value, bool):
                out.setdefault("true" if value else "false", []).append(field)
            elif isinstance(value, list):
                out.setdefault("in", {})[field] = _strings(value, where, field)
            elif isinstance(value, (str, int)):
                out.setdefault("equals", {})[field] = str(value)
            else:
                raise Unsupported(f"{where}: value of '{field}' cannot run on the phone")
        elif mods == ["expand"]:
            m = re.fullmatch(r"%([a-z0-9_]+)%", value) if isinstance(value, str) else None
            if not m:
                raise Unsupported(f"{where}: '{key}' must be one placeholder like '%list_name%'")
            match = "domain" if field in DOMAIN_FIELDS else "exact"
            out.setdefault("ioc", {})[field] = {"list": m.group(1), "match": match}
        elif len(mods) == 1 and mods[0] in STRING_MODIFIERS:
            out.setdefault(mods[0], {})[field] = _strings(value, where, field)
        else:
            raise Unsupported(f"{where}: modifier in '{key}' cannot run on the phone")
    return out


def logsource_tag(doc: dict, where: str):
    ls = dict(doc.get("logsource", {}))
    if ls.pop("product", None) != "android" or len(ls) != 1:
        raise Unsupported(f"{where}: the phone needs product android and one service or category")
    key = next(iter(ls.items()))
    if key not in LOGSOURCE_TAGS:
        raise Unsupported(f"{where}: logsource {key[0]}: {key[1]} cannot run on the phone")
    return LOGSOURCE_TAGS[key]


def simple_rule(doc: dict, device_id: str) -> dict:
    where = f"{doc['_file']} ({doc.get('title')})"
    implied_tag = logsource_tag(doc, where)
    det = doc["detection"]
    cond = det["condition"].strip()
    m = re.fullmatch(r"(\w+)(?:\s+and\s+not\s+(\w+))?", cond)
    if not m:
        raise Unsupported(f"{where}: condition '{cond}' cannot run on the phone")
    parts = selection(det[m.group(1)], where)
    if "tag" in parts.get("in", {}):
        raise Unsupported(f"{where}: a list of tags cannot run on the phone")
    tag = parts.get("equals", {}).pop("tag", None)
    if not parts.get("equals", True):
        del parts["equals"]
    if implied_tag and tag and tag != implied_tag:
        raise Unsupported(f"{where}: tag {tag} does not fit the logsource ({implied_tag})")
    tag = tag or implied_tag
    if not tag:
        raise Unsupported(f"{where}: a security_log rule must set 'tag'")

    rule = {"id": device_id, "level": doc.get("level", "medium"), "tag": tag, **parts}
    if m.group(2):
        not_parts = selection(det[m.group(2)], where)
        # A filter with one field: "not equal" or "not in the list". With more fields, Sigma
        # means "not (all of them)", which the phone does not do.
        if set(not_parts) == {"equals"} and len(not_parts["equals"]) == 1:
            rule["not"] = not_parts["equals"]
        elif set(not_parts) == {"in"} and len(not_parts["in"]) == 1:
            rule["not_in"] = not_parts["in"]
        else:
            raise Unsupported(f"{where}: a 'not' filter can only hold one plain field value or list")
    return {k: rule[k] for k in RULE_KEYS if k in rule}


def correlation_rule(doc: dict, device_id: str, by_ref: dict) -> dict:
    where = f"{doc['_file']} ({doc.get('title')})"
    corr = doc["correlation"]
    if corr.get("type") == "temporal_ordered":
        return sequence_rule(doc, device_id, by_ref)
    if corr.get("type") != "event_count":
        raise Unsupported(f"{where}: only event_count and temporal_ordered correlations run on the phone")
    refs = corr.get("rules", [])
    group_by = corr.get("group-by", [])
    if len(refs) != 1 or len(group_by) != 1:
        raise Unsupported(f"{where}: one base rule and one group-by field only")
    base = by_ref.get(refs[0])
    if base is None:
        raise Unsupported(f"{where}: base rule '{refs[0]}' not found")
    m = re.fullmatch(r"(\d+)([smhd])", str(corr.get("timespan", "")))
    cond = corr.get("condition", {})
    if not m or set(cond) != {"gte"}:
        raise Unsupported(f"{where}: timespan like '5m' and a 'gte' condition only")

    rule = simple_rule(base, device_id)
    rule["level"] = doc.get("level", rule["level"])  # the correlation's level wins
    rule["correlation"] = {
        "type": "event_count",
        "group_by": group_by[0],
        "timespan_seconds": int(m.group(1)) * UNITS[m.group(2)],
        "gte": int(cond["gte"]),
    }
    return rule


def sequence_rule(doc: dict, device_id: str, by_ref: dict) -> dict:
    """temporal_ordered: the base rules match in this order, on one group, inside the timespan.
    The rule's own selection is the last step's (its tag says which events end a sequence)."""
    where = f"{doc['_file']} ({doc.get('title')})"
    corr = doc["correlation"]
    refs = corr.get("rules", [])
    group_by = corr.get("group-by", [])
    if len(refs) < 2 or len(group_by) != 1:
        raise Unsupported(f"{where}: two or more base rules and one group-by field only")
    m = re.fullmatch(r"(\d+)([smhd])", str(corr.get("timespan", "")))
    if not m or "condition" in corr:
        raise Unsupported(f"{where}: a timespan like '30m' and no condition")
    steps = []
    for ref in refs:
        base = by_ref.get(ref)
        if base is None:
            raise Unsupported(f"{where}: base rule '{ref}' not found")
        if "correlation" in base:
            raise Unsupported(f"{where}: base rule '{ref}' is itself a correlation")
        step = simple_rule(base, f"{device_id}.step{len(steps) + 1}")
        steps.append({k: v for k, v in step.items() if k != "level"})
    rule = {**steps[-1], "id": device_id, "level": doc.get("level", "medium")}
    rule["correlation"] = {
        "type": "temporal_ordered",
        "group_by": group_by[0],
        "timespan_seconds": int(m.group(1)) * UNITS[m.group(2)],
        "steps": steps,
    }
    return {k: rule[k] for k in RULE_KEYS if k in rule}


DOC_PARTS = {"What:": "what", "Why it matters:": "why", "Check:": "check"}


def rule_doc(doc: dict) -> dict:
    """The text an analyst reads on the phone: summary, what, why, the owner's check, the
    false positives, the investigation steps, the fields to pivot on and the references."""
    out, summary = {}, []
    for line in str(doc.get("description", "")).strip().splitlines():
        for head, key in DOC_PARTS.items():
            if line.startswith(head):
                text = line[len(head):].strip()
                out[key] = text[:1].upper() + text[1:]
                break
        else:
            if not out and line.strip():
                summary.append(line.strip())
    out = {"title": doc["title"], "sigma_id": doc["id"], "file": doc["_file"],
           "summary": " ".join(summary), **out}
    for key, src in (("falsepositives", "falsepositives"), ("investigation", "investigation"),
                     ("fields", "fields"), ("references", "references")):
        if doc.get(src):
            if not all(isinstance(x, str) for x in doc[src]):
                raise Unsupported(f"{doc['_file']}: every item of '{src}' must be text (quote items with ': ')")
            out[key] = list(doc[src])
    attack = [t for t in doc.get("tags", []) if t.startswith("attack.")]
    if attack:
        out["attack"] = attack
    return {k: v for k, v in out.items() if v}


def source_ref(repo: pathlib.Path) -> str:
    try:
        sha = subprocess.run(["git", "-C", str(repo), "rev-parse", "--short", "HEAD"],
                             capture_output=True, text=True, check=True).stdout.strip()
        return f"farero-detect@{sha}"
    except (OSError, subprocess.CalledProcessError):
        return "farero-detect@unknown"


def export(repo: pathlib.Path, ioc_lists: set | None = None) -> dict:
    docs = load_rules(repo / "sigma" / "rules")
    by_ref = {}
    for d in docs:
        for key in ("id", "name"):
            if d.get(key):
                by_ref[d[key]] = d
    rules, seen = [], set()
    for d in docs:
        device_id = DEVICE_RULES.get(d.get("id"))
        if not device_id:
            continue
        seen.add(d["id"])
        rule = correlation_rule(d, device_id, by_ref) if "correlation" in d else simple_rule(d, device_id)
        rule["doc"] = rule_doc(d)
        rules.append(rule)
    missing = set(DEVICE_RULES) - seen
    if missing:
        raise Unsupported(f"device rules not found in sigma/rules: {sorted(missing)}")
    if ioc_lists is not None:
        for r in rules:
            for field, ref in r.get("ioc", {}).items():
                if ref["list"] not in ioc_lists:
                    raise Unsupported(f"{r['id']}: IOC list '{ref['list']}' is not in the IOC pack")
    rules.sort(key=lambda r: list(DEVICE_RULES.values()).index(r["id"]))
    return {"version": FORMAT_VERSION, "source_ref": source_ref(repo), "rules": rules}


def check_ioc_pack(pack: dict, feeds_dir: pathlib.Path | None = None, required=None) -> None:
    """Fail unless the pack has the contract format and holds the required lists (default:
    every contract list, as the bundled pack must). With feeds_dir, the feed files must hold
    the same values as the pack (the SIEM and the phone must match the same IOCs)."""
    required = IOC_LISTS if required is None else required
    if set(pack) != {"version", "source_ref", "lists", "attribution"}:
        raise Unsupported(f"IOC pack: keys must be version, source_ref, lists, attribution, not {sorted(pack)}")
    if not isinstance(pack["version"], str) or not re.fullmatch(r"\d+\.\d+\.\d+", pack["version"]):
        raise Unsupported("IOC pack: version must look like 0.2.0")
    lists = pack["lists"]
    if not isinstance(lists, dict):
        raise Unsupported("IOC pack: lists must be a map")
    for name, want in IOC_LISTS.items():
        lst = lists.get(name)
        if lst is None and name not in required:
            continue
        if not isinstance(lst, dict) or lst.get("type") != want or not isinstance(lst.get("entries"), dict):
            raise Unsupported(f"IOC pack: list {name} must have type {want} and an entries map")
    for name, lst in lists.items():
        test = IOC_CHECKS.get(lst.get("type"))
        if test is None:
            raise Unsupported(f"IOC pack: list {name} has an unknown type {lst.get('type')!r}")
        bad = [v for v, fam in lst["entries"].items() if not test(v) or not isinstance(fam, str) or not fam]
        if bad:
            raise Unsupported(f"IOC pack: list {name} has bad entries, e.g. {bad[:3]}")
        if feeds_dir is not None and (feeds_dir / name).exists():
            feed = [x for x in (feeds_dir / name).read_text(encoding="utf-8").splitlines() if x]
            if sorted(feed) != sorted(lst["entries"]):
                raise Unsupported(f"feeds/{name} does not match the IOC pack. Run scripts/import_echap.py.")
    attr = pack["attribution"]
    if not isinstance(attr, list) or not attr or not all(
            isinstance(a, dict) and a.get("name") and a.get("license") for a in attr):
        raise Unsupported("IOC pack: attribution needs a name and a license for each source")


def export_iocs(repo: pathlib.Path) -> dict:
    pack = json.loads((repo / "iocs" / "farero-iocs.json").read_text(encoding="utf-8"))
    check_ioc_pack(pack, repo / "feeds")
    pack["source_ref"] = source_ref(repo)
    return pack


def export_parsers(repo: pathlib.Path) -> dict:
    """The parsers in parsers/ as one JSON document for the phone (farero-parsers.json)."""
    sys.path.insert(0, str(repo / "scripts"))
    import hunt  # noqa: PLC0415

    return {"version": FORMAT_VERSION, "source_ref": source_ref(repo),
            "parsers": hunt.load_parsers(repo / "parsers")}


def _same(have_path: str, want: dict) -> bool:
    have = json.loads(pathlib.Path(have_path).read_text(encoding="utf-8"))
    a, b = dict(have), dict(want)
    a.pop("source_ref", None)
    b.pop("source_ref", None)
    return a == b


def _write(path: pathlib.Path, data: dict, compact: bool = False) -> None:
    text = (json.dumps(data, separators=(",", ":"), ensure_ascii=False) if compact
            else json.dumps(data, indent=2, ensure_ascii=False))
    path.write_text(text + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--rules-out", metavar="FILE", help="write farero-rules.json here (default: stdout)")
    ap.add_argument("--iocs-out", metavar="FILE", help="write farero-iocs.json here")
    ap.add_argument("--parsers-out", metavar="FILE", help="write farero-parsers.json here")
    ap.add_argument("--collector", metavar="DIR",
                    help="farero-collector checkout: write the files to its app/src/main/assets/ (rules, IOCs, parsers, MVT indicators, feed presets, attestation roots)")
    ap.add_argument("--check", metavar="FILE",
                    help="compare with an existing farero-rules.json (source_ref is ignored); exit 1 on drift")
    ap.add_argument("--check-iocs", metavar="FILE",
                    help="compare with an existing farero-iocs.json (source_ref is ignored); exit 1 on drift")
    ap.add_argument("--check-parsers", metavar="FILE",
                    help="compare with an existing farero-parsers.json (source_ref is ignored); exit 1 on drift")
    args = ap.parse_args()
    repo = pathlib.Path(__file__).resolve().parent.parent
    try:
        iocs = export_iocs(repo)
        out = export(repo, set(iocs["lists"]))
        parsers = export_parsers(repo)
    except Unsupported as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    if args.check or args.check_iocs or args.check_parsers:
        drift = False
        for path, data, what in ((args.check, out, "Sigma rules"), (args.check_iocs, iocs, "IOC pack"),
                                 (args.check_parsers, parsers, "parsers")):
            if not path:
                continue
            if _same(path, data):
                if "rules" in data:
                    n = f"{len(data['rules'])} device rules"
                elif "parsers" in data:
                    n = f"{len(data['parsers'])} parsers"
                else:
                    n = f"{sum(len(x['entries']) for x in data['lists'].values())} IOCs"
                print(f"ok: {path} matches the {what} ({n})")
            else:
                print(f"DRIFT: {path} does not match the {what}. Re-export it.", file=sys.stderr)
                drift = True
        return 1 if drift else 0

    rules_out, iocs_out, parsers_out = args.rules_out, args.iocs_out, args.parsers_out
    if args.collector:
        assets = pathlib.Path(args.collector) / "app" / "src" / "main" / "assets"
        rules_out = rules_out or str(assets / "farero-rules.json")
        iocs_out = iocs_out or str(assets / "farero-iocs.json")
        parsers_out = parsers_out or str(assets / "farero-parsers.json")
        # The MVT indicators ship as a second built-in pack (MIT, see NOTICE).
        mvt = json.loads((pathlib.Path(__file__).resolve().parent.parent / "iocs" / "mvt-indicators.json").read_text(encoding="utf-8"))
        _write(assets / "farero-mvt.json", mvt, compact=True)
        # Feed presets: files Farero does not ship; the phone downloads them when the user adds one.
        import yaml as _yaml
        presets = _yaml.safe_load((pathlib.Path(__file__).resolve().parent.parent / "iocs" / "presets.yml").read_text(encoding="utf-8"))
        _write(assets / "farero-feed-presets.json", presets, compact=False)
        vulns = json.loads((pathlib.Path(__file__).resolve().parent.parent / "iocs" / "android-vulns.json").read_text(encoding="utf-8"))
        _write(assets / "farero-vulns.json", vulns, compact=True)
        # Google key attestation roots: the phone checks its own chain against them.
        roots = json.loads((pathlib.Path(__file__).resolve().parent.parent / "attestation" / "google-roots.json").read_text(encoding="utf-8"))
        _write(assets / "farero-attestation-roots.json", roots, compact=False)
    if parsers_out:
        _write(pathlib.Path(parsers_out), parsers)
    if rules_out:
        _write(pathlib.Path(rules_out), out)
    else:
        print(json.dumps(out, indent=2, ensure_ascii=False))
    if iocs_out:
        # Compact: the pack ships inside the APK.
        _write(pathlib.Path(iocs_out), iocs, compact=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
