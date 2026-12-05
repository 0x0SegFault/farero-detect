#!/usr/bin/env python3
# SPDX-License-Identifier: EUPL-1.2
"""Export the on-device rule subset as farero-rules.json for farero-collector.

farero-detect is the single source of truth for detection logic. The phone runs only simple
rules (field equals, field in a list, one "not" filter) and event_count correlations. This
script converts those Sigma rules into the compact JSON that the collector's SigmaMatcher
reads. It stops with an error on anything the phone cannot run, so a rule can never be
dropped or changed in silence.

    python3 scripts/export_device_rules.py > ../farero-collector/app/src/main/assets/farero-rules.json
    python3 scripts/export_device_rules.py --check ../farero-collector/app/src/main/assets/farero-rules.json
"""
import argparse
import json
import pathlib
import re
import subprocess
import sys

import yaml

# Sigma rule id -> on-device rule id. Only these rules run on the phone.
DEVICE_RULES = {
    "7b1e9c2a-0f4d-4a3b-9e21-1a2b3c4d5e6f": "farero_cert_authority_installed",
    "c3d4e5f6-0718-4293-a4b5-c6d7e8f90123": "farero_verified_boot_not_green",
    "d4e5f607-1829-43a4-b5c6-d7e8f9012345": "farero_unknown_sources_restriction_removed",
    "b2c3d4e5-f607-4182-93a4-b5c6d7e8f901": "farero_keyguard_bruteforce",
}
FORMAT_VERSION = "0.1.0"
UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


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


def selection(block, where: str):
    """A Sigma selection map -> (equals, in). No modifiers: the phone matches plain values."""
    if not isinstance(block, dict):
        raise Unsupported(f"{where}: only a field map can run on the phone")
    equals, in_list = {}, {}
    for field, value in block.items():
        if "|" in field:
            raise Unsupported(f"{where}: modifier in '{field}' cannot run on the phone")
        if isinstance(value, list):
            in_list[field] = [str(v) for v in value]
        elif isinstance(value, bool):
            equals[field] = "true" if value else "false"
        elif isinstance(value, (str, int)):
            equals[field] = str(value)
        else:
            raise Unsupported(f"{where}: value of '{field}' cannot run on the phone")
    return equals, in_list


def simple_rule(doc: dict, device_id: str) -> dict:
    where = f"{doc['_file']} ({doc.get('title')})"
    ls = doc.get("logsource", {})
    if ls.get("product") != "android" or ls.get("service") != "security_log":
        raise Unsupported(f"{where}: the phone reads only product android, service security_log")
    det = doc["detection"]
    cond = det["condition"].strip()
    m = re.fullmatch(r"(\w+)(?:\s+and\s+not\s+(\w+))?", cond)
    if not m:
        raise Unsupported(f"{where}: condition '{cond}' cannot run on the phone")
    equals, in_list = selection(det[m.group(1)], where)
    tag = equals.pop("tag", None)
    if "tag" in in_list:
        raise Unsupported(f"{where}: a list of tags cannot run on the phone")

    rule = {"id": device_id, "level": doc.get("level", "medium")}
    if tag:
        rule["tag"] = tag
    if equals:
        rule["equals"] = equals
    if in_list:
        rule["in"] = in_list
    if m.group(2):
        not_equals, not_in = selection(det[m.group(2)], where)
        if not_in:
            raise Unsupported(f"{where}: a 'not' filter with a list cannot run on the phone")
        rule["not"] = not_equals
    return rule


def correlation_rule(doc: dict, device_id: str, by_ref: dict) -> dict:
    where = f"{doc['_file']} ({doc.get('title')})"
    corr = doc["correlation"]
    if corr.get("type") != "event_count":
        raise Unsupported(f"{where}: only event_count correlations run on the phone")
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


def source_ref(repo: pathlib.Path) -> str:
    try:
        sha = subprocess.run(["git", "-C", str(repo), "rev-parse", "--short", "HEAD"],
                             capture_output=True, text=True, check=True).stdout.strip()
        return f"farero-detect@{sha}"
    except (OSError, subprocess.CalledProcessError):
        return "farero-detect@unknown"


def export(repo: pathlib.Path) -> dict:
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
        rules.append(correlation_rule(d, device_id, by_ref) if "correlation" in d else simple_rule(d, device_id))
    missing = set(DEVICE_RULES) - seen
    if missing:
        raise Unsupported(f"device rules not found in sigma/rules: {sorted(missing)}")
    rules.sort(key=lambda r: list(DEVICE_RULES.values()).index(r["id"]))
    return {"version": FORMAT_VERSION, "source_ref": source_ref(repo), "rules": rules}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", metavar="FILE",
                    help="compare with an existing farero-rules.json (source_ref is ignored); exit 1 on drift")
    args = ap.parse_args()
    repo = pathlib.Path(__file__).resolve().parent.parent
    try:
        out = export(repo)
    except Unsupported as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if args.check:
        have = json.loads(pathlib.Path(args.check).read_text(encoding="utf-8"))
        a, b = dict(have), dict(out)
        a.pop("source_ref", None)
        b.pop("source_ref", None)
        if a != b:
            print(f"DRIFT: {args.check} does not match the Sigma rules. Re-export it.", file=sys.stderr)
            print(json.dumps(out, indent=2), file=sys.stderr)
            return 1
        print(f"ok: {args.check} matches the Sigma rules ({len(out['rules'])} device rules)")
        return 0
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
