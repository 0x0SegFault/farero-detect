# SPDX-License-Identifier: EUPL-1.2
"""Hunt in an Android bug report with the Farero parsers, Sigma rules and indicators.

This is the reference engine for the parsers in parsers/bugreport/ (see parsers/README.md).
It reads a bug report (.zip or .txt), turns it into Farero event-model events with
source "bugreport", and runs the device rules (farero-rules.json) and the indicator pack
(farero-iocs.json) on them. The phone app uses the same parsers and rules.

  python3 scripts/bugreport_hunt.py bugreport.zip
  python3 scripts/bugreport_hunt.py bugreport.zip --events events.ndjson --json
  python3 scripts/bugreport_hunt.py bugreport.zip --iocs my-iocs.json   # plus your feed

Make my-iocs.json with import_stix.py (for example from an MVT .stix2 file) or
import_misp.py. The bundled pack (iocs/farero-iocs.json) is always used too.
"""
import argparse
import datetime
import json
import pathlib
import re
import sys
import zipfile

import yaml

REPO = pathlib.Path(__file__).resolve().parent.parent
PARSERS = REPO / "parsers" / "bugreport"
SOURCE = "bugreport"
KINDS = ("set", "records", "properties")

SERVICE_HEADER = re.compile(r"^DUMP OF SERVICE (?:CRITICAL |HIGH |NORMAL )?(\S+):\s*$")
TITLE_HEADER = re.compile(r"^------ (.+?) \(.*\) ------\s*$")
DURATION = re.compile(r"^------ [\d.]+s was the duration of ")
DUMPSTATE_TIME = re.compile(r"^== dumpstate: (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)")


class ParserError(ValueError):
    pass


# ---------------------------------------------------------------- reading


def read_text(path: pathlib.Path) -> str:
    """The main text of a bug report: a .txt, or the bugreport-*.txt in a .zip."""
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
            main = None
            if "main_entry.txt" in names:
                main = z.read("main_entry.txt").decode("utf-8", "replace").strip()
            if main not in names:
                main = next((n for n in names if re.fullmatch(r"bugreport-[^/]*\.txt", n)), None)
            if main is None:
                raise ParserError(f"{path}: no bugreport-*.txt in the zip")
            return z.read(main).decode("utf-8", "replace")
    return path.read_text(encoding="utf-8", errors="replace")


def split_sections(text: str) -> dict:
    """Section header -> lines. Headers: "DUMP OF SERVICE x:" and "------ TITLE (cmd) ------".

    A "DUMP OF SERVICE CRITICAL x:" section is stored as "DUMP OF SERVICE x:" too, after the
    normal one if both exist. A title section is stored under its title ("SYSTEM PROPERTIES").
    """
    sections: dict = {}
    current = None
    for line in text.splitlines():
        m = SERVICE_HEADER.match(line)
        t = None if m else TITLE_HEADER.match(line)
        if m or t:
            current = sections.setdefault(f"DUMP OF SERVICE {m.group(1)}:" if m else t.group(1), [])
            continue
        if DURATION.match(line):
            current = None
            continue
        if current is not None:
            current.append(line)
    return sections


def report_time(text: str) -> str:
    for line in text.splitlines()[:10]:
        m = DUMPSTATE_TIME.match(line)
        if m:
            return m.group(1).replace(" ", "T")
    return datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S")


# ---------------------------------------------------------------- parsers


def load_parsers(directory: pathlib.Path = PARSERS) -> list:
    parsers = []
    for p in sorted(directory.glob("*.yml")):
        doc = yaml.safe_load(p.read_text(encoding="utf-8"))
        check_parser(doc, p.name)
        parsers.append(doc)
    # Sets first: records use them as lookups.
    return sorted(parsers, key=lambda d: KINDS.index(d["kind"]))


def check_parser(doc, where: str) -> None:
    if not isinstance(doc, dict):
        raise ParserError(f"{where}: not a mapping")
    for key in ("id", "kind"):
        if key not in doc:
            raise ParserError(f"{where}: missing '{key}'")
    kind = doc["kind"]
    if kind not in KINDS:
        raise ParserError(f"{where}: kind must be one of {KINDS}")
    need = {"set": ("section", "name", "item"), "records": ("section", "record", "key", "fields", "emit"),
            "properties": ("fields", "emit")}[kind]
    for key in need:
        if key not in doc:
            raise ParserError(f"{where}: kind {kind} needs '{key}'")
    for name, spec in doc.get("fields", {}).items():
        spec = field_spec(spec)
        re.compile(spec["regex"])
        if spec.get("type", "str") not in ("str", "int", "bool01", "contains"):
            raise ParserError(f"{where}: field {name}: unknown type {spec['type']}")
        if kind == "properties" and "section" not in spec:
            raise ParserError(f"{where}: field {name}: needs 'section'")


def field_spec(spec) -> dict:
    return {"regex": spec} if isinstance(spec, str) else spec


def block_lines(lines: list, block: dict | None) -> list:
    """The lines after the first `start` match, up to (not with) the next `end` match."""
    if not block:
        return lines
    start, end = re.compile(block["start"]), re.compile(block["end"])
    out, inside = [], False
    for line in lines:
        if not inside:
            inside = bool(start.search(line))
            continue
        if end.search(line):
            break
        out.append(line)
    return out


def convert(spec: dict, raw: str):
    if raw in spec.get("null_if", []):
        return None
    kind = spec.get("type", "str")
    if kind == "int":
        return int(raw)
    if kind == "bool01":
        return raw == "1"
    if kind == "contains":
        return spec["value"] in raw.split()
    return raw


def first_value(lines: list, spec: dict):
    rx = re.compile(spec["regex"])
    for line in lines:
        m = rx.search(line)
        if m:
            return True, convert(spec, m.group(1))
    return False, None


def run_set(doc: dict, sections: dict) -> set:
    lines = block_lines(sections.get(doc["section"], []), doc.get("block"))
    item = re.compile(doc["item"])
    found = set()
    if "line" in doc:
        rx = re.compile(doc["line"])
        for line in lines:
            m = rx.search(line)
            if m:
                found.update(item.findall(m.group(1)))
    else:
        for line in lines:
            m = item.search(line)
            if m:
                found.add(m.group(1))
    return found


def run_records(doc: dict, sections: dict, sets: dict) -> list:
    lines = block_lines(sections.get(doc["section"], []), doc.get("block"))
    start = re.compile(doc["record"])
    records, current = [], None
    for line in lines:
        m = start.search(line)
        if m:
            current = (m.group(1), [])
            records.append(current)
        elif current is not None:
            current[1].append(line)
    out = []
    for key, body in records:
        fields = {doc["key"]: key}
        for name, spec in doc["fields"].items():
            seen, value = first_value(body, field_spec(spec))
            if seen or "null_if" in field_spec(spec):
                fields[name] = value
        for name, set_name in doc.get("lookups", {}).items():
            fields[name] = key in sets.get(set_name, set())
        out.append(fields)
    return out


def run_properties(doc: dict, sections: dict) -> list:
    fields = {}
    for name, spec in doc["fields"].items():
        spec = field_spec(spec)
        seen, value = first_value(sections.get(spec["section"], []), spec)
        if seen:
            fields[name] = value
    return [fields] if fields else []


def parse(text: str, parsers: list) -> list:
    """Events (dicts in the Farero event model) from the bug report text."""
    sections = split_sections(text)
    when = report_time(text)
    sets, events = {}, []
    for doc in parsers:
        if doc["kind"] == "set":
            sets[doc["name"]] = run_set(doc, sections)
            continue
        rows = run_records(doc, sections, sets) if doc["kind"] == "records" else run_properties(doc, sections)
        emit = doc["emit"]
        for row in rows:
            events.append({
                "timestamp": when,
                "event_id": len(events) + 1,
                "tag": emit["tag"],
                "category": emit["category"],
                "source": SOURCE,
                "device_id": "bugreport",
                **emit.get("set", {}),
                **row,
            })
    return events


# ---------------------------------------------------------------- matching
# Same semantics as the phone matcher (shared/.../match/SigmaMatcher.kt and IocPack.kt).


def as_text(value):
    if value is None:
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, list):
        return ",".join(map(str, value))
    return str(value)


def values(e: dict, name: str) -> list:
    v = e.get(name)
    if isinstance(v, list):
        return [str(x) for x in v]
    t = as_text(v)
    return [] if t is None else [t]


def norm_ioc(kind: str, v: str) -> str:
    if kind == "domain":
        v = v.strip().lower()
        v = v[2:] if v.startswith("*.") else v
        return v[:-1] if v.endswith(".") else v
    if kind in ("cert_sha1", "cert_sha256", "apk_sha256"):
        return v.strip().replace(":", "").upper()
    return v.strip()


class IocIndex:
    def __init__(self, pack: dict):
        self.types = {name: lst["type"] for name, lst in pack.get("lists", {}).items()}
        self.lists = {name: {norm_ioc(lst["type"], k): label for k, label in lst["entries"].items()}
                      for name, lst in pack.get("lists", {}).items()}

    def match(self, list_name: str, value: str, mode: str):
        entries = self.lists.get(list_name)
        if entries is None:
            return None
        v = norm_ioc(self.types[list_name], value)
        if v in entries:
            return entries[v]
        if mode == "domain":
            while v.count(".") >= 2:
                v = v.split(".", 1)[1]
                if v in entries:
                    return entries[v]
        return None


def rule_matches(rule: dict, e: dict, iocs: IocIndex):
    """None when the rule does not match, else the matched indicator family (or "")."""
    if "correlation" in rule or e.get("tag") != rule.get("tag"):
        return None
    f = lambda k: as_text(e.get(k))  # noqa: E731
    if any(f(k) != v for k, v in rule.get("equals", {}).items()):
        return None
    if any(not set(values(e, k)) & set(vs) for k, vs in rule.get("in", {}).items()):
        return None
    if any(f(k) == v for k, v in rule.get("not", {}).items()):
        return None
    if any(f(k) != "true" for k in rule.get("true", [])):
        return None
    if any(f(k) != "false" for k in rule.get("false", [])):
        return None
    if any(f(k) is not None for k in rule.get("null", [])):
        return None
    family = ""
    for k, ref in rule.get("ioc", {}).items():
        hit = next((h for h in (iocs.match(ref["list"], v, ref["match"]) for v in values(e, k)) if h), None)
        if hit is None:
            return None
        family = hit
    return family


def hunt(events: list, rules: dict, pack: dict) -> list:
    iocs = IocIndex(pack)
    alerts = []
    for e in events:
        for rule in rules.get("rules", []):
            family = rule_matches(rule, e, iocs)
            if family is not None:
                alerts.append({"rule_id": rule["id"], "rule_level": rule["level"], "rule_detail": family or None,
                               "matched_event_id": e["event_id"], "matched_tag": e["tag"],
                               "package_name": e.get("package_name")})
    return alerts


# ---------------------------------------------------------------- main


def merge_packs(paths: list) -> dict:
    """One pack with the lists of all packs. Entries of the same list are joined."""
    lists: dict = {}
    for path in paths:
        if not path.exists():
            raise SystemExit(f"{path}: no such file")
        for name, lst in json.loads(path.read_text(encoding="utf-8")).get("lists", {}).items():
            have = lists.setdefault(name, {"type": lst["type"], "entries": {}})
            have["entries"].update(lst["entries"])
    return {"lists": lists}


def default_rules() -> dict:
    sys.path.insert(0, str(REPO / "scripts"))
    import export_device_rules  # noqa: PLC0415

    return export_device_rules.export(REPO)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("bugreport", type=pathlib.Path, help="bug report .zip or .txt")
    ap.add_argument("--rules", type=pathlib.Path, help="farero-rules.json (default: export from rules/)")
    ap.add_argument("--iocs", type=pathlib.Path, action="append", default=[],
                    help="extra IOC pack, for example from import_stix.py (repeat for more)")
    ap.add_argument("--parsers", type=pathlib.Path, default=PARSERS)
    ap.add_argument("--events", type=pathlib.Path, help="write the events as NDJSON here")
    ap.add_argument("--json", action="store_true", help="print the alerts as JSON")
    a = ap.parse_args()

    events = parse(read_text(a.bugreport), load_parsers(a.parsers))
    rules = json.loads(a.rules.read_text()) if a.rules else default_rules()
    pack = merge_packs([REPO / "iocs" / "farero-iocs.json", *a.iocs])
    alerts = hunt(events, rules, pack)
    if a.events:
        with a.events.open("w", encoding="utf-8") as out:
            for e in events:
                out.write(json.dumps(e, sort_keys=True) + "\n")
    if a.json:
        print(json.dumps(alerts, indent=2))
    else:
        tags = {}
        for e in events:
            tags[e["tag"]] = tags.get(e["tag"], 0) + 1
        print("Events: " + ", ".join(f"{n} {t}" for t, n in sorted(tags.items())))
        print(f"Alerts: {len(alerts)}")
        for x in alerts:
            what = x["package_name"] or x["matched_tag"]
            extra = f" ({x['rule_detail']})" if x["rule_detail"] else ""
            print(f"  [{x['rule_level']}] {x['rule_id']}: {what}{extra}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
