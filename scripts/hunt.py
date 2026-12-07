# SPDX-License-Identifier: EUPL-1.2
"""Hunt in a bug report or an AndroidQF archive with the Farero parsers, rules and indicators.

This is the reference engine for the parsers in parsers/ (see parsers/README.md). It reads
an Android bug report (.zip or .txt) or an AndroidQF archive (.zip), turns it into Farero
event-model events, and runs the device rules (farero-rules.json) and the indicator pack
(farero-iocs.json) on them. The phone app uses the same parsers and rules.

  python3 scripts/hunt.py bugreport.zip
  python3 scripts/hunt.py androidqf.zip --events events.ndjson --json
  python3 scripts/hunt.py bugreport.zip --iocs my-iocs.json   # plus your feed

Make my-iocs.json with import_stix.py (for example from an MVT .stix2 file) or
import_misp.py. The bundled pack (iocs/farero-iocs.json) is always used too.
The script reads only the file you give it. It never contacts the network.
"""
import argparse
import datetime
import fnmatch
import json
import pathlib
import re
import sys
import zipfile
import zoneinfo

import vulnctx

import yaml

REPO = pathlib.Path(__file__).resolve().parent.parent
PARSERS = REPO / "parsers"
FORMATS = ("bugreport", "androidqf", "intrusion_log")
KINDS = ("set", "records", "lines", "properties", "json_records", "ndjson")
TYPES = ("str", "int", "float", "bool01", "contains", "present", "datetime", "epoch_s", "epoch_ms", "epoch_ns", "older_than", "android_uid",
         "ip", "ip_list", "outcome", "host")
MAIN = "main"  # the main text of a bug report

SERVICE_HEADER = re.compile(r"^DUMP OF SERVICE (?:CRITICAL |HIGH |NORMAL )?(\S+):\s*$")
TITLE_HEADER = re.compile(r"^------ (.+?) \(.*\) ------\s*$")
DURATION = re.compile(r"^------ [\d.]+s was the duration of ")
DUMPSTATE_TIME = re.compile(r"^== dumpstate: (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)")
TIME_FIELDS = ("timestamp", "last_access_time", "first_install_time")
TZ_PROP = re.compile(r"^\[persist\.sys\.timezone\]: \[([^\]]+)\]")
LOCAL_TIME = re.compile(r"^(\d{4}-\d\d-\d\d)[ T](\d\d:\d\d:\d\d)")


class ParserError(ValueError):
    pass


# ---------------------------------------------------------------- input


class Capture:
    """The files of one bug report or AndroidQF archive, read when a parser asks."""

    def __init__(self, fmt: str, files: dict, read):
        self.format, self._names, self._read = fmt, files, read
        self._text: dict = {}
        self._sections: dict = {}

    def names(self) -> list:
        return list(self._names)

    def matching(self, pattern: str) -> list:
        """The file names that a parser's file pattern names: itself, or all glob matches."""
        if not is_glob(pattern):
            return [pattern]
        return sorted(n for n in self._names if fnmatch.fnmatchcase(n, pattern))

    def text(self, name: str) -> str | None:
        real = self._names.get(name)
        if real is None:
            hits = [n for n in self._names if fnmatch.fnmatch(n, name)]
            real = self._names[hits[0]] if hits else None
        if real is None:
            return None
        if real not in self._text:
            self._text[real] = self._read(real)
        return self._text[real]

    def sections(self, name: str) -> dict:
        if name not in self._sections:
            self._sections[name] = split_sections(self.text(name) or "")
        return self._sections[name]

    def lines(self, name: str, section: str | None) -> list:
        if section is None:
            return (self.text(name) or "").splitlines()
        return self.sections(name).get(section, [])


def open_capture(path: pathlib.Path) -> Capture:
    if path.name.endswith(".age"):
        raise ParserError(f"{path}: encrypted with age. Decrypt it first: age -d -i key.txt -o out.zip {path.name}")
    if path.is_dir():
        # A folder of intrusion log files.
        files = {str(f.relative_to(path)): f for f in sorted(path.rglob("*.txt"))}
        if not files:
            raise ParserError(f"{path}: no .txt files")
        return Capture("intrusion_log", {n: n for n in files}, lambda n: read_text_file(files[n]))
    if not zipfile.is_zipfile(path):
        text = path.read_text(encoding="utf-8", errors="replace")
        if is_intrusion_log(text):
            return Capture("intrusion_log", {path.name: path.name}, lambda _: text)
        return Capture("bugreport", {MAIN: MAIN}, lambda _: text)
    z = zipfile.ZipFile(path)
    names = z.namelist()
    read = lambda n: z.read(n).decode("utf-8", "replace")  # noqa: E731
    base = {pathlib.PurePosixPath(n).name: n for n in names if not n.endswith("/")}
    if "packages.json" in base and "getprop.txt" in base:
        return Capture("androidqf", base, read)
    main = None
    if "main_entry.txt" in names:
        main = read("main_entry.txt").strip()
    if main not in names:
        main = next((n for n in names if re.fullmatch(r"bugreport-[^/]*\.txt", n)), None)
    if main is None:
        txt = [n for n in names if n.endswith(".txt") and not n.endswith("/")]
        if txt and any(is_intrusion_log(read(n)[:4096]) for n in txt[:5]):
            return Capture("intrusion_log", {n: n for n in txt}, read)
        raise ParserError(f"{path}: not a bug report (no bugreport-*.txt), an AndroidQF archive or an intrusion log")
    files = {n: n for n in names if not n.endswith("/")}
    files[MAIN] = main
    return Capture("bugreport", files, read)


INTRUSION_KEYS = ("dns_event", "connect_event", "security_event")


def is_intrusion_log(text: str) -> bool:
    """True when the first line of [text] that holds something is an intrusion log record."""
    for line in text.splitlines():
        line = line.strip()
        if line:
            return line.startswith("{") and any(f'"{k}"' in line for k in INTRUSION_KEYS)
    return False


def read_text_file(path: pathlib.Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def read_text(path: pathlib.Path) -> str:
    """The main text of a bug report (.txt, or the bugreport-*.txt in a .zip)."""
    return open_capture(path).text(MAIN) or ""


def split_sections(text: str) -> dict:
    """Section header -> lines. Headers: "DUMP OF SERVICE x:" and "------ TITLE (cmd) ------".

    "DUMP OF SERVICE CRITICAL x:" is stored as "DUMP OF SERVICE x:" too. A title section is
    stored under its title ("SYSTEM PROPERTIES").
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


def capture_time(cap: Capture) -> str:
    if cap.format == "bugreport":
        for line in (cap.text(MAIN) or "").splitlines()[:10]:
            m = DUMPSTATE_TIME.match(line)
            if m:
                return m.group(1).replace(" ", "T")
    if cap.format == "androidqf" and cap.text("acquisition.json"):
        try:
            started = json.loads(cap.text("acquisition.json")).get("started", "")
            m = LOCAL_TIME.match(started)
            if m:
                return f"{m.group(1)}T{m.group(2)}"
        except ValueError:
            pass
    return datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S")


# ---------------------------------------------------------------- parsers


def load_parsers(directory: pathlib.Path = PARSERS) -> list:
    parsers = []
    for p in sorted(directory.rglob("*.yml")):
        doc = yaml.safe_load(p.read_text(encoding="utf-8"))
        check_parser(doc, str(p.relative_to(directory)))
        parsers.append(doc)
    ids = [d["id"] for d in parsers]
    if len(ids) != len(set(ids)):
        raise ParserError("two parsers have the same id")
    # Sets first: other parsers use them as lookups. Joins run after all parsers.
    return sorted(parsers, key=lambda d: d["kind"] != "set")


def check_parser(doc, where: str) -> None:
    if not isinstance(doc, dict):
        raise ParserError(f"{where}: not a mapping")
    for key in ("id", "kind"):
        if key not in doc:
            raise ParserError(f"{where}: missing '{key}'")
    kind = doc["kind"]
    if kind not in KINDS:
        raise ParserError(f"{where}: kind must be one of {KINDS}")
    need = {"set": ("name", "item"), "records": ("record", "key", "emit"), "lines": ("line", "groups", "emit"),
            "properties": ("fields", "emit"), "json_records": ("key", "fields", "emit"),
            "ndjson": ("select", "fields", "emit")}[kind]
    for key in need:
        if key not in doc:
            raise ParserError(f"{where}: kind {kind} needs '{key}'")
    for fmt in files_of(doc):
        if fmt not in FORMATS:
            raise ParserError(f"{where}: unknown format '{fmt}' in files")
    for regex in (doc.get("record"), doc.get("line"), doc.get("item"), doc.get("end")):
        if regex:
            re.compile(regex)
    specs = dict(doc.get("fields", {}))
    if "items" in doc:
        re.compile(doc["items"]["start"])
        specs.update(doc["items"].get("fields", {}))
    for name, spec in specs.items():
        spec = field_spec(spec)
        if kind not in ("json_records", "ndjson"):
            if "regex" not in spec:
                raise ParserError(f"{where}: field {name}: needs 'regex'")
            re.compile(spec["regex"])
        elif "path" not in spec:
            raise ParserError(f"{where}: field {name}: needs 'path'")
        if spec.get("type", "str") not in TYPES:
            raise ParserError(f"{where}: field {name}: unknown type {spec['type']}")
        if spec.get("type") == "older_than" and not isinstance(spec.get("days"), int):
            raise ParserError(f"{where}: field {name}: older_than needs 'days'")
        if spec.get("pick", "first") not in ("first", "max"):
            raise ParserError(f"{where}: field {name}: pick must be first or max")


def is_glob(name: str) -> bool:
    return any(c in name for c in "*?[")


# Set by parse_capture: the capture date, for the "older_than" field type.
_NOW: list = [None]


def files_of(doc: dict) -> dict:
    return doc.get("files", {"bugreport": MAIN})


def field_spec(spec) -> dict:
    return {"regex": spec} if isinstance(spec, str) else spec


def group_spec(g) -> dict:
    return {"name": g} if isinstance(g, str) else g


def block_lines(lines: list, block: dict | None) -> list:
    """The lines after the first `start` match, up to (not with) the next `end` match."""
    if not block:
        return lines
    start, end = re.compile(block["start"]), re.compile(block["end"]) if block.get("end") else None
    out, inside = [], False
    for line in lines:
        if not inside:
            inside = bool(start.search(line))
            continue
        if end and end.search(line):
            break
        out.append(line)
    return out


def convert(spec: dict, raw):
    # An object is never a value, and a list only for ip_list.
    if isinstance(raw, dict) or (isinstance(raw, list) and spec.get("type") != "ip_list"):
        return None
    if raw is None or raw in spec.get("null_if", []):
        return None
    kind = spec.get("type", "str")
    if kind == "int":
        return int(raw)
    if kind == "float":
        try:
            return float(raw)
        except ValueError:
            return None
    if kind == "android_uid":
        # "u0a149" (user 0, app 149) -> 10149; "1000" -> 1000; "u10a5" -> 1010005.
        m = re.fullmatch(r"u(\d+)a(\d+)", str(raw))
        if m:
            return int(m.group(1)) * 100000 + 10000 + int(m.group(2))
        return int(raw) if str(raw).isdigit() else None
    if kind == "bool01":
        return str(raw) in ("1", "true", "True")
    if kind == "contains":
        return spec["value"] in str(raw).split()
    if kind == "datetime":
        m = LOCAL_TIME.match(str(raw))
        return f"{m.group(1)}T{m.group(2)}" if m else None
    if kind in ("epoch_s", "epoch_ms", "epoch_ns"):
        try:
            n = int(raw) // {"epoch_s": 1, "epoch_ms": 1000, "epoch_ns": 1_000_000_000}[kind]
        except ValueError:
            return None
        if n <= 0:
            return None
        return datetime.datetime.fromtimestamp(n, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if kind == "ip":
        return ip_text(raw)
    if kind == "ip_list":
        items = raw if isinstance(raw, list) else [raw]
        out = [ip for ip in (ip_text(x) for x in items) if ip]
        return out or None
    if kind == "host":
        return str(raw).strip().lower().rstrip(".") or None
    if kind == "outcome":
        return "success" if str(raw).lower() in ("1", "true") else "failure"
    if kind == "older_than":
        m = re.match(r"(\d{4}-\d\d-\d\d)", str(raw))
        if not m or not _NOW[0]:
            return None
        then = datetime.date.fromisoformat(m.group(1))
        now = datetime.date.fromisoformat(_NOW[0][:10])
        return (now - then).days > int(spec["days"])
    return raw


# Addresses that say nothing about where an app connects.
NO_ADDRESS = {"0.0.0.0", "::", "::1", "127.0.0.1"}


def ip_text(raw):
    """An address as text. Java writes "host/1.2.3.4" or "/1.2.3.4": keep the part after "/"."""
    ip = str(raw).rsplit("/", 1)[-1].strip()
    return None if not ip or ip in NO_ADDRESS else ip


def field_value(lines: list, spec: dict):
    """(found, value) for a regex field over some lines."""
    rx = re.compile(spec["regex"])
    if spec.get("type") == "present":
        return True, any(rx.search(line) for line in lines)
    hits = []
    for line in lines:
        m = rx.search(line)
        if m:
            hits.append(convert(spec, m.group(1)))
            if spec.get("pick", "first") == "first":
                break
    hits = [h for h in hits if h is not None] or hits
    if not hits:
        return ("null_if" in spec), None
    return True, max(hits) if spec.get("pick") == "max" else hits[0]


def fill(fields: dict, specs: dict, lines: list) -> None:
    for name, spec in specs.items():
        found, value = field_value(lines, field_spec(spec))
        if found:
            fields[name] = value


def wanted(row: dict, only: dict | None) -> bool:
    return not only or all(row.get(k) in vs for k, vs in only.items())


def run_set(doc: dict, cap: Capture, file: str) -> set:
    lines = block_lines(cap.lines(file, doc.get("section")), doc.get("block"))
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


def split_records(lines: list, start: re.Pattern, end: re.Pattern | None) -> list:
    """[(match, body lines)] for each record. `end` closes a record without starting one."""
    records, current = [], None
    for line in lines:
        m = start.search(line)
        if m:
            current = (m, [])
            records.append(current)
        elif end and end.search(line):
            current = None
        elif current is not None:
            current[1].append(line)
    return records


def run_records(doc: dict, cap: Capture, file: str, sets: dict) -> list:
    lines = block_lines(cap.lines(file, doc.get("section")), doc.get("block"))
    end = re.compile(doc["end"]) if doc.get("end") else None
    out = []
    for m, body in split_records(lines, re.compile(doc["record"]), end):
        base = {doc["key"]: m.group(1)}
        for i, g in enumerate(doc.get("groups", []), start=2):
            g = group_spec(g)
            base[g["name"]] = convert(g, m.group(i))
        for name, set_name in doc.get("lookups", {}).items():
            base[name] = m.group(1) in sets.get(set_name, set())
        if "items" not in doc:
            fill(base, doc.get("fields", {}), body)
            out.append(base)
            continue
        items = doc["items"]
        for im, ibody in split_records(body, re.compile(items["start"]), None):
            row = dict(base)
            for i, g in enumerate(items.get("groups", []), start=1):
                g = group_spec(g)
                row[g["name"]] = convert(g, im.group(i))
            if not wanted(row, items.get("only")):
                continue
            fill(row, items.get("fields", {}), ibody)
            if all(row.get(k) is not None for k in items.get("require", [])):
                out.append(row)
    return out


def run_lines(doc: dict, cap: Capture, file: str) -> list:
    rx = re.compile(doc["line"])
    out = []
    for line in block_lines(cap.lines(file, doc.get("section")), doc.get("block")):
        m = rx.search(line)
        if not m:
            continue
        row = {}
        for i, g in enumerate(doc["groups"], start=1):
            g = group_spec(g)
            v = convert(g, m.group(i))
            if v is not None:  # an optional group that did not match: no field
                row[g["name"]] = v
        if wanted(row, doc.get("only")):
            out.append(row)
    if doc.get("distinct"):
        seen, unique = set(), []
        for row in out:
            key = tuple(row.get(f) for f in doc["distinct"])
            if key not in seen:
                seen.add(key)
                unique.append(row)
        out = unique
    return out


def run_properties(doc: dict, cap: Capture, file: str) -> list:
    fields = {}
    for name, spec in doc["fields"].items():
        spec = field_spec(spec)
        f = spec.get("file", {}).get(cap.format, file) if isinstance(spec.get("file"), dict) else file
        lines = cap.lines(f, spec.get("section"))
        if doc.get("max_lines"):
            lines = lines[: int(doc["max_lines"])]
        found, value = field_value(lines, spec)
        if found:
            fields[name] = value
    # require: emit only when this field was found (for example a kernel panic line).
    if doc.get("require") and doc["require"] not in fields:
        return []
    return [fields] if fields else []


def json_get(obj, path: str):
    for part in path.split("."):
        if isinstance(obj, list):
            obj = obj[int(part)] if part.isdigit() and int(part) < len(obj) else None
        elif isinstance(obj, dict):
            obj = obj.get(part)
        else:
            return None
    return obj


def run_json_records(doc: dict, cap: Capture, file: str, sets: dict) -> list:
    text = cap.text(file)
    if not text:
        return []
    data = json.loads(text)
    rows = json_get(data, doc["path"]) if doc.get("path") else data
    out = []
    for item in rows or []:
        key = json_get(item, doc["key"]["path"])
        if key is None:
            continue
        row = {doc["key"]["field"]: key}
        for name, spec in doc["fields"].items():
            paths = spec["path"] if isinstance(spec["path"], list) else [spec["path"]]
            raw = next((v for v in (json_get(item, p) for p in paths) if v not in (None, "")), None)
            value = convert(spec, raw if spec.get("type") not in ("bool01",) else raw)
            if value is not None or "null_if" in spec:
                row[name] = value
        for name, set_name in doc.get("lookups", {}).items():
            row[name] = key in sets.get(set_name, set())
        out.append(row)
    return out


def run_ndjson(doc: dict, cap: Capture, file: str) -> list:
    """One event per JSON line whose top-level key is doc["select"] (and that has doc["has"]).

    The Android 16 intrusion log is such a file: {"dns_event": {...}}, {"connect_event": {...}},
    {"security_event": {"event_time": ..., "adb_shell_cmd": {...}}}. Lines that are not JSON,
    and lines seen before (the same record in two files), are skipped.
    """
    out, seen = [], set()
    for line in (cap.text(file) or "").splitlines():
        line = line.strip()
        if not line.startswith("{") or line in seen:
            continue
        seen.add(line)
        try:
            item = json.loads(line).get(doc["select"])
        except (ValueError, AttributeError):
            continue
        if not isinstance(item, dict) or (doc.get("has") and doc["has"] not in item):
            continue
        row = {}
        for name, spec in doc["fields"].items():
            paths = spec["path"] if isinstance(spec["path"], list) else [spec["path"]]
            raw = next((v for v in (json_get(item, p) for p in paths) if v not in (None, "")), None)
            value = convert(spec, raw)
            if value is not None:
                row[name] = value
        if doc.get("require") and doc["require"] not in row:
            continue
        out.append(row)
    return out


def parse_capture(cap: Capture, parsers: list) -> list:
    """Events (dicts in the Farero event model) from a bug report or AndroidQF archive."""
    when = capture_time(cap)
    _NOW[0] = when
    sets, events, joins = {}, [], []
    for doc in parsers:
        pattern = files_of(doc).get(cap.format)
        if pattern is None:
            continue
        kind = doc["kind"]
        if kind == "set":
            for file in cap.matching(pattern):
                sets[doc["name"]] = sets.get(doc["name"], set()) | run_set(doc, cap, file)
            continue
        rows = []
        for file in cap.matching(pattern):
            rows += {"records": lambda: run_records(doc, cap, file, sets),
                     "lines": lambda: run_lines(doc, cap, file),
                     "properties": lambda: run_properties(doc, cap, file),
                     "json_records": lambda: run_json_records(doc, cap, file, sets),
                     "ndjson": lambda: run_ndjson(doc, cap, file)}[kind]()
        emit = doc["emit"]
        for row in rows:
            e = {"timestamp": when, "event_id": 0, "tag": emit["tag"], "category": emit["category"],
                 "source": cap.format, "device_id": cap.format, **emit.get("set", {}), **row}
            events.append(e)
            if "join" in doc:
                joins.append((e, doc["join"]))
    for e, j in joins:
        index = {x.get(j["by"]): x for x in events if x["tag"] == j["tag"]}
        other = index.get(e.get(j["by"]))
        for f in j["fields"]:
            if other is not None and f in other:
                e[f] = other[f]
    tz = phone_zone(cap)
    for i, e in enumerate(events, start=1):
        e["event_id"] = i
        for f in TIME_FIELDS:
            if isinstance(e.get(f), str):
                e[f] = to_utc(e[f], tz)
    return events


def phone_zone(cap: Capture):
    """The phone's time zone (persist.sys.timezone), or None. Times in dumps are local."""
    lines = cap.lines("getprop.txt", None) if cap.format == "androidqf" else cap.lines(MAIN, "SYSTEM PROPERTIES")
    for line in lines:
        m = TZ_PROP.match(line)
        if m:
            try:
                return zoneinfo.ZoneInfo(m.group(1))
            except (zoneinfo.ZoneInfoNotFoundError, ValueError):
                return None
    return None


def to_utc(value: str, tz) -> str:
    """'YYYY-MM-DDTHH:MM:SS' local -> RFC3339 UTC. Without a known zone, the value stays local."""
    m = LOCAL_TIME.match(value)
    if not m or tz is None or len(value) != 19:
        return value
    local = datetime.datetime.fromisoformat(f"{m.group(1)}T{m.group(2)}").replace(tzinfo=tz)
    return local.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse(text: str, parsers: list) -> list:
    """Events from the text of a bug report."""
    return parse_capture(Capture("bugreport", {MAIN: MAIN}, lambda _: text), parsers)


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


STRING_TESTS = {
    "endswith": lambda v, s: v.lower().endswith(s.lower()),
    "startswith": lambda v, s: v.lower().startswith(s.lower()),
    "contains": lambda v, s: s.lower() in v.lower(),
}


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
    if any(set(values(e, k)) & set(vs) for k, vs in rule.get("not_in", {}).items()):
        return None
    if any(f(k) != "true" for k in rule.get("true", [])):
        return None
    if any(f(k) != "false" for k in rule.get("false", [])):
        return None
    if any(f(k) is not None for k in rule.get("null", [])):
        return None
    for mod, test in STRING_TESTS.items():
        for k, subs in rule.get(mod, {}).items():
            if not any(test(v, s) for v in values(e, k) for s in subs):
                return None
    family = ""
    for k, ref in rule.get("ioc", {}).items():
        hit = next((h for h in (iocs.match(ref["list"], v, ref["match"]) for v in values(e, k)) if h), None)
        if hit is None:
            return None
        family = family or hit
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
                               "package_name": e.get("package_name"), "timestamp": e["timestamp"]})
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
    ap.add_argument("capture", type=pathlib.Path, help="bug report (.zip or .txt), AndroidQF archive (.zip), or Android intrusion log (.txt, .zip or folder)")
    ap.add_argument("--rules", type=pathlib.Path, help="farero-rules.json (default: export from sigma/rules/)")
    ap.add_argument("--iocs", type=pathlib.Path, action="append", default=[],
                    help="extra IOC pack, for example from import_stix.py (repeat for more)")
    ap.add_argument("--no-mvt", action="store_true",
                    help="do not use the built-in MVT indicators (iocs/mvt-indicators.json)")
    ap.add_argument("--no-vulns", action="store_true",
                    help="do not add the exploited-bug context (iocs/android-vulns.json)")
    ap.add_argument("--no-downloaded", action="store_true",
                    help="do not use the presets downloaded with fetch_presets.py (iocs/downloaded/)")
    ap.add_argument("--parsers", type=pathlib.Path, default=PARSERS)
    ap.add_argument("--events", type=pathlib.Path, help="write the events as NDJSON here")
    ap.add_argument("--json", action="store_true", help="print the alerts as JSON")
    a = ap.parse_args()

    try:
        cap = open_capture(a.capture)
    except ParserError as err:
        print(err, file=sys.stderr)
        return 2
    events = parse_capture(cap, load_parsers(a.parsers))
    if not a.no_vulns:
        vulnctx.enrich(events, json.loads((REPO / "iocs" / "android-vulns.json").read_text(encoding="utf-8")))
    rules = json.loads(a.rules.read_text()) if a.rules else default_rules()
    builtin = [REPO / "iocs" / "farero-iocs.json"] + ([] if a.no_mvt else [REPO / "iocs" / "mvt-indicators.json"])
    # Presets you downloaded with scripts/fetch_presets.py (for example the Amnesty files).
    if not a.no_downloaded:
        builtin += sorted((REPO / "iocs" / "downloaded").glob("*.json"))
    alerts = hunt(events, rules, merge_packs([*builtin, *a.iocs]))
    if a.events:
        with a.events.open("w", encoding="utf-8") as out:
            for e in events:
                out.write(json.dumps(e, sort_keys=True) + "\n")
    if a.json:
        print(json.dumps(alerts, indent=2))
        return 0
    tags: dict = {}
    for e in events:
        tags[e["tag"]] = tags.get(e["tag"], 0) + 1
    print(f"Format: {cap.format}")
    print("Events: " + ", ".join(f"{n} {t}" for t, n in sorted(tags.items())))
    print(f"Alerts: {len(alerts)}")
    for x in alerts:
        what = x["package_name"] or x["matched_tag"]
        extra = f" ({x['rule_detail']})" if x["rule_detail"] else ""
        print(f"  [{x['rule_level']}] {x['rule_id']}: {what}{extra}  {x['timestamp']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
