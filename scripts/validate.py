# SPDX-License-Identifier: EUPL-1.2
"""Run the device rules on the test corpus and write docs/validation.md.

Each file in tests/corpus/ is one scenario: a list of events, written by hand, that shows
one attack pattern or one normal phone. The scenario says which rules must fire (expect),
which rules should fire but do not yet (gaps) and, for a normal phone, which rules fire
on it although nothing is wrong (known_fp). This script checks all three and writes a
per-rule table. It uses the same matcher as hunt.py, so the result is the same on the phone.

    python3 scripts/validate.py            # check, then write docs/validation.md
    python3 scripts/validate.py --check    # check, and fail if docs/validation.md is old
"""
import argparse
import datetime as dt
import json
import pathlib
import sys

import yaml

REPO = pathlib.Path(__file__).resolve().parent.parent
CORPUS = REPO / "tests" / "corpus"
DOC = REPO / "docs" / "validation.md"
sys.path.insert(0, str(REPO / "scripts"))

import export_device_rules  # noqa: E402
import hunt  # noqa: E402

KEYS = {"id", "title", "kind", "pattern", "references", "iocs", "events", "expect", "gaps", "known_fp"}
START = dt.datetime(2026, 1, 2, tzinfo=dt.timezone.utc)
DEVICE = "corpus-device"


class CorpusError(ValueError):
    pass


def load_corpus(directory: pathlib.Path = CORPUS) -> list:
    out = []
    for path in sorted(directory.glob("*.yml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        where = path.name
        if not isinstance(doc, dict):
            raise CorpusError(f"{where}: not a mapping")
        extra = set(doc) - KEYS
        if extra:
            raise CorpusError(f"{where}: unknown keys {sorted(extra)}")
        if doc.get("id") != path.stem:
            raise CorpusError(f"{where}: id must be the file name")
        if doc.get("kind") not in ("attack", "benign"):
            raise CorpusError(f"{where}: kind must be attack or benign")
        if not doc.get("events"):
            raise CorpusError(f"{where}: no events")
        if doc["kind"] == "benign" and doc.get("expect"):
            raise CorpusError(f"{where}: a normal phone has no expect, use known_fp")
        if doc["kind"] == "attack" and doc.get("known_fp"):
            raise CorpusError(f"{where}: an attack has no known_fp")
        doc["_file"] = where
        out.append(doc)
    if not out:
        raise CorpusError(f"{directory}: no scenarios")
    return out


def envelope(events: list) -> list:
    """Add the fields every event has, so a scenario only holds what matters."""
    out = []
    for i, e in enumerate(events):
        e = dict(e)
        e.setdefault("event_id", f"corpus-{i}")
        e.setdefault("device_id", DEVICE)
        e.setdefault("timestamp", (START + dt.timedelta(seconds=i)).strftime("%Y-%m-%dT%H:%M:%SZ"))
        out.append(e)
    return out


def seconds(ts: str) -> float:
    return dt.datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


def fired(rules: list, events: list, pack: dict) -> set:
    """The ids of the rules that fire. Correlations count base hits per group in a time window."""
    iocs = hunt.IocIndex(pack)
    out = set()
    for rule in rules:
        corr = rule.get("correlation")
        if corr and corr.get("type") == "temporal_ordered":
            if sequence_fires(corr, events, iocs):
                out.add(rule["id"])
            continue
        base = {k: v for k, v in rule.items() if k != "correlation"}
        hits = [e for e in events if hunt.rule_matches(base, e, iocs) is not None]
        if corr is None:
            if hits:
                out.add(rule["id"])
            continue
        groups: dict = {}
        for e in hits:
            groups.setdefault(hunt.as_text(e.get(corr["group_by"])), []).append(seconds(e["timestamp"]))
        for times in groups.values():
            times.sort()
            if any(sum(1 for u in times if t - corr["timespan_seconds"] <= u <= t) >= corr["gte"] for t in times):
                out.add(rule["id"])
    return out


def sequence_fires(corr: dict, events: list, iocs) -> bool:
    """temporal_ordered: step 1, then step 2 (and so on), on one group, all inside the timespan."""
    span = corr["timespan_seconds"]
    steps = corr["steps"]
    # group -> start time of the newest chain that reached each step
    reached: dict = {}
    for e in sorted(events, key=lambda e: seconds(e["timestamp"])):
        t = seconds(e["timestamp"])
        key = hunt.as_text(e.get(corr["group_by"]))
        if key is None:
            continue
        chain = reached.setdefault(key, [None] * len(steps))
        # Last step first: one event never moves a chain two steps.
        for i in reversed(range(len(steps))):
            if hunt.rule_matches(steps[i], e, iocs) is None:
                continue
            if i == 0:
                chain[0] = t
            elif chain[i - 1] is not None and t - chain[i - 1] <= span:
                chain[i] = chain[i - 1] if chain[i] is None else max(chain[i], chain[i - 1])
                if i == len(steps) - 1:
                    return True
    return False


def scenario_pack(base: dict, doc: dict) -> dict:
    lists = {k: {"type": v["type"], "entries": dict(v["entries"])} for k, v in base.get("lists", {}).items()}
    for name, lst in (doc.get("iocs") or {}).items():
        have = lists.setdefault(name, {"type": lst["type"], "entries": {}})
        if have["type"] != lst["type"]:
            raise CorpusError(f"{doc['_file']}: list {name} has type {have['type']}, not {lst['type']}")
        have["entries"].update({str(k): v for k, v in lst["entries"].items()})
    return {"lists": lists}


def run(corpus: list, rules: list, pack: dict) -> tuple:
    """Return (results, problems). results: one dict per scenario with what fired."""
    ids = {r["id"] for r in rules}
    results, problems = [], []
    for doc in corpus:
        where = doc["_file"]
        expect = set(doc.get("expect") or [])
        gaps = set(doc.get("gaps") or {})
        known_fp = set(doc.get("known_fp") or {})
        for name in expect | gaps | known_fp:
            if name not in ids:
                problems.append(f"{where}: {name} is not a device rule")
        got = fired(rules, envelope(doc["events"]), scenario_pack(pack, doc))
        if doc["kind"] == "attack":
            if expect - got:
                problems.append(f"{where}: expected rules did not fire: {sorted(expect - got)}")
            if got - expect:
                problems.append(f"{where}: rules fired that are not in expect: {sorted(got - expect)}")
        else:
            if got - known_fp:
                problems.append(f"{where}: new false positives: {sorted(got - known_fp)}")
            if known_fp - got:
                problems.append(f"{where}: known_fp rules no longer fire, remove them: {sorted(known_fp - got)}")
        if gaps & got:
            problems.append(f"{where}: gap rules now fire, move them to expect: {sorted(gaps & got)}")
        results.append({"doc": doc, "fired": got})
    covered = {r for res in results if res["doc"]["kind"] == "attack" for r in res["fired"]}
    for r in sorted(ids - covered):
        problems.append(f"{r}: no attack scenario makes it fire")
    return results, problems


def titles(repo: pathlib.Path) -> dict:
    out = {}
    for d in export_device_rules.load_rules(repo / "sigma" / "rules"):
        device_id = export_device_rules.DEVICE_RULES.get(d.get("id"))
        if device_id:
            out[device_id] = d.get("title", device_id)
    return out


def render(results: list, rules: list, names: dict) -> str:
    attacks = [r for r in results if r["doc"]["kind"] == "attack"]
    benign = [r for r in results if r["doc"]["kind"] == "benign"]
    lines = [
        "# Detection results on the test corpus",
        "",
        "This file is made by `scripts/validate.py`. Do not edit it by hand.",
        "",
        f"The corpus in [tests/corpus/](../tests/corpus/) has {len(attacks)} attack scenarios and "
        f"{len(benign)} normal phones. Each scenario is a list of events written by hand from public "
        "reports. It holds no data from a real person. The script runs the "
        f"{len(rules)} device rules on each scenario with the same matcher as the phone and as `hunt.py`.",
        "",
        "How to read the table:",
        "",
        "- **Attacks found**: attack scenarios where the rule fires.",
        "- **Gaps**: attack scenarios where the rule should fire but does not. Each gap has a reason below.",
        "- **False positives**: normal phones where the rule fires. Each one has a reason below.",
        "",
        "| Rule | Level | Attacks found | Gaps | False positives |",
        "|---|---|---|---|---|",
    ]
    for rule in rules:
        rid = rule["id"]
        hit = [r["doc"]["id"] for r in attacks if rid in r["fired"]]
        gap = [r["doc"]["id"] for r in attacks if rid in (r["doc"].get("gaps") or {})]
        fp = [r["doc"]["id"] for r in benign if rid in r["fired"]]
        lines.append(f"| `{rid}`<br>{names.get(rid, '')} | {rule['level']} | {', '.join(hit) or '-'} | "
                     f"{', '.join(gap) or '-'} | {', '.join(fp) or '-'} |")
    lines += ["", "## Scenarios", ""]
    for r in results:
        d = r["doc"]
        lines.append(f"### {d['id']} ({d['kind']})")
        lines.append("")
        lines.append(f"{d['title']}. {d['pattern']}")
        lines.append("")
        lines.append(f"- Events: {len(d['events'])}. Rules that fire: "
                     + (", ".join(f"`{x}`" for x in sorted(r["fired"])) or "none") + ".")
        for rid, why in (d.get("gaps") or {}).items():
            lines.append(f"- Gap, `{rid}`: {why}")
        for rid, why in (d.get("known_fp") or {}).items():
            lines.append(f"- False positive, `{rid}`: {why}")
        for ref in d.get("references") or []:
            lines.append(f"- Source: <{ref}>")
        lines.append("")
    lines += [
        "## Limits",
        "",
        "- The events are written by hand. They show the pattern of an attack, not a full real phone.",
        "- A rule that fires here can still miss a real attack that looks different.",
        "- A normal phone in the corpus is three typical set-ups, not all phones. Other false positives exist.",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="fail if docs/validation.md is not up to date")
    a = ap.parse_args()
    try:
        corpus = load_corpus()
    except CorpusError as err:
        print(err, file=sys.stderr)
        return 2
    rules = export_device_rules.export(REPO)["rules"]
    pack = json.loads((REPO / "iocs" / "farero-iocs.json").read_text(encoding="utf-8"))
    results, problems = run(corpus, rules, pack)
    # Every rule the phone runs tells the analyst how to investigate a hit and what fools it.
    for r in rules:
        doc = r.get("doc", {})
        for key in ("investigation", "falsepositives"):
            if not doc.get(key) and not (key == "falsepositives" and "correlation" in r):
                problems.append(f"{r['id']} ({doc.get('file')}): no '{key}'")
    for p in problems:
        print(p, file=sys.stderr)
    if problems:
        return 1
    text = render(results, rules, titles(REPO))
    if a.check:
        if not DOC.exists() or DOC.read_text(encoding="utf-8") != text:
            print(f"{DOC.relative_to(REPO)} is not up to date: run python3 scripts/validate.py", file=sys.stderr)
            return 1
    else:
        DOC.write_text(text, encoding="utf-8")
    print(f"{len(corpus)} scenarios, {len(rules)} rules: all expectations hold.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
