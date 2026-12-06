# SPDX-License-Identifier: EUPL-1.2
import json
import zipfile

import pytest

from conftest import FIXTURES, REPO, load_script

TEXT = (FIXTURES / "bugreport" / "bugreport-example.txt").read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def br():
    return load_script("bugreport_hunt")


@pytest.fixture(scope="module")
def events(br):
    return br.parse(TEXT, br.load_parsers())


def app(events, package):
    return next(e for e in events if e.get("package_name") == package)


def test_every_parser_in_the_repo_is_valid(br):
    ids = [p["id"] for p in br.load_parsers()]
    assert len(ids) == len(set(ids)) and ids


def test_sections_split_on_both_header_kinds(br):
    sections = br.split_sections(TEXT)
    assert "SYSTEM PROPERTIES" in sections
    assert "DUMP OF SERVICE package:" in sections
    # The duration line ends a section: nothing after it is kept.
    assert not any("duration" in line for lines in sections.values() for line in lines)


def test_one_inventory_event_per_app_with_the_lookups(events):
    inv = [e for e in events if e["tag"] == "APP_INVENTORY"]
    assert [e["package_name"] for e in inv] == ["com.example.helper", "com.example.notes", "com.example.system"]
    helper = app(events, "com.example.helper")
    assert helper["source"] == "bugreport"
    assert helper["timestamp"] == "2026-01-02T03:04:05"
    assert helper["device_admin"] is True
    assert helper["accessibility_service"] is True
    assert helper["notification_listener"] is False
    assert helper["installer_package"] is None
    assert helper["system_app"] is False
    assert helper["version_code"] == 7
    notes = app(events, "com.example.notes")
    assert notes["installer_package"] == "org.fdroid.fdroid"
    assert notes["notification_listener"] is True and notes["device_admin"] is False
    assert app(events, "com.example.system")["system_app"] is True


def test_posture_from_properties_and_settings(events):
    (p,) = [e for e in events if e["tag"] == "DEVICE_POSTURE"]
    assert p["security_patch"] == "2025-12-05"
    assert p["verified_boot_state"] == "green"
    assert p["adb_enabled"] is True and p["developer_options"] is True and p["auto_time"] is True


def test_events_follow_the_event_model_schema(events):
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads((REPO / "schema" / "android-event.schema.json").read_text())
    for e in events:
        jsonschema.validate(e, schema)


def test_rules_and_iocs_fire_like_on_the_phone(br, events):
    rules = br.default_rules()
    pack = {"lists": {"farero_stalkerware_pkg": {"type": "package",
                                                 "entries": {"com.example.notes": "ExampleSpy"}}}}
    alerts = {(a["rule_id"], a["package_name"]): a for a in br.hunt(events, rules, pack)}
    assert ("farero_app_sideloaded_admin", "com.example.helper") in alerts
    assert ("farero_posture_adb_enabled", None) in alerts
    assert alerts[("farero_app_stalkerware_package", "com.example.notes")]["rule_detail"] == "ExampleSpy"
    # A system app or an app from a store is not "sideloaded".
    assert ("farero_app_sideloaded_admin", "com.example.system") not in alerts
    assert ("farero_app_sideloaded_admin", "com.example.notes") not in alerts


def test_domain_iocs_match_subdomains(br):
    idx = br.IocIndex({"lists": {"d": {"type": "domain", "entries": {"*.Example.com.": "X"}}}})
    assert idx.match("d", "a.b.example.com", "domain") == "X"
    assert idx.match("d", "example.org", "domain") is None


def test_reads_a_zip_with_main_entry(br, tmp_path):
    z = tmp_path / "br.zip"
    with zipfile.ZipFile(z, "w") as f:
        f.writestr("main_entry.txt", "bugreport-x.txt")
        f.writestr("bugreport-x.txt", TEXT)
        f.writestr("FS/data/other.txt", "noise")
    assert br.read_text(z) == TEXT


def test_bad_parser_is_refused(br, tmp_path):
    (tmp_path / "bad.yml").write_text("id: x\nkind: records\nsection: s\n")
    with pytest.raises(br.ParserError):
        br.load_parsers(tmp_path)


def test_extra_packs_are_merged_with_the_bundled_one(br, tmp_path):
    extra = tmp_path / "mine.json"
    extra.write_text(json.dumps({"lists": {"farero_feed_package": {
        "type": "package", "entries": {"com.example.helper": "ExampleFamily"}}}}))
    pack = br.merge_packs([REPO / "iocs" / "farero-iocs.json", extra])
    assert pack["lists"]["farero_feed_package"]["entries"] == {"com.example.helper": "ExampleFamily"}
    assert pack["lists"]["farero_stalkerware_pkg"]["entries"]
    events = br.parse(TEXT, br.load_parsers())
    hits = [a for a in br.hunt(events, br.default_rules(), pack) if a["rule_id"] == "farero_app_feed_package"]
    assert [(a["package_name"], a["rule_detail"]) for a in hits] == [("com.example.helper", "ExampleFamily")]
