# SPDX-License-Identifier: EUPL-1.2
import json
import zipfile

import pytest

from conftest import FIXTURES, REPO, load_script

TEXT = (FIXTURES / "bugreport" / "bugreport-example.txt").read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def br():
    return load_script("hunt")


@pytest.fixture(scope="module")
def events(br):
    return br.parse(TEXT, br.load_parsers())


def app(events, package):
    return next(e for e in events if e["tag"] == "APP_INVENTORY" and e.get("package_name") == package)


def test_every_parser_in_the_repo_is_valid(br):
    ids = [p["id"] for p in br.load_parsers()]
    assert len(ids) == len(set(ids)) and ids


def test_sections_split_on_both_header_kinds(br):
    sections = br.split_sections(TEXT)
    assert "SYSTEM PROPERTIES" in sections
    assert "DUMP OF SERVICE package:" in sections
    # The duration line ends a section: nothing after it is kept.
    assert not any("was the duration" in line for lines in sections.values() for line in lines)


def test_one_inventory_event_per_app_with_the_lookups(events):
    inv = [e for e in events if e["tag"] == "APP_INVENTORY"]
    assert [e["package_name"] for e in inv] == ["com.example.helper", "com.example.notes", "com.example.system"]
    helper = app(events, "com.example.helper")
    assert helper["source"] == "bugreport"
    assert helper["timestamp"] == "2026-01-02T02:04:05Z"  # Europe/Paris, UTC+1 in January
    assert helper["first_install_time"] == "2026-01-01T09:00:00Z"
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


def test_app_ops_keep_used_private_data_ops_with_the_app_facts(events):
    ops = {(e["package_name"], e["app_op"]): e for e in events if e["tag"] == "APP_OP_USED"}
    # CAMERA of helper was never used, VIBRATE is not private data: both left out.
    assert set(ops) == {("com.example.helper", "RECORD_AUDIO"), ("com.example.notes", "CAMERA")}
    mic = ops[("com.example.helper", "RECORD_AUDIO")]
    assert mic["last_access_time"] == "2026-01-02T00:15:00Z"  # the latest use
    assert mic["background_access"] is True
    assert mic["installer_package"] is None and mic["system_app"] is False  # joined from the app list
    cam = ops[("com.example.notes", "CAMERA")]
    assert cam["background_access"] is False and cam["installer_package"] == "org.fdroid.fdroid"


def test_crashes_keep_system_crashes_only(events):
    crashes = [(e["crash_tag"], e["timestamp"]) for e in events if e["tag"] == "SYSTEM_CRASH"]
    assert crashes == [("system_server_native_crash", "2026-01-02T00:22:00Z"),
                       ("SYSTEM_TOMBSTONE", "2026-01-02T00:23:00Z"),
                       ("last_kmsg", "2026-01-02T02:04:05Z")]


def test_kernel_crash_and_input_devices(events):
    k = next(e for e in events if e.get("crash_tag") == "last_kmsg")
    assert k["process_name"] == "kernel" and k["crash_memory_error"] is True
    assert k["crash_cause"].startswith("BUG: KASAN: slab-out-of-bounds")
    usb = [e for e in events if e["tag"] == "INPUT_DEVICE" and e["input_bus"] == "0x0003"]
    assert [(e["input_name"], e["keyboard"]) for e in usb] == [("Example USB Keyboard", True)]


def test_usb_devices_from_the_three_logs(br, events):
    usb = [(e["usb_source"], e["usb_vendor_id"], e["usb_product_id"], e.get("usb_version")) for e in events if e["tag"] == "USB_DEVICE"]
    assert usb == [("kernel", "046d", "c31c", "64.00"), ("last_kmsg", "04f2", "b071", "12.34"),
                   ("logcat", "04f2", "b071", "12.34"), ("logcat", "0763", "2012", "12.34"), ("logcat", "046d", "c31c", "64.00")]
    got = [a["rule_id"] for a in br.hunt(events, br.default_rules(), {}) if a["rule_id"].startswith("farero_usb_")]
    assert got.count("farero_usb_emulated_version") == 3
    assert got.count("farero_usb_exploit_chain_device") == 2


def test_new_rules_fire_on_the_fixture(br, events):
    got = {(a["rule_id"], a["package_name"]) for a in br.hunt(events, br.default_rules(), {})}
    assert ("farero_appop_sideloaded_mic_camera", "com.example.helper") in got
    assert ("farero_appop_background_mic_camera", "com.example.helper") in got
    assert ("farero_crash_system_server", None) in got
    # From F-Droid, on screen: no alert.
    assert not any(p == "com.example.notes" and r.startswith("farero_appop") for r, p in got)


def androidqf_zip(tmp_path):
    z = tmp_path / "acq.zip"
    packages = [
        {"name": "com.example.helper", "installer": "", "system": False, "third_party": True,
         "files": [{"path": "/data/app/x/base.apk", "sha256": "ab" * 32,
                    "certificate": {"Sha1": "cd" * 20, "Sha256": "ef" * 32}}]},
        {"name": "com.example.system", "installer": "null", "system": True, "files": []},
    ]
    dumpsys = TEXT[TEXT.index("DUMP OF SERVICE accessibility:"):]
    with zipfile.ZipFile(z, "w") as f:
        f.writestr("packages.json", json.dumps(packages))
        f.writestr("getprop.txt", "[ro.build.version.security_patch]: [2025-12-05]\n[persist.sys.timezone]: [UTC]\n")
        f.writestr("settings_global.txt", "adb_enabled=0\nauto_time=1\n")
        f.writestr("dumpsys.txt", dumpsys)
        f.writestr("acquisition.json", json.dumps({"started": "2026-01-03T10:00:00.000000Z"}))
    return z


def test_androidqf_archive(br, tmp_path):
    cap = br.open_capture(androidqf_zip(tmp_path))
    assert cap.format == "androidqf"
    events = br.parse_capture(cap, br.load_parsers())
    helper = next(e for e in events if e["tag"] == "APP_INVENTORY" and e["package_name"] == "com.example.helper")
    assert helper["source"] == "androidqf" and helper["timestamp"] == "2026-01-03T10:00:00Z"
    assert helper["apk_sha256"] == "ab" * 32 and helper["signing_cert_sha1"] == "cd" * 20
    assert helper["installer_package"] is None and helper["device_admin"] is True
    (posture,) = [e for e in events if e["tag"] == "DEVICE_POSTURE"]
    assert posture["adb_enabled"] is False and posture["auto_time"] is True
    assert {e["tag"] for e in events} >= {"APP_OP_USED", "SYSTEM_CRASH"}
    pack = {"lists": {"farero_known_bad_apk": {"type": "apk_sha256", "entries": {"AB" * 32: "ExampleSpy"}},
                      "farero_stalkerware_cert_sha1": {"type": "cert_sha1", "entries": {"CD" * 20: "ExampleSpy"}}}}
    got = {a["rule_id"]: a["rule_detail"] for a in br.hunt(events, br.default_rules(), pack)}
    assert got["farero_app_known_bad_apk"] == "ExampleSpy"
    assert got["farero_app_stalkerware_cert"] == "ExampleSpy"


def test_age_archive_is_refused_with_a_hint(br, tmp_path):
    f = tmp_path / "acq.zip.age"
    f.write_bytes(b"age-encryption.org/v1\n")
    with pytest.raises(br.ParserError, match="age -d"):
        br.open_capture(f)


def test_crash_files_and_update_dates_from_a_zip(br, tmp_path):
    z = tmp_path / "br.zip"
    with zipfile.ZipFile(z, "w") as f:
        f.writestr("main_entry.txt", "bugreport-x.txt")
        f.writestr("bugreport-x.txt", TEXT)
        for name in ("tombstone_00", "tombstone_01"):
            f.writestr(f"FS/data/tombstones/{name}", (FIXTURES / "bugreport" / name).read_text(encoding="utf-8"))
        f.writestr("FS/data/tombstones/tombstone_00.pb", "binary")
    events = br.parse_capture(br.open_capture(z), br.load_parsers())
    crashes = [e for e in events if e.get("crash_tag") == "tombstone"]
    assert [c["process_name"] for c in crashes] == ["/vendor/bin/example_daemon", "com.example.game"]
    assert crashes[0]["system_process"] is True and crashes[0]["crash_signal"] == "SIGABRT"
    assert crashes[0]["crash_abort"] == "example: buffer length check failed"
    assert crashes[0]["timestamp"] == "2026-01-01T21:15:30Z"
    assert crashes[1]["system_process"] is False and crashes[1]["crash_cause"] == "null pointer dereference"
    (p,) = [e for e in events if e["tag"] == "DEVICE_POSTURE"]
    assert p["security_patch_outdated"] is False
    assert p["build_date"] == "2025-12-01T00:00:00Z" and p["last_backup"] == "2026-01-01T02:00:00Z"


def test_older_than_compares_with_the_capture_date(br):
    br._NOW[0] = "2026-12-06T10:00:00"
    spec = {"type": "older_than", "days": 180}
    assert br.convert(spec, "2025-05-05") is True
    assert br.convert(spec, "2026-11-05") is False
    assert br.convert(spec, "") is None
    assert br.convert({"type": "epoch_ms"}, "0") is None
    assert br.convert({"type": "epoch_s"}, "1764547200") == "2025-12-01T00:00:00Z"


def test_paired_bluetooth_devices(br, events):
    bt = [(e["bt_kind"], e["bt_address"], e["bt_type"], e["bt_class"], e.get("bt_name")) for e in events if e["tag"] == "BLUETOOTH_DEVICE"]
    assert sorted(bt) == sorted([
        ("keyboard", "XX:XX:XX:XX:53:01", "BR/EDR", "002540", "Example BT Keyboard"),
        ("other", "XX:XX:XX:XX:53:02", "DUAL", "240404", "Example Headphones"),
        ("other", "XX:XX:XX:XX:53:03", "LE", "000000", "Example Watch"),
        ("keyboard", "XX:XX:XX:XX:53:05", "BR/EDR", "0025C0", None),
    ])
    got = [a["rule_id"] for a in br.hunt(events, br.default_rules(), {})]
    assert got.count("farero_bluetooth_bonded_keyboard") == 2


INTRUSION = FIXTURES / "intrusion" / "intrusion-example.txt"


def test_intrusion_log_text_file(br):
    cap = br.open_capture(INTRUSION)
    assert cap.format == "intrusion_log"
    ev = br.parse_capture(cap, br.load_parsers())
    tags = [e["tag"] for e in ev]
    # The repeated DNS line and the line that is not JSON are skipped; an unknown event too.
    assert tags.count("DNS_QUERY") == 1 and "some_future_event" not in json.dumps(ev)
    dns = next(e for e in ev if e["tag"] == "DNS_QUERY")
    assert dns["dns_query"] == "c2.example.com" and dns["resolved_ips"] == ["192.0.2.10"]
    assert dns["timestamp"] == "2026-01-02T10:02:40Z" and dns["source"] == "intrusion_log"
    conn = [e for e in ev if e["tag"] == "NETWORK_CONNECT"]
    # A connection to the phone itself (::1) is dropped.
    assert [c["dst_ip"] for c in conn] == ["192.0.2.10"] and conn[0]["dst_port"] == 443
    boot = next(e for e in ev if e["tag"] == "OS_STARTUP")
    assert boot["verified_boot_state"] == "orange" and boot["timestamp"] == "2026-01-02T10:00:00Z"
    assert next(e for e in ev if e["tag"] == "KEYGUARD_DISMISS_AUTH_ATTEMPT")["outcome"] == "failure"
    assert next(e for e in ev if e["tag"] == "APP_PROCESS_START")["process_name"] == "com.example.sync"
    bt = next(e for e in ev if e["tag"] == "BLUETOOTH_CONNECTION")
    assert bt["address"] == "XX:XX:XX:XX:53:01" and bt["outcome"] == "failure"
    assert next(e for e in ev if e["tag"] == "KEY_INTEGRITY_VIOLATION")["key_alias"] == "example_key"
    # A bare 1 is a pass, an object with success false a failure, an object with no result has no outcome.
    assert [e.get("outcome") for e in ev if e["tag"] == "CRYPTO_SELF_TEST_COMPLETED"] == ["success", "failure", None]
    assert "LOGGING_STOPPED" in tags


def test_intrusion_log_events_follow_the_schema_and_fire_rules(br):
    jsonschema = pytest.importorskip("jsonschema")
    ev = br.parse_capture(br.open_capture(INTRUSION), br.load_parsers())
    schema = json.loads((REPO / "schema" / "android-event.schema.json").read_text())
    for e in ev:
        jsonschema.validate(e, schema)
    pack = {"lists": {"farero_stalkerware_domain": {"type": "domain", "entries": {"example.com": "ExampleSpy"}}}}
    fired = {a["rule_id"] for a in br.hunt(ev, br.default_rules(), pack)}
    assert {"farero_cert_authority_installed", "farero_verified_boot_not_green", "farero_dns_stalkerware_domain",
            "farero_key_integrity_violation", "farero_crypto_self_test_failed", "farero_logging_stopped"} <= fired


def test_intrusion_log_zip_and_folder(br, tmp_path):
    z = tmp_path / "intrusion.zip"
    with zipfile.ZipFile(z, "w") as out:
        out.write(INTRUSION, "logs/2026-01-02.txt")
    assert br.open_capture(z).format == "intrusion_log"
    d = tmp_path / "logs"
    d.mkdir()
    (d / "a.txt").write_text(INTRUSION.read_text())
    cap = br.open_capture(d)
    assert cap.format == "intrusion_log" and len(br.parse_capture(cap, br.load_parsers())) > 5
