# SPDX-License-Identifier: EUPL-1.2
import copy
import json

import pytest

from conftest import REPO


def doc(mod, detection, logsource=None, **extra):
    d = {"_file": "t.yml", "title": "t", "level": "high",
         "logsource": logsource or {"product": "android", "service": "app_inventory"},
         "detection": detection}
    d.update(extra)
    return d


def test_ioc_exact_and_domain(export_mod):
    dns = export_mod.simple_rule(doc(export_mod, {
        "sel": {"dns_query|expand": "%farero_stalkerware_domain%"}, "condition": "sel"},
        {"product": "android", "category": "dns_query"}), "x")
    assert dns["tag"] == "DNS_QUERY"
    assert dns["ioc"] == {"dns_query": {"list": "farero_stalkerware_domain", "match": "domain"}}

    ip = export_mod.simple_rule(doc(export_mod, {
        "sel": {"dst_ip|expand": "%farero_stalkerware_ip%"}, "condition": "sel"},
        {"product": "android", "category": "network_connection"}), "y")
    assert ip["tag"] == "NETWORK_CONNECT"
    assert ip["ioc"] == {"dst_ip": {"list": "farero_stalkerware_ip", "match": "exact"}}


def test_booleans_null_and_not(export_mod):
    r = export_mod.simple_rule(doc(export_mod, {
        "sel": {"installer_package": None, "device_admin": True, "system_app": False},
        "flt": {"change": "removed"},
        "condition": "sel and not flt"}), "z")
    assert r == {"id": "z", "level": "high", "tag": "APP_INVENTORY", "not": {"change": "removed"},
                 "true": ["device_admin"], "false": ["system_app"], "null": ["installer_package"]}


def test_not_in_list_and_two_field_filter(export_mod):
    r = export_mod.simple_rule(doc(export_mod, {
        "sel": {"app_label": ["Signal"]},
        "flt": {"package_name": ["org.thoughtcrime.securesms", "com.example.real"]},
        "condition": "sel and not flt"}), "n")
    assert r["not_in"] == {"package_name": ["org.thoughtcrime.securesms", "com.example.real"]}
    # Sigma means "not (a and b)"; the phone cannot do that, so the export refuses it.
    with pytest.raises(export_mod.Unsupported):
        export_mod.simple_rule(doc(export_mod, {
            "sel": {"app_label": "x"}, "flt": {"change": "removed", "system_app": True},
            "condition": "sel and not flt"}), "m")


def test_string_modifiers(export_mod):
    r = export_mod.simple_rule(doc(export_mod, {
        "sel": {"dns_query|endswith": [".example", ".test"], "package_name|startswith": "com.x",
                "app_label|contains": "spy"}, "condition": "sel"},
        {"product": "android", "category": "dns_query"}), "m")
    assert r["endswith"] == {"dns_query": [".example", ".test"]}
    assert r["startswith"] == {"package_name": ["com.x"]}
    assert r["contains"] == {"app_label": ["spy"]}


@pytest.mark.parametrize("detection, logsource", [
    ({"sel": {"dns_query|re": "x"}, "condition": "sel"}, {"product": "android", "category": "dns_query"}),
    ({"sel": {"dns_query|expand": "a%b%"}, "condition": "sel"}, {"product": "android", "category": "dns_query"}),
    ({"sel": {"x": 1}, "condition": "sel or sel"}, {"product": "android", "service": "posture"}),
    ({"sel": {"x": 1}, "condition": "sel"}, {"product": "android", "service": "logcat"}),
    ({"sel": {"x": 1}, "condition": "sel"}, {"product": "android", "service": "security_log"}),
    ({"sel": {"tag": "OS_STARTUP"}, "condition": "sel"}, {"product": "android", "service": "posture"}),
    ({"sel": {"a": True}, "f": {"b": True}, "condition": "sel and not f"},
     {"product": "android", "service": "posture"}),
])
def test_unsupported(export_mod, detection, logsource):
    with pytest.raises(export_mod.Unsupported):
        export_mod.simple_rule(doc(export_mod, detection, logsource), "u")


def test_full_export_has_contract_ids(export_mod):
    pack = export_mod.export_iocs(REPO)
    out = export_mod.export(REPO, set(pack["lists"]))
    ids = [r["id"] for r in out["rules"]]
    assert ids == list(export_mod.DEVICE_RULES.values())
    assert len(ids) == len(set(ids))


def test_unknown_ioc_list_fails(export_mod):
    with pytest.raises(export_mod.Unsupported):
        export_mod.export(REPO, {"farero_stalkerware_pkg"})


def test_ioc_pack_check(export_mod):
    pack = json.loads((REPO / "iocs" / "farero-iocs.json").read_text(encoding="utf-8"))
    export_mod.check_ioc_pack(pack, REPO / "feeds")  # committed data is valid and in sync
    bad = copy.deepcopy(pack)
    bad["lists"]["farero_stalkerware_cert_sha1"]["entries"]["31a6ec"] = "X"
    with pytest.raises(export_mod.Unsupported):
        export_mod.check_ioc_pack(bad)
    bad = copy.deepcopy(pack)
    del bad["attribution"]
    with pytest.raises(export_mod.Unsupported):
        export_mod.check_ioc_pack(bad)
