# SPDX-License-Identifier: EUPL-1.2
import csv
import ipaddress
import json

import pytest
import yaml

from conftest import FIXTURES


# The fixture uses documentation addresses (RFC 5737 / RFC 3849), which are not "global".
# Treat them as public here, so the tests never hold a real address.
DOC_NETS = [ipaddress.ip_network(n) for n in ("198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


@pytest.fixture(autouse=True)
def doc_nets_are_public(echap_mod, monkeypatch):
    real = echap_mod.is_public
    monkeypatch.setattr(echap_mod, "is_public", lambda a: real(a) or any(
        a.version == n.version and a in n for n in DOC_NETS))


def lists_from_fixture(echap_mod):
    entries = yaml.safe_load((FIXTURES / "echap_ioc.yaml").read_text(encoding="utf-8"))
    with open(FIXTURES / "echap_samples.csv", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    return echap_mod.convert(entries, rows)


def test_convert(echap_mod):
    lists = lists_from_fixture(echap_mod)
    pkg = lists.entries("farero_stalkerware_pkg")
    assert pkg == {"com.alpha.spy": "AlphaSpy", "com.shared.pkg": "AlphaSpy / BetaWatch"}
    assert lists.entries("farero_stalkerware_cert_sha1") == {
        "31A6ECECD97CF39BC4126B8745CD94A7C30BF81C": "AlphaSpy"}
    assert lists.entries("farero_stalkerware_domain") == {
        "alpha-panel.example": "AlphaSpy", "alphaspy.example": "AlphaSpy",
        "beta.example": "BetaWatch", "c2.alphaspy.example": "AlphaSpy",
        "dl.alphaspy.example": "AlphaSpy"}
    # IP found in a domain list, "ip" key, IPv6. Private and CDN addresses are skipped.
    assert lists.entries("farero_stalkerware_ip") == {
        "198.51.100.20": "AlphaSpy", "203.0.113.7": "AlphaSpy", "2001:db8::1": "BetaWatch"}
    # Sample of an alias (AlphaTrack) kept and lower-cased; parental app and bad hash skipped.
    assert lists.entries("farero_known_bad_apk") == {
        "aaaa000000000000000000000000000000000000000000000000000000000001": "AlphaSpy",
        "bbbb000000000000000000000000000000000000000000000000000000000002": "BetaWatch"}
    kinds = {what for what, _, _ in lists.rejected}
    assert {"package", "certificate", "website: shared platform", "distribution: url",
            "c2 ip: not a public address", "c2 ip: shared CDN address",
            "sample: not a stalkerware family", "sample sha256"} <= kinds


def test_pack_format(echap_mod, export_mod, tmp_path):
    lists = lists_from_fixture(echap_mod)
    data = echap_mod.write(tmp_path, lists, "0" * 40)
    on_disk = json.loads((tmp_path / "iocs" / "farero-iocs.json").read_text(encoding="utf-8"))
    assert on_disk == data
    assert list(data["lists"]) == list(export_mod.IOC_LISTS)
    assert data["attribution"][0]["license"] == "CC-BY-4.0"
    assert data["attribution"][0]["commit"] == "0" * 40
    export_mod.check_ioc_pack(data, tmp_path / "feeds")
    feed = (tmp_path / "feeds" / "farero_stalkerware_domain").read_text(encoding="utf-8")
    assert feed.splitlines() == sorted(data["lists"]["farero_stalkerware_domain"]["entries"])
