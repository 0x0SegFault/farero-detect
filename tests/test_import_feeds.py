# SPDX-License-Identifier: EUPL-1.2
"""STIX and MISP importers -> farero_feed_* lists (tiny fixtures, documentation values)."""
import ipaddress
import json

import pytest

import iocpack
from conftest import FIXTURES, load_script

DOC_NETS = [ipaddress.ip_network(n) for n in ("198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


@pytest.fixture(autouse=True)
def doc_nets_are_public(monkeypatch):
    # Documentation addresses are not "global"; treat them as public so no real address is needed.
    real = iocpack.is_public
    monkeypatch.setattr(iocpack, "is_public", lambda a: real(a) or any(
        a.version == n.version and a in n for n in DOC_NETS))


@pytest.fixture(scope="module")
def stix():
    return load_script("import_stix")


@pytest.fixture(scope="module")
def misp():
    return load_script("import_misp")


def test_stix(stix):
    bundle = json.loads((FIXTURES / "stix_bundle.json").read_text(encoding="utf-8"))
    b = stix.convert(bundle, "fallback")
    assert b.entries("domain") == {"c2.examplespy.example": "ExampleSpy", "lone.example": "Lone indicator",
                                   "panel.example": "ExampleSpy"}
    assert b.entries("ip") == {"198.51.100.9": "ExampleSpy", "2001:db8::5": "ExampleSpy",
                               "203.0.113.5": "ExampleSpy"}
    assert b.entries("package") == {"com.example.spy": "ExampleSpy"}
    assert b.entries("apk_sha256") == {"abcdef" + "0" * 57 + "1": "ExampleSpy"}
    assert b.entries("cert_sha1") == {"AABBCCDDEEFF00112233445566778899AABBCCDD": "ExampleSpy"}
    assert b.entries("cert_sha256") == {"0" * 62 + "FF": "ExampleSpy"}
    kinds = {why for why, _, _ in b.rejected}
    assert {"indicator revoked", "indicator expired", "ip: network range",
            "pattern not used: email-addr:value", "domain: shared platform"} <= kinds


def test_misp_feed_dir(misp):
    b = misp.convert(misp.read_paths([FIXTURES / "misp_feed"]))
    assert b.entries("domain") == {
        "app-backend.example": "ExampleSpy", "c2.examplespy.example": "ExampleSpy",
        "dl.example": "ExampleSpy", "relay.example": "ExampleSpy",
        "tagged.example": "OtherSpy", "upload.examplespy.example": "ExampleSpy"}
    assert b.entries("ip") == {"198.51.100.30": "ExampleSpy", "203.0.113.40": "ExampleSpy"}
    assert b.entries("package") == {"com.example.misp": "ExampleSpy"}
    assert set(b.entries("apk_sha256")) == {"abcdef" + "0" * 57 + n for n in "234"}
    assert set(b.entries("cert_sha1")) == {"11223344556677889900AABBCCDDEEFF11223344",
                                           "FFEEDDCCBBAA99887766554433221100FFEEDDCC"}
    assert set(b.entries("cert_sha256")) == {"00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF"}
    kinds = {why for why, _, _ in b.rejected}
    assert {"ip: not a public address", "type not used: email-src"} <= kinds


def test_misp_all_and_restsearch(misp):
    b = misp.convert(misp.read_paths([FIXTURES / "misp_feed"]), all_attrs=True)
    assert "notids.example" in b.entries("domain")
    assert "deleted.example" not in b.entries("domain")
    r = misp.convert(misp.read_paths([FIXTURES / "misp_restsearch.json"]))
    assert r.entries("domain") == {"rest.example": "RestSearch event"}
    assert r.entries("ip") == {"198.51.100.77": "RestSpy"}


def test_pack_is_contract_format(misp, export_mod, tmp_path):
    b = misp.convert(misp.read_paths([FIXTURES / "misp_feed"]))
    pack = iocpack.make_pack(b.lists(), [{"name": "test", "license": "CC0-1.0"}], tmp_path)
    assert list(pack["lists"]) == list(iocpack.FEED_LISTS)
    export_mod.check_ioc_pack(pack, required=iocpack.FEED_LISTS)
    with pytest.raises(export_mod.Unsupported):
        export_mod.check_ioc_pack(pack)  # the bundled pack needs the Echap lists too
    iocpack.write_feeds(tmp_path / "feeds", pack["lists"])
    assert (tmp_path / "feeds" / "farero_feed_package").read_text() == "com.example.misp\n"
