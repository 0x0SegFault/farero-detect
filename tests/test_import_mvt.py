# SPDX-License-Identifier: EUPL-1.2
import json
import shutil

from conftest import FIXTURES, load_script


def test_merges_every_stix_file_of_a_folder(tmp_path):
    mvt = load_script("import_mvt")
    (tmp_path / "a").mkdir()
    shutil.copy(FIXTURES / "stix_bundle.json", tmp_path / "a" / "one.stix2")
    shutil.copy(FIXTURES / "stix_bundle.json", tmp_path / "two.stix2")
    bundles = mvt.bundles_from_dir(tmp_path)
    assert [p for p, _ in bundles] == ["a/one.stix2", "two.stix2"]
    one = mvt.merge(bundles[:1])
    both = mvt.merge(bundles)
    assert both.count() == one.count() > 0


def test_shipped_pack_is_mit_and_uses_the_feed_lists():
    pack = json.loads((FIXTURES.parent.parent / "iocs" / "mvt-indicators.json").read_text(encoding="utf-8"))
    assert pack["attribution"][0]["license"] == "MIT"
    assert set(pack["lists"]) <= {"farero_feed_domain", "farero_feed_ip", "farero_feed_package",
                                  "farero_feed_cert_sha1", "farero_feed_cert_sha256", "farero_feed_apk_sha256"}
    assert sum(len(lst["entries"]) for lst in pack["lists"].values()) > 1000
