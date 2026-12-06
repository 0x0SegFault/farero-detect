# SPDX-License-Identifier: EUPL-1.2
import copy
import json

import pytest

from conftest import REPO, load_script


@pytest.fixture(scope="module")
def v():
    return load_script("validate")


@pytest.fixture(scope="module")
def setup(v):
    rules = v.export_device_rules.export(REPO)["rules"]
    pack = json.loads((REPO / "iocs" / "farero-iocs.json").read_text(encoding="utf-8"))
    return v.load_corpus(), rules, pack


def test_corpus_expectations_hold_and_every_rule_is_covered(v, setup):
    _, problems = v.run(*setup)
    assert problems == []


def test_validation_doc_is_up_to_date():
    import subprocess
    import sys

    r = subprocess.run([sys.executable, str(REPO / "scripts" / "validate.py"), "--check"], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_a_missed_attack_is_reported(v, setup):
    corpus, rules, pack = setup
    broken = copy.deepcopy(corpus)
    doc = next(d for d in broken if d["id"] == "attack_hidden_spy_powers")
    doc["events"][0]["launcher_visible"] = True
    _, problems = v.run(broken, rules, pack)
    assert any("attack_hidden_spy_powers" in p and "did not fire" in p for p in problems)


def test_a_new_false_positive_is_reported(v, setup):
    corpus, rules, pack = setup
    broken = copy.deepcopy(corpus)
    doc = next(d for d in broken if d["id"] == "benign_personal_phone")
    doc["events"].append({"tag": "OS_STARTUP", "verified_boot_state": "orange"})
    _, problems = v.run(broken, rules, pack)
    assert any("new false positives" in p and "farero_verified_boot_not_green" in p for p in problems)


def test_a_closed_gap_must_move_to_expect(v, setup):
    corpus, rules, pack = setup
    broken = copy.deepcopy(corpus)
    doc = next(d for d in broken if d["id"] == "attack_sideload_by_file")
    doc["events"][0]["installer_package"] = None
    _, problems = v.run(broken, rules, pack)
    assert any("move them to expect" in p for p in problems)


def test_correlation_needs_the_count_inside_the_window(v, setup):
    _, rules, pack = setup
    brute = [r for r in rules if r["id"] == "farero_keyguard_bruteforce"]
    fail = {"tag": "KEYGUARD_DISMISS_AUTH_ATTEMPT", "outcome": "failure"}
    close = [dict(fail, timestamp=f"2026-01-02T10:0{i}:00Z") for i in range(5)]
    spread = [dict(fail, timestamp=f"2026-01-02T1{i}:00:00Z") for i in range(5)]
    assert v.fired(brute, v.envelope(close), pack) == {"farero_keyguard_bruteforce"}
    assert v.fired(brute, v.envelope(spread), pack) == set()


def test_bad_scenario_is_refused(v, tmp_path):
    (tmp_path / "x.yml").write_text("id: y\nkind: attack\nevents: [{tag: OS_STARTUP}]\n")
    with pytest.raises(v.CorpusError, match="file name"):
        v.load_corpus(tmp_path)
    (tmp_path / "x.yml").write_text("id: x\nkind: benign\nevents: [{tag: OS_STARTUP}]\nexpect: [a]\n")
    with pytest.raises(v.CorpusError, match="known_fp"):
        v.load_corpus(tmp_path)
