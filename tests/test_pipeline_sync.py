# SPDX-License-Identifier: EUPL-1.2
"""android.py (plugin form) must stay the same as the YAML pipelines."""
import importlib.util

import pytest
import yaml

from conftest import REPO

pytest.importorskip("sigma.processing.pipeline")


def _py():
    spec = importlib.util.spec_from_file_location("farero_android", REPO / "sigma" / "pipeline" / "android.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _items(name):
    return yaml.safe_load((REPO / "sigma" / "pipeline" / name).read_text(encoding="utf-8"))["transformations"]


def test_field_map_matches_yaml():
    yml = next(t for t in _items("android.yml") if t["id"] == "farero_android_fields")
    assert _py().FIELD_MAP == yml["mapping"]


def test_source_conditions_match_yaml():
    py = {i.identifier: i.transformation.conditions for i in _py().android_pipeline().items[1:]}
    yml = {t["id"]: t["conditions"] for t in _items("android.yml") if t["type"] == "add_condition"}
    assert py == yml


def test_ioc_lookups_match_yaml():
    yml = _items("android-ioc-splunk.yml")[0]["mapping"]
    assert _py().IOC_LOOKUPS == yml
