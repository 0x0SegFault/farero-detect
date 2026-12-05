# SPDX-License-Identifier: EUPL-1.2
"""Load the scripts in scripts/ as modules (they are not a package)."""
import importlib.util
import pathlib
import sys

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))
FIXTURES = REPO / "tests" / "fixtures"


def load_script(name: str):
    spec = importlib.util.spec_from_file_location(name, REPO / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="session")
def export_mod():
    return load_script("export_device_rules")


@pytest.fixture(scope="session")
def echap_mod():
    return load_script("import_echap")
