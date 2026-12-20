"""Keep runtime dependency ranges in pyproject.toml correct."""

from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib

import pytest
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

ROOT = Path(__file__).resolve().parents[1]


def declared_requirements():
    with (ROOT / "pyproject.toml").open("rb") as source:
        project = tomllib.load(source)["project"]
    requirements = [Requirement(value) for value in project["dependencies"]]
    return {canonicalize_name(req.name): req.specifier for req in requirements}


def test_package_declares_all_direct_runtime_dependencies():
    assert set(declared_requirements()) == {"cryptography", "pyyaml"}


@pytest.mark.parametrize(
    "name,minimum,obsolete,next_breaking",
    [
        ("cryptography", "50.0.2", "44.0.1", "51.0.0"),
        ("pyyaml", "6.0.3", "5.0", "7.0"),
    ],
)
def test_supported_ranges_exclude_old_and_untested_versions(
    name, minimum, obsolete, next_breaking
):
    specifier = declared_requirements()[name]
    assert minimum in specifier
    assert obsolete not in specifier
    assert next_breaking not in specifier
