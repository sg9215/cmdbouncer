"""Shared fixtures for the cmdbouncer test suite."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cmdbouncer.policy import load_policy  # noqa: E402


@pytest.fixture(scope="session")
def policy():
    return load_policy()


@pytest.fixture(scope="session")
def project_root(tmp_path_factory):
    d = tmp_path_factory.mktemp("projroot")
    return str(d)
