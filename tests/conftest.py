from __future__ import annotations

import os

import pytest


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture(autouse=True)
def _environment_left_as_it_was():
    """Haltdog takes over a saved proxy by writing os.environ itself, and monkeypatch does not undo that: the tests
    after it ran behind a proxy that isn't there. What a test leaves in the environment goes away with it."""
    before = dict(os.environ)
    yield
    for var in os.environ.keys() - before.keys():
        del os.environ[var]
    os.environ.update(before)
