from __future__ import annotations

import os

import pytest

from haltdog import connections, running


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


@pytest.fixture(autouse=True)
def _connected_tools_answer(request, monkeypatch):
    """Setup tries each tool it connected and takes back what fails; most tests have no Haltdog listening. A test
    marked ``real_signal`` does."""
    if "real_signal" not in request.keywords:
        monkeypatch.setattr(connections, "verify", lambda data_dir, home, tools: {})


@pytest.fixture(autouse=True)
def _no_agents_of_this_computer(monkeypatch):
    """The office shows the agent programs that run on the computer: in a test, only those the test names."""
    monkeypatch.setattr(running, "processes", lambda: [])
