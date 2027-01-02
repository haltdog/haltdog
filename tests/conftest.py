from __future__ import annotations

import gc
import os

from pathlib import Path

import pytest

from haltdog import connections, hook, running


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture(autouse=True, scope="module")
def _what_earlier_tests_left_is_not_timed():
    """Late in a run Python's garbage collector walks some two million objects that the tests before left, a second or more
    each time, and a test with a time limit paid for it when that fell inside (GitHub, 0.5.4). They are put aside here."""
    gc.collect()
    gc.freeze()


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


_HOME = Path.home()


@pytest.fixture(autouse=True)
def _the_hook_leaves_this_computer_alone(monkeypatch):
    """A test that calls the hook without a data folder would leave a sign of life in the real one."""
    real = hook._seen
    monkeypatch.setattr(hook, "_seen", lambda *a: real(*a) if os.environ.get("HALTDOG_DATA_DIR") or Path.home() != _HOME else None)
