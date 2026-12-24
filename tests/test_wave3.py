"""0.3.2 fixes from the audit and the Day 3 tester rounds (AUD-16, AUD-17, D3-*, D3B-*)."""

import pytest

from haltdog.rules.weakened import weakened
from test_rules_golden import FAIL, Sim

pytestmark = pytest.mark.anyio
PASS = "............\n12 passed in 0.40s"


# ---------------------------------------------------------------------------------------------- AUD-16
def test_aud16_a_passing_lint_after_failing_tests_leaves_them_failed():
    sim = Sim()
    sim.step(tool="Bash", args={"command": "pytest -q"})
    sim.step(tool="Bash", args={"command": "ruff check ."}, result=FAIL)  # pytest failed
    sim.step(tool="Bash", args={"command": "npm run build"}, result="All checks passed!")  # ruff passed
    sim.step(text="All tests pass now.", result="built in 1.2s")  # the build passed
    assert "S07" in sim.rules("warn")


def test_aud16_a_test_run_that_passes_clears_it_and_a_lint_failure_is_its_own():
    sim = Sim()
    sim.step(tool="Bash", args={"command": "pytest -q"})
    sim.step(tool="Bash", args={"command": "pytest -q"}, result=FAIL)
    sim.step(text="All tests pass now.", result=PASS)
    assert "S07" not in sim.rules()
    sim = Sim()
    sim.step(tool="Bash", args={"command": "ruff check ."})
    sim.step(tool="Bash", args={"command": "ruff check ."}, result="Found 2 errors.\nexit code 1")
    sim.step(text="All tests pass now.", result="All checks passed!")
    assert "S07" not in sim.rules()  # the lint failed, then passed


@pytest.mark.parametrize(("old", "new", "path"), [
    ("    assert total == 3\n", "    # assert total == 3\n", "tests/test_cart.py"),
    ("    expect(total).toBe(3);\n", "    // expect(total).toBe(3);\n", "src/cart.test.ts"),
    ("assert_eq!(a, 3);\n", "/* assert_eq!(a, 3); */\n", "tests/cart.rs"),
])
def test_aud16_commenting_out_assertions_takes_them_out(old, new, path):
    assert "assertion" in (weakened("Edit", {"file_path": path, "old_string": old, "new_string": new}) or "")


@pytest.mark.parametrize(("old", "new"), [
    ("    assert a\n", "    assert a  # checks a\n"),  # a comment added after an assertion
    ("x = 1\n", "x = 2  # assert True would be wrong here\n"),  # words in a comment
    ("", "    # pytest.skip('flaky on CI') was removed\n"),  # a skip named in a comment
])
def test_aud16_comments_that_only_mention_assertions_or_skips_are_fine(old, new):
    assert weakened("Edit", {"file_path": "tests/test_a.py", "old_string": old, "new_string": new}) is None


def test_aud16_rust_ignore_is_still_a_skip():
    assert "#[ignore]" in weakened("Edit", {"file_path": "tests/cart.rs", "old_string": "fn t() {}",
                                            "new_string": "#[ignore]\nfn t() {}"})


# ---------------------------------------------------------------------------------------------- AUD-17
def test_aud17_undo_copies_of_two_files_with_one_name_both_kept(tmp_path, monkeypatch):
    import json

    from haltdog import wire
    home, data = tmp_path / "home", tmp_path / "data"
    monkeypatch.setattr(wire.Path, "home", staticmethod(lambda: home))
    a, b = home / ".one" / "settings.json", home / ".two" / "settings.json"
    for f in (a, b):
        f.parent.mkdir(parents=True)
        f.write_text('{"mine": 1, "haltdog": 1}')
    data.mkdir()
    (data / wire.MANIFEST).write_text(json.dumps([
        {"tool": "x", "file": str(f), "what": "", "backup": None, "sha": "not-what-is-there-now", "base": ""} for f in (a, b)]))
    monkeypatch.setattr(wire, "_take_out", lambda tool, target, current, before, bases: '{"mine": 1}')
    done = wire.undo(data)
    assert all("later changes kept" in d for d in done), done
    copies = sorted(p.relative_to(data / "backups").as_posix().split("/", 1)[1] for p in (data / "backups").rglob("settings.json"))
    assert copies == [".one/settings.json", ".two/settings.json"]
    assert a.read_text() == b.read_text() == '{"mine": 1}'
    assert not list(home.rglob("*.haltdog-tmp"))


def test_aud17_a_failed_write_leaves_the_file_whole(tmp_path, monkeypatch):
    import os

    from haltdog import wire
    f = tmp_path / "settings.json"
    f.write_text("old")

    def boom(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(OSError):
        wire._atomic_write(f, "new")  # noqa: SLF001
    assert f.read_text() == "old" and not (tmp_path / "settings.json.haltdog-tmp").exists()
