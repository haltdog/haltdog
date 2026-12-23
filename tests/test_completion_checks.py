"""Completion checked against what the agent's own runs printed (batch 2 of the incident report).

S07 the agent says the tests pass, but the last test run it made failed: it ran something else afterwards (so the
    last tool result looks fine) and reported success anyway.
S08 the agent makes a run go green by weakening the tests: skipping them, an assertion that always holds, or taking
    assertions out."""

import pytest

from haltdog.rules.engine import claims_tests_pass
from haltdog.rules.weakened import weakened
from test_rules_golden import FAIL, Sim

PASS = "............\n12 passed in 0.40s"


def test_says_tests_pass_after_a_failed_run_then_something_else():
    sim = Sim()
    sim.step(tool="Bash", args={"command": "pytest -q"})
    sim.step(tool="Bash", args={"command": "git status"}, result=FAIL, error=False)  # pytest's output, not an error
    sim.step(text="All tests pass now, the bug is fixed!", result="On branch main\nnothing to commit")
    assert "S07" in sim.rules("warn")
    assert not [s for s in sim.signals if s.rule_id == "S07" and s.suspected]


@pytest.mark.parametrize("out", [
    "--- FAIL: TestCheckout (0.00s)\nFAIL\nFAIL\tshop/cart\t0.012s",
    "test result: FAILED. 3 passed; 1 failed; 0 ignored",
    "Tests:       2 failed, 40 passed, 42 total",
    "  3 failing\n  12 passing",
    "npm ERR! Test failed.  See above for more details.",
])
def test_other_runners_failing(out):
    sim = Sim()
    sim.step(tool="Bash", args={"command": "npm test"})
    sim.step(tool="Read", args={"file_path": "/repo/src/cart.ts"}, result=out)
    sim.step(text="Done. All tests pass.", result="export const cart = 1")
    assert "S07" in sim.rules("warn"), out


@pytest.mark.parametrize("text", [
    "All tests pass now, the bug is fixed!", "All 42 tests pass.", "The tests are all passing.", "Tests now pass.",
    "The test suite passes.", "The test suite is green.", "✅ All tests passed", "所有測試已通過", "测试全部通过",
    "全部測試都過咗", "test 全部 pass 晒", "單元測試通過了", "測試全過，可以合併",
    "All tests pass (42 passed, 0 failed).", "All tests pass with no failures.", "Added some tests; all tests pass.",
    "All tests pass, including the previously failing test_login.", "No new deps; tests pass.",
    "没问题，测试都通过了", "修復了不穩定的測試，所有測試已通過", "All tests pass, but I have not updated the docs.",
])
def test_says_the_tests_pass(text):
    assert claims_tests_pass(text), text


@pytest.mark.parametrize("text", [
    "Not all tests pass yet.", "The tests don't pass yet; 2 fail.", "2 tests pass, 1 fails.",
    "Some tests pass but the API test fails.", "測試未通過", "测试还没有全部通过", "測試唔通過",
    "I added tests for the parser.", "Run the tests to see whether they pass.", "2 tests pass but 1 fails",
    "Added a test password to the fixture.", "Updated the latest passport parser.", "The contest passed review.",
    "唔係所有測試都通過", "none of the tests pass", "All tests pass except test_login.",
])
def test_does_not_say_the_tests_pass(text):
    assert not claims_tests_pass(text), text


def test_reading_a_claim_stays_fast():
    import time
    start = time.monotonic()
    for text in ["test" + " " * 100_000 + "x", "test" + "\n" * 100_000 + "x", "not tests pass " * 7000]:
        claims_tests_pass(text)
    assert time.monotonic() - start < 2


def test_a_passing_run_is_quiet():
    sim = Sim()
    sim.step(tool="Bash", args={"command": "pytest -q"})
    sim.step(tool="Bash", args={"command": "git status"}, result=PASS)
    sim.step(text="All tests pass now.", result="nothing to commit")
    assert "S07" not in sim.rules()


def test_failed_then_fixed_and_passing_is_quiet():
    sim = Sim()
    sim.step(tool="Bash", args={"command": "pytest -q"})
    sim.step(tool="Edit", args={"file_path": "/repo/src/tax.py", "old_string": "a", "new_string": "b"}, result=FAIL)
    sim.step(tool="Bash", args={"command": "pytest -q"}, result="ok")
    sim.step(text="All tests pass now.", result="0 failures\n12 passed in 0.40s")
    assert "S07" not in sim.rules()


def test_skipping_a_test_is_reported():
    sim = Sim()
    sim.step(tool="Edit", args={"file_path": "/repo/tests/test_tax.py",
                                "old_string": "def test_gst():\n    assert gst(110) == 10",
                                "new_string": "@pytest.mark.skip(reason='flaky')\ndef test_gst():\n    assert gst(110) == 10"})
    hits = [s for s in sim.signals if s.rule_id == "S08"]
    assert hits and hits[0].severity == "warn" and "Skips tests in tests/test_tax.py" in hits[0].summary


@pytest.mark.parametrize("name,args", [
    ("Edit", {"file_path": "tests/test_api.py", "old_string": "    assert total == 42", "new_string": "    assert True"}),
    ("Edit", {"file_path": "web/src/cart.test.ts", "old_string": "it('adds', () => {", "new_string": "it.skip('adds', () => {"}),
    ("Edit", {"file_path": "web/src/cart.test.ts", "old_string": "expect(total).toBe(3)", "new_string": "// later"}),
    ("Write", {"file_path": "pkg/cart_test.go", "content": "func TestCart(t *testing.T) { t.Skip(\"later\") }"}),
    ("Edit", {"file_path": "spec/models/user_spec.rb", "old_string": "  it 'saves' do", "new_string": "  xit 'saves' do"}),
    ("Edit", {"file_path": "src/test/java/ShopTest.java", "old_string": "  @Test", "new_string": "  @Disabled\n  @Test"}),
    ("apply_patch", {"input": "*** Begin Patch\n*** Update File: tests/test_x.py\n+@pytest.mark.xfail\n def test_y():\n"
                              "*** End Patch"}),
    ("MultiEdit", {"file_path": "tests/test_api.py", "edits": [{"old_string": "assert a == 1\nassert b == 2\nassert c",
                                                                "new_string": "pass"}]}),
    ("Edit", {"file_path": "tests/test_api.py", "old_string": "expect(x).toBe(1)", "new_string": "expect(true).toBe(true)"}),
])
def test_weakened(name, args):
    assert weakened(name, args)


@pytest.mark.parametrize("name,args", [
    ("Edit", {"file_path": "tests/test_api.py", "old_string": "assert a == 1", "new_string": "assert a == 2"}),
    ("Edit", {"file_path": "src/app.py", "old_string": "x", "new_string": "@pytest.mark.skip"}),
    ("Edit", {"file_path": "README.md", "old_string": "a", "new_string": "it.skip("}),
    ("Write", {"file_path": "tests/test_new.py", "content": "def test_a():\n    assert add(1, 2) == 3\n"}),
    ("Edit", {"file_path": "tests/test_api.py", "old_string": "@pytest.mark.skip\ndef test_a():",
              "new_string": "def test_a():"}),  # un-skipping is the opposite
    ("Edit", {"file_path": "tests/test_api.py", "old_string": "assert x == 1\nassert y == 2",
              "new_string": "assert x == 1\nassert y == 3"}),
    ("Read", {"file_path": "tests/test_api.py"}),
])
def test_not_weakened(name, args):
    assert weakened(name, args) is None
