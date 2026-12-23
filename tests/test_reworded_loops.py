"""Batch 1 of the incident report, item 2: loops that change a detail each time, the same error again and again,
and an agent that starts over after every failure (each new task used to reset the counts)."""

from test_rules_golden import Sim

from haltdog.rules.engine import Guardrails
from haltdog.rules.fingerprints import loose_tokens, near

TIMEOUT = "Error: connect ETIMEDOUT 10.0.0.5:5432\n    at TCPConnectWrap.afterConnect"


def test_near_compares_the_words_not_the_numbers():
    a = loose_tokens("Bash", {"command": "psql -h db -c 'select * from orders limit 10'"})
    b = loose_tokens("Bash", {"command": "psql -h db -c \"SELECT * FROM orders LIMIT 25\""})
    c = loose_tokens("Bash", {"command": "ls -la /srv/www"})
    assert near(a, b) and not near(a, c)
    assert not near(loose_tokens("Read", {"file_path": "src/a.py"}), loose_tokens("Bash", {"command": "src/a.py"}))


def test_a_retry_reworded_every_time_is_stopped():
    sim = Sim()
    sim.step(tool="Bash", args={"command": "curl -s https://api.example.com/v1/orders?page=1&limit=10"})
    for i in range(2, 7):
        sim.step(tool="Bash", args={"command": f"curl -s https://api.example.com/v1/orders?page=1&limit={i * 10}"},
                 result=TIMEOUT.replace("5432", str(5000 + i)), error=True)
    crit = [s for s in sim.signals if s.rule_id == "W03" and s.severity == "critical"]
    assert crit, sim.signals
    assert any("nearly the same call" in s.summary or "same error" in s.summary for s in crit)


def test_the_same_error_five_times_in_a_row_is_stopped_even_with_different_calls():
    sim = Sim()
    cmds = ["npm run migrate", "npx prisma migrate deploy", "node scripts/migrate.js", "yarn db:migrate",
            "pnpm migrate", "bun run migrate"]
    sim.step(tool="Bash", args={"command": cmds[0]})
    for c in cmds[1:]:
        sim.step(tool="Bash", args={"command": c}, result=TIMEOUT, error=True)
    crit = [s for s in sim.signals if s.rule_id == "W03" and s.severity == "critical"]
    assert any("same error" in s.summary for s in crit), sim.signals
    assert "ETIMEDOUT" in next(s.evidence for s in crit if "same error" in s.summary)


def test_fixing_between_failures_is_progress_not_a_loop():
    sim = Sim()
    sim.step(tool="Bash", args={"command": "pytest -q tests/test_cart.py"})
    for i in range(6):
        sim.step(tool="Edit", args={"file_path": "src/cart.py", "old_string": f"v{i}", "new_string": f"v{i + 1}"},
                 result="F\nAssertionError: assert 41.99 == 42.0\n1 failed", error=True)
        sim.step(tool="Bash", args={"command": "pytest -q tests/test_cart.py"}, result="Edited")
    assert "W03" not in sim.rules("critical")


def test_paging_through_new_results_is_progress():
    sim = Sim()
    sim.step(tool="Bash", args={"command": "curl -s 'https://api.example.com/v1/orders?page=1'"})
    for i in range(2, 12):
        sim.step(tool="Bash", args={"command": f"curl -s 'https://api.example.com/v1/orders?page={i}'"},
                 result=f'{{"orders": [{{"id": "ord_{i}a"}}, {{"id": "ord_{i}b"}}], "customer": "c{i}"}}')
    assert sim.rules("critical") == []


def _failing_task(engine_sim_engine, session, t0):
    sim = Sim(session=session)
    sim.engine = engine_sim_engine
    sim.t = t0
    sim.step(tool="Bash", args={"command": "npm run deploy -- --env prod"})
    sim.step(tool="Bash", args={"command": "npm run deploy -- --env prod"}, result=TIMEOUT, error=True, dt=5)
    return sim


def test_starting_over_after_each_failure_pauses_the_agent():
    first = Sim(session="task-1")
    first.step(tool="Bash", args={"command": "npm run deploy -- --env prod"})
    first.step(tool="Bash", args={"command": "npm run deploy -- --env prod"}, result=TIMEOUT, error=True, dt=5)
    found = []
    t = first.t
    for k in range(2, 7):  # a fresh task each time: the per-task counts start at zero again
        t += 30
        sim = _failing_task(first.engine, f"task-{k}", t)
        found += [s for s in sim.signals if s.rule_id == "W03" and s.scope == "actor"]
    assert found and found[0].severity == "critical" and "starting over does not help" in found[0].summary


def test_failures_far_apart_or_in_one_task_do_not_pause_the_agent():
    first = Sim(session="task-1")
    first.step(tool="Bash", args={"command": "npm run deploy"})
    first.step(tool="Bash", args={"command": "npm run deploy"}, result=TIMEOUT, error=True)
    t = first.t
    actor_stops = []
    for k in range(2, 8):  # one failure every 20 minutes
        t += 1200
        sim = _failing_task(first.engine, f"task-{k}", t)
        actor_stops += [s for s in sim.signals if s.scope == "actor"]
    assert actor_stops == []


def test_loop_rules_respect_a_high_repeat_setting():
    sim = Sim(Guardrails(loop_repeat=99, burst_cost_usd=999, drift_steps=99))
    sim.step(tool="Bash", args={"command": "make test"})
    for i in range(8):
        sim.step(tool="Bash", args={"command": f"make test JOBS={i}"}, result=TIMEOUT, error=True)
    assert "W03" not in sim.rules("critical")
