"""Giving out work in turn is no loop; the same work going round is (AUD-49)."""

import pytest

from haltdog.rules.engine import RuleEngine
from test_day7_batch import _hand


def run(tool, args, senders=("dispatcher",), n=24, project="desk"):
    engine, fired = RuleEngine(), []
    for i in range(1, n + 1):
        fired += _hand(engine, senders[i % len(senders)], tool(i), i, project=project, args=args(i))
    return fired


def turn(*names):
    return lambda i: names[i % len(names)]


@pytest.mark.parametrize("project", ["desk", None])
@pytest.mark.parametrize("args", [
    lambda i: {}, lambda i: {"ticket_id": 100 + i}, lambda i: {"ticketId": f"T-{i}"}, lambda i: {"task": f"Please look at ticket #{i} and answer the customer"},
    lambda i: {"message": f"Handle order ORD-{i} today", "priority": "high"}], ids=["nothing", "id", "camel", "words", "order"])
@pytest.mark.parametrize("names", [("assign_to_alice", "assign_to_bob"), ("assign_to_alice", "assign_to_bob", "assign_to_carol"), ("mcp__desk__assign_to_alice", "mcp__desk__assign_to_bob")])
def test_tickets_given_out_in_turn(names, args, project):
    assert run(turn(*names), args, project=project) == []


@pytest.mark.parametrize("args", [lambda i: {"ticket": i}, lambda i: {"reason": f"Customer {i} asks about invoice INV-{i}"[:0] or "billing", "customer_id": i}])
def test_a_router_with_another_customer_each_time(args):
    assert run(turn("route_to_billing", "route_to_support"), args) == []


@pytest.mark.parametrize("args", [lambda i: {}, lambda i: {"ticket_id": 7}, lambda i: {"task": "Please look at ticket #7 and answer the customer"}])
def test_the_same_ticket_going_back_and_forth(args):
    fired = run(turn("assign_to_alice", "assign_to_bob"), args, senders=("alice", "bob"), n=12)
    assert any(sev == "critical" for _, sev, _ in fired)


def test_one_ticket_given_out_again_and_again():
    fired = run(turn("assign_to_alice", "assign_to_bob"), lambda i: {"task": "Please look at ticket #7 and answer the customer"}, n=8)
    assert any(sev == "critical" for _, sev, _ in fired)


def test_a_task_passed_round_with_numbered_tries():
    fired = run(turn("transfer_to_billing", "transfer_to_triage"), lambda i: {"message": f"Try {i}: work out why the invoice total is wrong"}, senders=("a", "b"), n=12, project=None)
    assert any(sev == "critical" for _, sev, _ in fired)
