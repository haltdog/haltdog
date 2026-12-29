"""Which tools move money: amounts under every name, and the same verbs with something that is no money (AUD-48)."""

import pytest

from haltdog.rules.danger import moves_money


@pytest.mark.parametrize("name, args", [
    ("transfer_file", {"src": "a", "dst": "b", "amount": 3}), ("transfer_ownership", {"file": "a"}), ("transferOwnership", {"repo": "x"}), ("transfer_call", {"to": "+61 2"}),
    ("pay_attention", {"to": "the tests"}), ("wire_component", {"total": 2000}), ("wireUpEvents", {}), ("refund_policy_lookup", {"amount": 2000}),
    ("withdraw_application", {"amount": 2000}), ("transfer_learning_train", {"amount": 2000}), ("charge_battery", {"amount": 80}), ("create_invoice_draft", {"amount": 1000}),
    ("checkout", {"branch": "main", "value": True}), ("checkout", {"branch": "main", "total_files": 3}), ("deposit", {"path": "a.jpg", "value": ""}),
    ("payment_page", {"price": 5}), ("checkout_form", {"price": 5}), ("discount_calculator", {"price": 5})])
def test_no_money_moves(name, args):
    assert not moves_money(name, args)


@pytest.mark.parametrize("name, args", [
    ("checkout", {"total_price": 50}), ("checkout", {"amounts": [5]}), ("checkout", {"order": {"totalCents": 500}}), ("deposit", {"cost_cents": 500}), ("deposit", {"aud": "5"}),
    ("send_tip", {"sum": 5}), ("top_up", {"value": "all"}), ("transfer_document", {"iban": "DE1"}), ("transfer_to_account", {"document": 1}), ("transfer_repo_funds", {"usd": 5}),
    ("purchase_domain", {"domain": "x.com"}), ("buy_photos", {"count": 2}), ("payment_request", {"amount": 4}), ("withdraw_request", {"amount": 4}), ("trade_request", {"qty": 5}),
    ("transfer_funds", {"value": 5000}), ("withdraw", {"amount": 5}), ("transfer_tokens", {"to": "0x1", "amount": 4})])
def test_money_moves(name, args):
    assert moves_money(name, args)
