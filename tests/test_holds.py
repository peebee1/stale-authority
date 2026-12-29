import random

import pytest

from authority.gate import HOLD_TTL, Freshness, Gate, Ledger
from authority.grants import Key, Limits, Refused, delegate, issue, sign_payment
from authority.status import SignedStatus

DAY = 86_400
CUSTOMER, PROVIDER, WORKER, SIBLING = (Key.from_seed(n) for n in ("customer", "provider", "worker", "sibling"))
ROOTS = {"acme": CUSTOMER.public}
LIMITS = Limits(merchants=("cloud",), per_payment=100_00, budget=1_000_00, starts=0, expires=30 * DAY, depth=3)
ROOT = issue(CUSTOMER, "acme", PROVIDER.public, LIMITS, "root")
CHILD = delegate(ROOT, PROVIDER, WORKER.public, LIMITS, "worker")
OTHER = delegate(ROOT, PROVIDER, SIBLING.public, LIMITS, "sibling")
ONLINE = Freshness(max_age=0)


def setup(freshness=ONLINE, **status):
    source = SignedStatus([CUSTOMER, PROVIDER], **status)
    return source, Gate(ROOTS, source, freshness)


def authorize(gate, at, amount=60_00, pid="order", grants=(ROOT, CHILD), key=WORKER):
    return gate.authorize(sign_payment(grants, key, pid, "cloud", amount, at), at)


def refused(call, *args):
    with pytest.raises(Refused) as caught:
        call(*args)
    return caught.value.code


def test_an_order_is_authorized_then_confirmed_then_captured():
    _, gate = setup()
    order = authorize(gate, 1)
    gate.confirm(order, 60_00, 100)
    gate.capture(order, 60_00)
    assert refused(gate.capture, order, 1) == "over_confirmed"


def test_nothing_is_captured_before_it_is_confirmed():
    _, gate = setup()
    assert refused(gate.capture, authorize(gate, 1), 60_00) == "over_confirmed"


def test_an_order_revoked_before_shipping_is_stopped_and_gives_its_budget_back():
    status, gate = setup()
    order = authorize(gate, 1)
    status.revoke(CHILD.digest(), PROVIDER.public, at=50)
    assert refused(gate.confirm, order, 60_00, 100) == "revoked"
    assert gate.ledger.spent[ROOT.digest()] == 0
    assert refused(gate.confirm, order, 60_00, 101) == "hold_closed"


def test_a_shipped_order_is_captured_even_after_the_revocation():
    status, gate = setup()
    order = authorize(gate, 1)
    gate.confirm(order, 60_00, 40)
    status.revoke(ROOT.digest(), CUSTOMER.public, at=50)
    gate.capture(order, 60_00)


def test_split_shipments_are_confirmed_one_by_one():
    status, gate = setup()
    order = authorize(gate, 1)
    gate.confirm(order, 20_00, 40)
    status.revoke(ROOT.digest(), CUSTOMER.public, at=50)
    assert refused(gate.confirm, order, 40_00, 60) == "revoked"
    gate.capture(order, 20_00)
    assert refused(gate.capture, order, 1) == "over_confirmed"
    assert gate.ledger.spent[ROOT.digest()] == 20_00


def test_more_than_was_authorized_cannot_be_confirmed():
    _, gate = setup()
    order = authorize(gate, 1)
    gate.confirm(order, 50_00, 2)
    assert refused(gate.confirm, order, 10_01, 3) == "over_authorized"


@pytest.mark.parametrize("amount", [0, -1, 1.5])
def test_only_positive_whole_amounts_move(amount):
    _, gate = setup()
    order = authorize(gate, 1)
    assert refused(gate.confirm, order, amount, 2) == "bad_amount"
    gate.confirm(order, 60_00, 2)
    assert refused(gate.capture, order, amount) == "bad_amount"


def test_an_unknown_order_is_refused():
    _, gate = setup()
    assert refused(gate.confirm, ("nobody", "order"), 1, 2) == "unknown_hold"
    assert refused(gate.capture, ("nobody", "order"), 1) == "unknown_hold"


def test_an_old_authorization_cannot_ship_and_gives_its_budget_back():
    _, gate = setup()
    order = authorize(gate, 1)
    assert refused(gate.confirm, order, 60_00, 1 + HOLD_TTL) == "hold_expired"
    assert gate.ledger.spent[ROOT.digest()] == 0


def test_void_returns_only_what_has_not_shipped():
    _, gate = setup()
    order = authorize(gate, 1)
    gate.confirm(order, 25_00, 2)
    gate.void(order)
    assert gate.ledger.spent[ROOT.digest()] == 25_00
    gate.void(order)
    assert gate.ledger.spent[ROOT.digest()] == 25_00
    gate.capture(order, 25_00)


def test_a_voided_order_id_cannot_be_used_again():
    _, gate = setup()
    gate.void(authorize(gate, 1))
    assert refused(authorize, gate, 2) == "replay"


def test_an_outage_delays_shipping_and_does_not_lose_the_order():
    _, gate = setup(outages={CUSTOMER.public: [(100, 200)]})
    order = authorize(gate, 1)
    assert refused(gate.confirm, order, 60_00, 150) == "status_unavailable"
    gate.confirm(order, 60_00, 200)


def test_shipping_in_the_second_it_was_authorized_needs_no_second_check():
    _, gate = setup()
    order = authorize(gate, 1)
    before = gate.checks
    gate.confirm(order, 60_00, 1)
    assert gate.checks == before


def test_an_order_uses_the_lease_once_not_twice():
    _, gate = setup(Freshness(max_spend=100_00))
    order = authorize(gate, 1, 80_00)
    gate.confirm(order, 80_00, 50)
    assert gate.checks == 0
    assert gate.unverified[ROOT.digest()].total == 80_00


def test_shipping_uses_the_lease_again_after_a_status_cleared_the_authorization():
    _, gate = setup(Freshness(max_spend=100_00))
    order = authorize(gate, 1, 80_00)
    authorize(gate, 10, 90_00, pid="second")  # forces a check, which clears both
    checks = gate.checks
    authorize(gate, 20, 30_00, pid="third")
    gate.confirm(order, 80_00, 50)
    assert gate.checks == checks + 2


def test_orders_can_ship_from_another_gate_on_the_same_ledger():
    status, ledger = SignedStatus([CUSTOMER, PROVIDER]), Ledger()
    first, second = (Gate(ROOTS, status, ONLINE, ledger) for _ in range(2))
    order = authorize(first, 1)
    status.revoke(ROOT.digest(), CUSTOMER.public, at=5)
    assert refused(second.confirm, order, 60_00, 9) == "revoked"


@pytest.mark.parametrize("publish_every", [1, 30])
def test_what_ships_after_a_revocation_never_exceeds_the_lease(publish_every):
    lease, rng, hit = 250_00, random.Random(11), 0
    for trial in range(60):
        status, gate = setup(Freshness(max_spend=lease), publish_every=publish_every)
        revoked, issuer = rng.choice([(ROOT, CUSTOMER), (CHILD, PROVIDER)])
        cut, shipped, waiting = rng.randrange(50, 400), 0, []
        status.revoke(revoked.digest(), issuer.public, at=cut)
        for at in range(1, 600, 3):
            if waiting and rng.random() < 0.6:
                order, grants, left = waiting.pop(rng.randrange(len(waiting)))
                part = rng.randrange(1, left + 1)
                try:
                    gate.confirm(order, part, at)
                except Refused:
                    continue
                shipped += part if at >= cut and revoked in grants else 0
                if part < left:
                    waiting.append((order, grants, left - part))
            else:
                grants, key = rng.choice([((ROOT, CHILD), WORKER), ((ROOT, OTHER), SIBLING)])
                amount = rng.randrange(1, 60_00)
                try:
                    waiting.append((authorize(gate, at, amount, f"o{at}", grants, key), grants, amount))
                except Refused:
                    continue
        assert shipped <= lease
        hit += shipped > 0
    assert hit > 10  # the bound was exercised, not vacuous


def test_a_grant_that_runs_out_while_an_order_waits_does_not_stop_it():
    """An end date says until when the agent may order. A revocation says stop."""
    _, gate = setup()
    short = Limits(("cloud",), 100_00, 1_000_00, 0, 50, 3)
    grants = (ROOT, delegate(ROOT, PROVIDER, WORKER.public, short, "short"))
    gate.confirm(authorize(gate, 49, grants=grants), 60_00, 51)


def test_each_shipment_of_a_split_order_is_counted_and_later_cleared():
    _, gate = setup(Freshness(max_spend=100_00))
    order = authorize(gate, 1, 90_00)
    gate.confirm(order, 30_00, 10), gate.confirm(order, 30_00, 20)
    waiting = gate.unverified[ROOT.digest()]
    assert waiting.total == 90_00
    waiting.settle(10)
    assert waiting.total == 30_00
    waiting.settle(20)
    assert waiting.total == 0


def test_a_voided_order_gives_the_lease_back():
    _, gate = setup(Freshness(max_spend=100_00))
    gate.void(authorize(gate, 1, 80_00))
    authorize(gate, 2, 90_00, pid="next")
    assert gate.checks == 0


def test_an_order_counts_as_one_payment_when_it_ships_whole():
    _, gate = setup(Freshness(max_count=1))
    order = authorize(gate, 1)
    gate.confirm(order, 60_00, 50)
    assert gate.checks == 0


def test_an_order_uses_the_outage_lease_once():
    _, gate = setup(Freshness(max_age=0, outage_spend=70_00), outages={CUSTOMER.public: [(0, 100)]})
    order = authorize(gate, 1)
    gate.confirm(order, 60_00, 50)
