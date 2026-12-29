"""What a revocation does to orders that were authorized and have not shipped yet."""

import random
from dataclasses import replace

import pytest

from authority.gate import Freshness
from authority.grants import Refused
from authority.status import StatusUnavailable
from tests.test_holds import CHILD, CUSTOMER, OTHER, PROVIDER, ROOT, SIBLING, WORKER, authorize, refused, setup

LEASE = Freshness(max_spend=100_00)


def revoke(status, at, orders_from=0, grant=ROOT, issuer=CUSTOMER):
    status.revoke(grant.digest(), issuer.public, at, orders_from)


def test_a_revocation_without_a_reason_stops_open_orders():
    status, gate = setup()
    order = authorize(gate, 1)
    status.revoke(ROOT.digest(), CUSTOMER.public, 50)
    assert refused(gate.confirm, order, 60_00, 100) == "revoked"


def test_no_new_orders_lets_open_orders_ship_and_refuses_new_ones():
    status, gate = setup()
    order = authorize(gate, 1)
    revoke(status, 50, orders_from=50)
    assert refused(authorize, gate, 60, 60_00, "new") == "revoked"
    gate.confirm(order, 60_00, 100)
    gate.capture(order, 60_00)


@pytest.mark.parametrize("ordered, ships", [(49, True), (50, False)])
def test_the_line_is_the_second_the_order_was_authorized(ordered, ships):
    status, gate = setup(LEASE)
    order = authorize(gate, ordered)
    revoke(status, 50, orders_from=50)
    assert refused(authorize, gate, 60, 90_00, "forces a check") == "revoked"
    if ships:
        gate.confirm(order, 60_00, 100)
    else:
        assert refused(gate.confirm, order, 60_00, 100) == "revoked"


def test_an_order_the_lease_let_in_after_the_revocation_does_not_ship():
    status, gate = setup(LEASE)
    revoke(status, 50, orders_from=50)
    late = authorize(gate, 55)  # inside the lease, so nobody asked
    assert gate.checks == 0
    assert refused(authorize, gate, 60, 90_00, "forces a check") == "revoked"
    assert refused(gate.confirm, late, 60_00, 100) == "revoked"


def test_stolen_since_ships_what_was_ordered_before_the_theft():
    status, gate = setup()
    before, after = authorize(gate, 10, 40_00, "before"), authorize(gate, 45, 50_00, "after")
    revoke(status, 50, orders_from=40)
    gate.confirm(before, 40_00, 100)
    assert refused(gate.confirm, after, 50_00, 100) == "revoked"


def test_no_new_orders_can_be_tightened_to_stop_everything():
    status, gate = setup()
    order = authorize(gate, 1)
    revoke(status, 50, orders_from=50)
    gate.confirm(order, 20_00, 60)
    revoke(status, 80)
    assert refused(gate.confirm, order, 40_00, 90) == "revoked"


def test_an_issuer_cannot_loosen_a_revocation():
    status, gate = setup()
    order = authorize(gate, 1)
    revoke(status, 50)
    revoke(status, 60, orders_from=60)
    assert refused(gate.confirm, order, 60_00, 100) == "revoked"


def test_a_gate_remembers_the_strictest_revocation_it_has_seen():
    status, gate = setup()
    orders = [authorize(gate, at, 10_00, f"o{at}") for at in (30, 31, 45)]
    revoke(status, 50, orders_from=40)
    gate.confirm(orders[0], 10_00, 60)

    def loosened(snapshot):  # signed by the issuer itself, so the signature is no help
        changed = replace(snapshot, revoked=dict.fromkeys(snapshot.revoked, 55))
        return replace(changed, signature=CUSTOMER.sign(changed.body()) if snapshot.revoked else snapshot.signature)

    status.tamper = loosened
    gate.confirm(orders[1], 10_00, 70)  # the gate now holds the looser list
    assert refused(gate.confirm, orders[2], 10_00, 80) == "revoked"


def test_an_edited_reason_is_no_answer():
    status, _ = setup()
    revoke(status, 50)
    status.tamper = lambda snapshot: replace(snapshot, revoked=dict.fromkeys(snapshot.revoked, 50))
    with pytest.raises(StatusUnavailable):
        status.fetch(CUSTOMER.public, 60)


def test_a_time_in_the_future_does_not_keep_the_agent_alive():
    status, gate = setup(LEASE)
    late = authorize(gate, 55)
    revoke(status, 50, orders_from=1_798_000_000_000)  # milliseconds by mistake
    assert refused(authorize, gate, 60, 90_00, "forces a check") == "revoked"
    assert refused(authorize, gate, 61, 1_00, "small") == "revoked"
    gate.confirm(late, 60_00, 62)  # the customer named no earlier time, so this one ships


def test_one_link_that_stops_everything_is_enough():
    status, gate = setup()
    order = authorize(gate, 1)
    revoke(status, 50, orders_from=50)
    revoke(status, 50, 0, CHILD, PROVIDER)
    assert refused(gate.confirm, order, 60_00, 100) == "revoked"


def test_open_orders_keep_using_the_lease_after_no_new_orders():
    """The gate knows about the revocation, and it can still turn into "stop everything"."""
    status, gate = setup(LEASE)
    orders = [authorize(gate, at, 60_00, f"o{at}", (ROOT,), PROVIDER) for at in (1, 2, 3)]
    revoke(status, 50, orders_from=50)
    assert refused(authorize, gate, 60, 90_00, "forces a check", (ROOT,), PROVIDER) == "revoked"
    checks = gate.checks
    gate.confirm(orders[0], 60_00, 100)
    assert gate.checks == checks
    revoke(status, 105)
    assert refused(gate.confirm, orders[1], 60_00, 110) == "revoked"
    assert gate.checks == checks + 1
    assert refused(gate.confirm, orders[2], 60_00, 120) == "revoked"
    assert gate.checks == checks + 1  # nothing left to learn, so nobody is asked


def test_open_orders_wait_through_an_outage_after_no_new_orders():
    status, gate = setup(outages={CUSTOMER.public: [(80, 200)]})
    order = authorize(gate, 1)
    revoke(status, 50, orders_from=50)
    assert refused(authorize, gate, 60, 1_00, "new") == "revoked"
    assert refused(gate.confirm, order, 60_00, 100) == "status_unavailable"
    gate.confirm(order, 60_00, 200)


@pytest.mark.parametrize("publish_every", [1, 30])
def test_what_ships_against_a_notice_never_exceeds_the_lease(publish_every):
    """Per notice, not per grant: tightening a revocation is a second notice and opens a second lease."""
    lease, rng, hits = 250_00, random.Random(23), [0, 0]
    for trial in range(120):
        status, gate = setup(Freshness(max_spend=lease), publish_every=publish_every)
        cut = rng.randrange(50, 300)
        first = (cut, rng.choice([cut, cut - rng.randrange(40)]))
        notices, against, waiting = [first, (cut + rng.randrange(1, 200), 0)], [0, 0], []
        revoked, issuer = rng.choice([(ROOT, CUSTOMER), (CHILD, PROVIDER)])
        for at, orders_from in notices:
            revoke(status, at, orders_from, revoked, issuer)
        for at in range(1, 600, 3):
            if waiting and rng.random() < 0.5:
                order, grants, ordered, left = waiting.pop(rng.randrange(len(waiting)))
                part = rng.randrange(1, left + 1)
                try:
                    gate.confirm(order, part, at)
                except Refused:
                    continue
                broken = [n for n, (cut, orders_from) in enumerate(notices) if at >= cut and ordered >= orders_from]
                if broken and revoked in grants:
                    against[broken[0]] += part
                if part < left:
                    waiting.append((order, grants, ordered, left - part))
            else:
                grants, key = rng.choice([((ROOT, CHILD), WORKER), ((ROOT, OTHER), SIBLING)])
                amount = rng.randrange(1, 30_00)
                try:
                    waiting.append((authorize(gate, at, amount, f"o{at}", grants, key), grants, at, amount))
                except Refused:
                    continue
        assert max(against) <= lease
        hits = [hit + (money > 0) for hit, money in zip(hits, against)]
    assert min(hits) > 10  # both bounds were exercised, not vacuous


def test_a_known_revocation_needs_no_status_and_is_not_mistaken_for_an_outage():
    status, gate = setup(outages={CUSTOMER.public: [(80, 200)]})
    first, second = authorize(gate, 1, 10_00, "first"), authorize(gate, 2, 10_00, "second")
    revoke(status, 50)
    assert refused(gate.confirm, first, 10_00, 60) == "revoked"
    checks = gate.checks
    assert refused(gate.confirm, second, 10_00, 100) == "revoked"
    assert gate.checks == checks
