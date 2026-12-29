from dataclasses import replace

import pytest

from authority.bench import score
from authority.gate import HOLD_TTL, Freshness
from authority.orders import MOMENTS, score_orders
from authority.world import World, build

SMALL = World(customers=80, revoked_share=0.3)
ONLINE = Freshness(max_age=0)
LEASE = Freshness(max_spend=250_00)


@pytest.fixture(scope="module")
def world():
    return build(1, SMALL)


@pytest.mark.parametrize("rule", [ONLINE, LEASE, Freshness(max_age=300)])
@pytest.mark.parametrize("moment", MOMENTS)
def test_every_order_ends_in_exactly_one_place(world, rule, moment):
    r = score_orders(world, rule, moment)
    ends = r.paid_live + r.paid_new + r.paid_open + r.unpaid + r.stopped_honest + r.stopped_thief + r.stopped_new
    assert ends + r.declined + r.refused_new + r.refused_early + r.over_budget + r.expired == sum(
        a.amount for a in world.attempts
    )


@pytest.mark.parametrize("rule", [ONLINE, LEASE, Freshness(max_age=300)])
def test_asking_only_at_authorization_is_what_the_first_bench_measured(world, rule):
    first, orders = score(world, rule), score_orders(world, rule, "at authorization")
    assert (orders.paid_new, orders.checks, orders.declined) == (first.stale, first.checks, first.good_declined)


def test_a_perfect_check_at_authorization_still_pays_for_open_orders(world):
    r = score_orders(world, ONLINE, "at authorization")
    assert r.paid_new == 0 and r.paid_open > 0 and r.unpaid == 0


def test_a_perfect_check_at_capture_moves_the_loss_to_the_merchant(world):
    r = score_orders(world, ONLINE, "at capture")
    assert r.paid_new == r.paid_open == 0 and r.unpaid > 0


def test_a_perfect_check_before_shipping_leaves_nobody_with_a_loss(world):
    r = score_orders(world, ONLINE, "before shipping")
    assert r.paid_new == r.paid_open == r.unpaid == 0 and r.stopped_thief > 0


@pytest.mark.parametrize("lease", [100_00, 250_00])
def test_the_lease_bounds_what_ships_after_a_revocation(world, lease):
    before = score_orders(world, Freshness(max_spend=lease), "before shipping")
    assert 0 < before.worst_at_one_gateway <= lease
    assert score_orders(world, Freshness(max_spend=lease), "at authorization").worst_at_one_gateway > lease


def test_an_outage_makes_shipping_wait(world):
    calm = build(1, replace(SMALL, outages_per_week=0))
    assert score_orders(world, ONLINE, "before shipping").waited > 0
    assert score_orders(calm, ONLINE, "before shipping").waited == 0


def test_goods_leave_within_the_life_of_the_authorization(world):
    assert all(a.at <= a.ship_at <= a.capture_at and a.ship_at - a.at < HOLD_TTL for a in world.attempts)
    assert 0 < sum(a.at == a.ship_at for a in world.attempts) < len(world.attempts)


def test_a_thief_who_buys_only_instant_goods_leaves_no_open_orders():
    world = build(1, replace(SMALL, thief_instant=True))
    r = score_orders(world, ONLINE, "before shipping")
    assert r.stopped_thief == 0


@pytest.mark.parametrize("change", [{"instant_share": 0.9}, {"ship_hours": 72.0}, {"thief_instant": True}])
def test_changing_how_goods_ship_leaves_the_orders_alone(world, change):
    other = build(1, replace(SMALL, **change))
    mine, theirs = ([(a.at, a.gateway, a.amount, a.links) for a in w.attempts] for w in (world, other))
    assert mine == theirs and [a.ship_at for a in other.attempts] != [a.ship_at for a in world.attempts]
