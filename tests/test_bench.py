import math
from dataclasses import replace

import pytest

from authority.bench import match_checks, score
from authority.gate import Freshness
from authority.world import World, build

SMALL = World(customers=60, revoked_share=0.3)


@pytest.fixture(scope="module")
def world():
    return build(1, SMALL)


def test_the_same_seed_builds_the_same_world(world):
    again = build(1, SMALL)
    assert [(a.at, a.gateway, a.amount, a.kind) for a in again.attempts] == [
        (a.at, a.gateway, a.amount, a.kind) for a in world.attempts
    ]
    assert build(2, SMALL).attempts != world.attempts


def test_stale_means_a_link_was_already_revoked(world):
    for a in world.attempts:
        cuts = [world.revoked_at[d] for _, d in a.links if d in world.revoked_at]
        assert (a.kind == "stale") == any(cut <= a.at for cut in cuts)


def test_asking_every_time_admits_nothing_stale(world):
    assert score(world, Freshness(max_age=0)).stale == 0


def test_never_asking_admits_stale_and_declines_nothing(world):
    result = score(world, Freshness())
    assert result.stale > 0 and result.checks == 0 and result.good_declined == 0


@pytest.mark.parametrize("lease", [50_00, 250_00, 1_000_00])
def test_lease_bounds_every_revocation_at_every_gateway(world, lease):
    result = score(world, Freshness(max_spend=lease))
    assert 0 < result.worst_at_one_gateway <= lease
    assert result.worst_revocation <= lease * world.config.gateways


def test_every_attempt_is_accounted_for_once(world):
    r = score(world, Freshness(max_age=300))
    values = {k: sum(a.amount for a in world.attempts if a.kind == k) for k in ("good", "stale")}
    assert r.good_admitted + r.good_declined + r.good_over_budget == values["good"]
    assert r.stale + r.stale_refused == values["stale"]


def test_outages_are_what_makes_good_payments_fail(world):
    calm = build(1, replace(SMALL, outages_per_week=0))
    assert score(world, Freshness(max_age=0)).good_declined > 0
    assert score(calm, Freshness(max_age=0)).good_declined == 0


def test_blocking_the_status_changes_nothing_else_in_the_world(world):
    blocked = build(1, replace(SMALL, thief_blocks_status=True))
    assert blocked.attempts == world.attempts and blocked.revoked_at == world.revoked_at
    assert blocked.outages != world.outages


def test_a_thief_who_blocks_the_status_beats_fail_open_but_not_the_lease(world):
    blocked = build(1, replace(SMALL, thief_blocks_status=True))
    fail_open = score(blocked, Freshness(max_age=0, outage_spend=math.inf))
    leased = score(blocked, Freshness(max_age=0, outage_spend=250_00))
    assert 0 < leased.worst_at_one_gateway <= 250_00 < fail_open.worst_at_one_gateway


def test_a_matched_rival_gets_at_least_as_many_checks(world):
    lease = score(world, Freshness(max_spend=250_00))
    for name in ("max_age", "max_count"):
        setting, rival = match_checks([world], name, lease.checks)
        assert rival.checks >= lease.checks
        looser = math.ceil((setting + 1) * 1.05)
        assert score(world, Freshness(**{name: looser})).checks < lease.checks


@pytest.mark.parametrize("change", [{"drain_every": 5.0}, {"hostile_share": 0.0}, {"gateways": 10}, {"outages_per_week": 0.0}])
def test_changing_one_rate_leaves_the_rest_of_the_world_alone(world, change):
    other = build(1, replace(SMALL, **change))
    mine, theirs = ([(a.at, a.amount, a.links) for a in w.attempts if a.kind == "good"] for w in (world, other))
    assert mine == theirs and other.revoked_at == world.revoked_at
