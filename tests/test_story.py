import pytest

from authority.story import ENDED, MOMENTS, RULES, SAYS, STOLEN, story, tell

HARMLESS = {"unwanted": 0, "unpaid": 0}


def totals(**changes):
    choice = {"happened": STOLEN, "says": "stop everything", "rule": "$250 lease", "moment": "before shipping", "down": False}
    return tell(**{**choice, **changes})[1]


def test_every_story_accounts_for_every_dollar():
    for happened in (STOLEN, ENDED):
        for says in SAYS[happened]:
            for rule in RULES:
                for moment in MOMENTS:
                    for down in (False, True):
                        fates, money = tell(happened, says, rule, moment, down)
                        world = story(happened, down)
                        assert [f.order for f in fates] == world.attempts
                        for f in fates:
                            ends = (f.refused, f.stopped, f.unpaid, f.captured)
                            assert sum(end is not None for end in ends) == 1
                        ships = sum(f.order.amount for f in fates if f.captured is not None)
                        assert ships == money["wanted"] + money["unwanted"] + money["gone"]
                        assert money["unpaid"] == sum(f.order.amount for f in fates if f.unpaid is not None)


def test_a_cached_answer_pays_far_more_than_the_lease_after_the_revocation():
    late = lambda rule: sum(
        f.order.amount for f in tell(STOLEN, "stop everything", rule, "at authorization", False)[0]
        if f.order.kind == "stale" and f.captured is not None
    )  # fmt: skip
    assert late("5 min lifetime") > 1_000_00
    assert 0 < late("$250 lease") <= 250_00


def test_each_moment_moves_the_loss():
    assert totals(moment="at authorization")["unwanted"] > totals()["unwanted"]
    assert totals()["unpaid"] == totals(moment="at authorization")["unpaid"] == 0 < totals(moment="at capture")["unpaid"]


def test_the_reason_decides_which_open_orders_ship():
    stop, date, wrong = (totals(says=says) for says in ("stop everything", "stolen since 02:40", "no new orders"))
    assert stop["honest_lost"] > date["honest_lost"] and stop["unwanted"] == date["unwanted"] < wrong["unwanted"]


def test_an_outage_refuses_sales_and_delays_a_parcel():
    assert totals(rule="always ask")["honest_lost"] == totals()["honest_lost"]
    fates, money = tell(ENDED, "no new orders", "always ask", "before shipping", True)
    assert money["honest_lost"] > 0 and any(f.late and f.shipped for f in fates)


def test_a_date_of_theft_needs_a_theft():
    with pytest.raises(KeyError):
        tell(ENDED, "stolen since 02:40", "$250 lease", "before shipping", False)
