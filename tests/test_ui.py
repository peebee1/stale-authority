import json
import re

import pytest

from authority.attacks import ATTACKS
from authority.cli import PAGE, RESULTS
from authority.story import REVOKED, SCRIPT, at, tell
from authority.ui import ATTACKS as DESCRIBED
from authority.ui import STEPS, page


@pytest.fixture(scope="module")
def html():
    return page(json.loads((RESULTS / "bench.json").read_text()))


def night(title):
    (choice,) = [choice for name, _, choice in STEPS if name == title]
    fates, money = tell(*choice)
    return {(ordered, what): fate for (ordered, what, *_), fate in zip(SCRIPT[choice[0]], fates)}, money


def test_the_committed_page_is_the_one_the_code_writes(html):
    assert PAGE.read_text() == html


def test_the_page_loads_nothing_from_the_network(html):
    assert set(re.findall(r'(?:src|href)="(https?:[^"]+)"', html)) == {"https://github.com/peebee1/stale-authority"}
    assert not re.search(r"fetch\(|XMLHttpRequest|@import|url\(['\"]?https?:", html)


def test_every_attack_has_a_plain_description():
    assert set(DESCRIBED) == {"control", *ATTACKS}


def test_tour_the_cached_answer_lasts_from_the_last_check_for_five_minutes():
    fates, _ = night("A cached answer")
    assert fates["02:59:30", "Headphones"].checks[0] > 0
    late = [f for f in fates.values() if REVOKED <= f.order.at < at("03:04:30")]
    assert late and all(f.captured and not sum(f.checks) for f in late)
    assert fates["03:30", "Domain names"].refused == "revoked"


def test_tour_the_lease_leaves_the_thief_one_gift_card_and_the_open_orders():
    fates, _ = night("A dollar limit")
    assert [name for name, f in fates.items() if f.order.at >= REVOKED and f.captured] == [("03:00:20", "Gift card")]
    assert fates["02:44", "Laptop"].shipped and fates["02:48", "Phone"].shipped


def test_tour_asking_before_shipping_stops_open_orders_and_asking_later_does_not():
    before, _ = night("Ask before shipping")
    later, money = night("Ask too late")
    waiting = [name for name, f in before.items() if f.order.at < REVOKED and f.order.ship_at > REVOKED]
    assert len(waiting) == 7 and all(before[name].stopped == "revoked" for name in waiting)
    assert all(later[name].shipped and later[name].unpaid for name in waiting) and money["unpaid"] > 0


def test_tour_the_reason_decides():
    dated, _ = night("Say since when")
    assert [name for name, f in dated.items() if f.stopped and f.order.kind == "good"] == [("02:50", "Spare fans")]
    wrong, _ = night("Give the wrong reason")
    assert wrong["02:44", "Laptop"].captured and wrong["02:48", "Phone"].captured


def test_tour_the_outage_costs_the_fans_and_one_hour():
    fates, _ = night("Lose the status server")
    assert [name for name, f in fates.items() if f.refused and f.order.kind == "good"] == [("02:50", "Spare fans")]
    switch = fates["01:35", "Network switch"]
    assert switch.shipped - switch.order.ship_at == 3_600
