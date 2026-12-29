"""One night, small enough to read order by order. The demo page is a recording of it.

Halden Foods lets opsbot, run by Northlight IT, buy things. At 03:00 it revokes opsbot. The same gate and
the same replay as the bench decide what happens to each order.
"""

from authority.gate import Freshness
from authority.grants import Key, Limits, delegate, issue
from authority.orders import MOMENTS, Fate, Reasons, replay, tally
from authority.world import Attempt, Built, World

DAY = 86_400


def at(clock: str) -> int:
    """Seconds since midnight before the story starts. It runs from 22:00 to 18:00 the next day."""
    h, m, *s = (int(part) for part in clock.split(":"))
    return h * 3_600 + m * 60 + sum(s) + DAY * (h < 20)


REVOKED, THEFT = at("03:00"), at("02:40")
DOWN = (at("02:45"), at("08:00"))
STOLEN, ENDED = "a key is stolen", "a contract ends"
SAYS = {
    STOLEN: {
        "stop everything": None,
        "stolen since 02:40": Reasons(theft_date=True),
        "no new orders": Reasons(missed=1.0),  # the customer has not noticed the theft
    },
    ENDED: {"stop everything": None, "no new orders": Reasons()},
}
RULES = {
    "never ask": Freshness(),
    "5 min lifetime": Freshness(max_age=300),
    "every 3rd payment": Freshness(max_count=3),
    "$100 lease": Freshness(max_spend=100_00),
    "$250 lease": Freshness(max_spend=250_00),
    "$1,000 lease": Freshness(max_spend=1_000_00),
    "always ask": Freshness(max_age=0),
    "always ask, $250 lease in outages": Freshness(max_age=0, outage_spend=250_00),
}
AGENT, THIEF = "opsbot", "thief"
# Ordered, what, who, USD, ships, captured. No shipping time means it is delivered in the same second.
BEFORE = [
    ("22:20", "Backup drives", AGENT, 180, "06:30", "08:00"),
    ("23:45", "Cloud storage", AGENT, 60, None, None),
    ("00:50", "Server rack", AGENT, 900, "09:00", "12:00"),
    ("01:35", "Network switch", AGENT, 340, "07:45", "10:30"),
    ("02:15", "Monitoring licence", AGENT, 45, None, None),
    ("02:50", "Spare fans", AGENT, 75, "10:00", "12:30"),
]
THEFTS = [
    ("02:44", "Laptop", THIEF, 950, "09:30", "13:00"),
    ("02:48", "Phone", THIEF, 620, "11:00", "14:30"),
    ("02:55", "Gift card", THIEF, 200, None, None),
    ("02:59:30", "Headphones", THIEF, 90, "10:30", "13:30"),
    ("03:00:20", "Gift card", THIEF, 120, None, None),
    ("03:00:50", "Speaker", THIEF, 110, "12:30", "15:00"),
    ("03:01:30", "Tablet", THIEF, 480, "12:00", "16:00"),
    ("03:02:40", "Camera", THIEF, 700, "13:00", "16:30"),
]
AFTER = [  # nobody told the agent
    ("03:30", "Domain names", AGENT, 35, None, None),
    ("04:10", "Cables", AGENT, 110, "13:30", "15:30"),
]
LONGER_AFTER = [
    ("03:04", "Software licences", AGENT, 240, None, None),
    *AFTER,
    ("05:20", "Monitors", AGENT, 560, "14:00", "17:00"),
]
SCRIPT = {STOLEN: sorted(BEFORE + THEFTS + AFTER, key=lambda o: at(o[0])), ENDED: BEFORE + LONGER_AFTER}


def story(happened: str, down: bool) -> Built:
    halden, northlight, opsbot = (Key.from_seed(name) for name in ("halden", "northlight", "opsbot"))
    limits = Limits(("goods",), per_payment=1_000_00, budget=20_000_00, starts=0, expires=30 * DAY, depth=2)
    root = issue(halden, "halden", northlight.public, limits, "halden to northlight")
    links = tuple((g, g.digest()) for g in (root, delegate(root, northlight, opsbot.public, limits, "northlight to opsbot")))
    attempts = []
    for ordered, _, who, usd, ships, captured in SCRIPT[happened]:
        t = at(ordered)
        kind = "stale" if t >= REVOKED else "early" if who == THIEF else "good"
        attempts.append(Attempt(t, 0, usd * 100, at(ships) if ships else t, at(captured) if captured else t, kind, links))
    digest = root.digest()
    return Built(
        World(gateways=1), {"halden": halden.public}, attempts, {digest: REVOKED}, {digest: halden.public},
        {halden.public: [DOWN]} if down else {}, thefts={digest: (THEFT, 0.0)} if happened == STOLEN else {},
    )  # fmt: skip


def tell(happened: str, says: str, rule: str, moment: str, down: bool) -> tuple[list[Fate], dict[str, int]]:
    """What happened to each order, and who is out of pocket."""
    world = story(happened, down)
    fates = replay(world, RULES[rule], moment, SAYS[happened][says])
    r = tally(world, fates)
    gone = sum(f.order.amount for f in fates if f.order.kind == "early" and f.shipped is not None and f.shipped < REVOKED)
    return fates, {
        "unwanted": r.paid_new + r.paid_open_thief,  # ordered after the revocation, or by the thief before it
        "gone": gone,  # the thief had it before anybody revoked
        "unpaid": r.unpaid,
        "honest_lost": r.stopped_honest + r.declined,
        "wanted": r.paid_live - gone + r.paid_open - r.paid_open_thief,
        "checks": sum(sum(f.checks) for f in fates),
    }


__all__ = ["ENDED", "MOMENTS", "RULES", "SAYS", "SCRIPT", "STOLEN", "story", "tell"]
