"""The same orders, with the merchant asking at three different moments.

An order is authorized, shipped and captured. The customer can revoke between any two of those. Once
goods have left somebody is out of pocket, so an order counts as paid on revoked authority when the
goods left at or after the revocation.
"""

import heapq
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field, fields
from functools import reduce

from authority.gate import Freshness, Gate, Ledger
from authority.grants import Refused
from authority.status import PlainStatus
from authority.world import Attempt, Built

MOMENTS = ("at authorization", "before shipping", "at capture")
RETRY = 3_600  # seconds a merchant waits before asking again during an outage
ORDER, SHIP, CAPTURE = range(3)


@dataclass
class Fate:
    """What happened to one order. Exactly one of refused, stopped, unpaid and captured is set."""

    order: Attempt
    checks: list[int] = field(default_factory=lambda: [0, 0, 0])  # status requests at order, shipping, capture
    refused: str | None = None  # why the gate said no at checkout
    shipped: int | None = None
    stopped: str | None = None  # why the goods never left
    captured: int | None = None
    unpaid: str | None = None  # why the merchant was not paid for goods that left
    late: bool = False  # shipping had to wait for a status


@dataclass
class Orders:
    """Money in minor units. New: ordered after the revocation. Open: ordered before it, shipped after."""

    honest_orders: int = 0
    honest_value: int = 0
    checks: int = 0  # status requests caused by honest orders
    paid_live: int = 0  # goods left while the authority was live
    paid_new: int = 0
    paid_open: int = 0
    paid_open_thief: int = 0  # the part of paid_open that a thief ordered
    unpaid: int = 0  # goods left and the capture was refused: the merchant loses this
    stopped_honest: int = 0  # ordered with live authority, stopped before shipping
    stopped_thief: int = 0  # the same, ordered by a thief before anybody noticed
    stopped_new: int = 0
    refused_new: int = 0  # refused at checkout, authority already revoked
    refused_early: int = 0  # a thief refused at checkout before the revocation, by an outage or the budget
    declined: int = 0  # honest orders refused at checkout because no fresh status could be had
    over_budget: int = 0
    expired: int = 0
    waited: int = 0  # honest orders that shipped late because of an outage
    longest_wait: int = 0
    worst_revocation: int = 0
    worst_at_one_gateway: int = 0

    def __add__(self, other: "Orders") -> "Orders":
        merge = {f.name: max if f.name.startswith(("worst", "longest")) else int.__add__ for f in fields(self)}
        return Orders(**{name: how(getattr(self, name), getattr(other, name)) for name, how in merge.items()})


@dataclass(frozen=True)
class Reasons:
    """What customers say when they revoke. A contract that ends says "no new orders". A stolen key says
    "stop everything", or names the time of the theft."""

    theft_date: bool = False
    missed: float = 0.0  # share of thefts the customer takes for a contract that ends
    corrected_after: int | None = None  # seconds until a missed theft is reported after all


def notices(world: Built, reasons: Reasons | None) -> Iterator[tuple[str, int, int]]:
    """Digest, time and `orders_from` of every revocation. Without reasons, each one stops everything."""
    for digest, at in world.revoked_at.items():
        stolen_at, draw = world.thefts.get(digest, (None, 1.0))
        if reasons is None:
            yield digest, at, 0
        elif stolen_at is None or draw < reasons.missed:
            yield digest, at, at
            if stolen_at is not None and reasons.corrected_after is not None:
                yield digest, at + reasons.corrected_after, 0
        else:
            yield digest, at, stolen_at if reasons.theft_date else 0


def replay(world: Built, freshness: Freshness, moment: str, reasons: Reasons | None = None) -> list[Fate]:
    """Run every order through the gates, in the order things happen."""
    status, ledger = PlainStatus(outages=world.outages), Ledger()
    for digest, at, orders_from in notices(world, reasons):
        status.revoke(digest, world.revoked_by[digest], at, orders_from)
    gates = [Gate(world.roots, status, freshness, ledger) for _ in range(world.config.gateways)]
    fates, holds = [Fate(a) for a in world.attempts], {}
    events = [(a.at, number, ORDER) for number, a in enumerate(world.attempts)]  # already a heap: sorted
    asks_at = {"at authorization": None, "before shipping": SHIP, "at capture": CAPTURE}[moment]

    while events:
        now, number, step = heapq.heappop(events)
        fate, code = fates[number], None
        a = fate.order
        gate = gates[a.gateway]
        before = gate.checks
        try:
            if step == ORDER:
                holds[number] = gate.decide_links(a.links, str(number), a.amount, now)
            elif step == asks_at:
                gate.confirm(holds[number], a.amount, now)
        except Refused as refused:
            code = refused.code
        fate.checks[step] += gate.checks - before

        if step == ORDER:
            fate.refused = code
            if code is None:
                heapq.heappush(events, (a.ship_at, number, SHIP))
        elif code in ("status_unavailable", "status_too_old"):
            fate.late |= step == SHIP
            heapq.heappush(events, (now + RETRY, number, step))
        elif step == CAPTURE:
            fate.captured, fate.unpaid = (now, None) if code is None else (None, code)
        elif code is None:
            fate.shipped = now
            heapq.heappush(events, (now + a.capture_at - a.ship_at, number, CAPTURE))
        else:
            fate.stopped = code
    return fates


def tally(world: Built, fates: list[Fate]) -> Orders:
    r, per_gateway, per_revocation = Orders(), defaultdict(int), defaultdict(int)

    def add(bucket: str, amount: int) -> None:
        setattr(r, bucket, getattr(r, bucket) + amount)

    for fate in fates:
        a = fate.order
        if a.kind == "good":
            r.honest_orders += 1
            r.honest_value += a.amount
            r.checks += sum(fate.checks)
            r.waited += fate.late
            if fate.late and fate.shipped is not None:
                r.longest_wait = max(r.longest_wait, fate.shipped - a.ship_at)

        if fate.refused is not None:
            honest = "over_budget" if fate.refused == "budget_exceeded" else "declined"
            add({"good": honest, "early": "refused_early", "stale": "refused_new"}[a.kind], a.amount)
        elif fate.stopped == "revoked":
            add({"good": "stopped_honest", "early": "stopped_thief", "stale": "stopped_new"}[a.kind], a.amount)
        elif fate.stopped is not None:
            r.expired += a.amount
        elif fate.unpaid is not None:
            r.unpaid += a.amount
        else:
            cut, digest = min((world.revoked_at.get(d, fate.shipped + 1), d) for _, d in a.links)
            if cut > fate.shipped:
                r.paid_live += a.amount
                continue
            per_gateway[digest, a.gateway] += a.amount
            per_revocation[digest] += a.amount
            add("paid_new" if a.kind == "stale" else "paid_open", a.amount)
            r.paid_open_thief += a.amount * (a.kind == "early")
    r.worst_at_one_gateway = max(per_gateway.values(), default=0)
    r.worst_revocation = max(per_revocation.values(), default=0)
    return r


def score_orders(world: Built, freshness: Freshness, moment: str, reasons: Reasons | None = None) -> Orders:
    return tally(world, replay(world, freshness, moment, reasons))


def score_orders_all(worlds: list[Built], freshness: Freshness, moment: str, reasons: Reasons | None = None) -> Orders:
    return reduce(Orders.__add__, (score_orders(world, freshness, moment, reasons) for world in worlds))
