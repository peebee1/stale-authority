"""The same orders, with the merchant asking at three different moments.

An order is authorized, shipped and captured. The customer can revoke between any two of those. Once
goods have left somebody is out of pocket, so an order counts as paid on revoked authority when the
goods left at or after the revocation.
"""

import heapq
from collections import defaultdict
from dataclasses import dataclass, fields
from functools import reduce

from authority.gate import Freshness, Gate, Ledger
from authority.grants import Refused
from authority.status import PlainStatus
from authority.world import Built

MOMENTS = ("at authorization", "before shipping", "at capture")
RETRY = 3_600  # seconds a merchant waits before asking again during an outage
ORDER, SHIP, CAPTURE = range(3)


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


def score_orders(world: Built, freshness: Freshness, moment: str) -> Orders:
    status, ledger = PlainStatus(outages=world.outages), Ledger()
    for digest, at in world.revoked_at.items():
        status.revoke(digest, world.revoked_by[digest], at)
    gates = [Gate(world.roots, status, freshness, ledger) for _ in range(world.config.gateways)]
    r, per_gateway, per_revocation = Orders(), defaultdict(int), defaultdict(int)
    events = [(a.at, number, ORDER) for number, a in enumerate(world.attempts)]  # already a heap: sorted
    holds, shipped, late = {}, {}, set()
    asks_at = {"at authorization": None, "before shipping": SHIP, "at capture": CAPTURE}[moment]

    while events:
        now, number, step = heapq.heappop(events)
        a = world.attempts[number]
        gate, honest, code = gates[a.gateway], a.kind == "good", None
        before = gate.checks
        try:
            if step == ORDER:
                holds[number] = gate.decide_links(a.links, str(number), a.amount, now)
            elif step == asks_at:
                gate.confirm(holds[number], a.amount, now)
        except Refused as refused:
            code = refused.code
        if honest:
            r.checks += gate.checks - before

        if step == ORDER:
            r.honest_orders += honest
            r.honest_value += a.amount * honest
            if code is None:
                heapq.heappush(events, (a.ship_at, number, SHIP))
            elif a.kind == "stale":
                r.refused_new += a.amount
            elif a.kind == "early":
                r.refused_early += a.amount
            elif code == "budget_exceeded":
                r.over_budget += a.amount
            else:
                r.declined += a.amount
        elif code in ("status_unavailable", "status_too_old"):
            if step == SHIP and honest:
                late.add(number)
            heapq.heappush(events, (now + RETRY, number, step))
        elif step == SHIP and code is None:
            shipped[number] = now
            heapq.heappush(events, (now + a.capture_at - a.ship_at, number, CAPTURE))
            if number in late:
                r.longest_wait = max(r.longest_wait, now - a.ship_at)
        elif step == SHIP and code == "revoked":
            bucket = {"good": "stopped_honest", "early": "stopped_thief", "stale": "stopped_new"}[a.kind]
            setattr(r, bucket, getattr(r, bucket) + a.amount)
        elif step == SHIP:
            r.expired += a.amount
        elif code is not None:
            r.unpaid += a.amount
        else:
            cut, digest = min((world.revoked_at.get(d, shipped[number] + 1), d) for _, d in a.links)
            if cut > shipped[number]:
                r.paid_live += a.amount
                continue
            per_gateway[digest, a.gateway] += a.amount
            per_revocation[digest] += a.amount
            if a.kind == "stale":
                r.paid_new += a.amount
            else:
                r.paid_open += a.amount
                r.paid_open_thief += a.amount * (not honest)
    r.waited = len(late)
    r.worst_at_one_gateway = max(per_gateway.values(), default=0)
    r.worst_revocation = max(per_revocation.values(), default=0)
    return r


def score_orders_all(worlds: list[Built], freshness: Freshness, moment: str) -> Orders:
    return reduce(Orders.__add__, (score_orders(world, freshness, moment) for world in worlds))
