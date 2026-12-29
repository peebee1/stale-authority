"""Score freshness rules on the same synthetic weeks."""

from collections import defaultdict
from dataclasses import dataclass, fields
from functools import reduce

from authority.gate import Freshness, Gate, Ledger
from authority.grants import Refused
from authority.status import PlainStatus
from authority.world import WEEK, Built


@dataclass
class Score:
    """Money in minor units. Good payments had live authority, stale ones did not."""

    good_admitted: int = 0
    good_declined: int = 0  # refused only because no fresh status could be had
    good_over_budget: int = 0
    good_count: int = 0
    stale: int = 0
    stale_refused: int = 0
    checks: int = 0  # status requests caused by good payments
    worst_revocation: int = 0
    worst_at_one_gateway: int = 0
    longest_stale: int = 0  # seconds from a revocation to the last payment admitted on it

    def __add__(self, other: "Score") -> "Score":
        merge = {f.name: max if f.name.startswith(("worst", "longest")) else int.__add__ for f in fields(self)}
        return Score(**{name: how(getattr(self, name), getattr(other, name)) for name, how in merge.items()})


def score(world: Built, freshness: Freshness, publish_every: int = 1) -> Score:
    status, ledger = PlainStatus(publish_every, world.outages), Ledger()
    for digest, at in world.revoked_at.items():
        status.revoke(digest, world.revoked_by[digest], at)
    gates = [Gate(world.roots, status, freshness, ledger) for _ in range(world.config.gateways)]
    result, per_gateway, per_revocation = Score(), defaultdict(int), defaultdict(int)

    for number, a in enumerate(world.attempts):
        gate, reason = gates[a.gateway], None
        before = gate.checks
        try:
            gate.decide_links(a.links, str(number), a.amount, a.at)
        except Refused as refused:
            reason = refused.code
        if a.kind == "good":
            result.good_count += 1
            result.checks += gate.checks - before
            if reason is None:
                result.good_admitted += a.amount
            elif reason == "budget_exceeded":
                result.good_over_budget += a.amount
            else:
                result.good_declined += a.amount
        elif a.kind == "stale" and reason is None:
            result.stale += a.amount
            cut, digest = min((world.revoked_at.get(d, a.at + 1), d) for _, d in a.links)
            per_gateway[digest, a.gateway] += a.amount
            per_revocation[digest] += a.amount
            result.longest_stale = max(result.longest_stale, a.at - cut)
        elif a.kind == "stale":
            result.stale_refused += a.amount
    result.worst_at_one_gateway = max(per_gateway.values(), default=0)
    result.worst_revocation = max(per_revocation.values(), default=0)
    return result


def score_all(worlds: list[Built], freshness: Freshness, publish_every: int = 1) -> Score:
    return reduce(Score.__add__, (score(world, freshness, publish_every) for world in worlds))


def match_checks(worlds: list[Built], name: str, checks: int) -> tuple[int, Score]:
    """The loosest setting of a rival rule, to within two percent, that still makes at least `checks`
    status requests. Rounding this way gives the rival the advantage."""
    keeps, drops = 0, 2 * WEEK if name == "max_age" else 1_024
    best = score_all(worlds, Freshness(**{name: keeps}))
    while drops - keeps > max(1, keeps // 50):
        middle = (keeps + drops) // 2
        result = score_all(worlds, Freshness(**{name: middle}))
        if result.checks >= checks:
            keeps, best = middle, result
        else:
            drops = middle
    return keeps, best
