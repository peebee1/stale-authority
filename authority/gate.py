"""The gate: the one place that sees every payment, so the one place that can hold state.

`authenticate` is offline proof. `decide` adds what a token cannot carry: replay, the budget shared
by siblings, and how much has been admitted since the last trustworthy revocation status.

An admitted payment is a hold. The merchant confirms it before goods leave, which asks the freshness
rule again, and captures it after. A confirmed amount can always be captured, whatever is revoked later.

A revocation says from when orders are void. The gate compares that with its own record of when it
authorized the order, so neither the agent nor the merchant can backdate one.
"""

import math
from collections import OrderedDict, defaultdict
from dataclasses import dataclass, field

from authority.grants import Grant, Refused, Request, verify
from authority.status import Snapshot, StatusSource, StatusUnavailable

HOLD_TTL = 10 * 86_400  # seconds an authorization can wait to ship, as on Visa for online purchases
HoldId = tuple[str, str]  # digest of the last grant, payment id


@dataclass(frozen=True)
class Freshness:
    """When a remembered status is too old to pay on. Unset fields do not apply, so an empty rule
    never asks. Every policy in the bench is one row of this table."""

    max_age: int | None = None  # seconds since the status was signed
    max_count: int | None = None  # payments admitted since then, this one included
    max_spend: int | None = None  # minor units admitted since then, this one included: the dollar lease
    leaf_only: bool = False  # ask about the last grant and ignore the ones above it
    outage_spend: float = 0  # minor units admitted since the last status when no fresh one can be had:
    # 0 refuses, math.inf always pays, anything between is a lease that only outages can draw on


@dataclass
class Hold:
    links: list[tuple[Grant, str]]
    amount: int
    at: int
    confirmed: int = 0
    captured: int = 0
    closed: bool = False  # nothing more can be confirmed


@dataclass
class Ledger:
    """Spend and holds. Gates that share a budget must share one of these."""

    spent: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    holds: dict[HoldId, Hold] = field(default_factory=dict)


class Unverified:
    """Money admitted or confirmed under one grant since its issuer last signed a status, oldest first."""

    def __init__(self):
        self.entries: OrderedDict[tuple, tuple[int, int]] = OrderedDict()
        self.total = 0

    def add(self, key: tuple, at: int, amount: int) -> None:
        self.entries[key] = (at, amount)
        self.total += amount

    def held(self, key: tuple) -> int:
        return self.entries.get(key, (0, 0))[1]

    def drop(self, key: tuple, amount: int) -> None:
        at, held = self.entries.get(key, (0, 0))
        self.total -= min(held, amount)
        if held > amount:
            self.entries[key] = (at, held - amount)
        else:
            self.entries.pop(key, None)

    def settle(self, issued_at: int) -> None:
        while self.entries and next(iter(self.entries.values()))[0] <= issued_at:
            self.total -= self.entries.popitem(last=False)[1][1]


class Gate:
    def __init__(self, roots: dict[str, str], status: StatusSource, freshness: Freshness, ledger: Ledger | None = None):
        self.roots, self.status, self.freshness = roots, status, freshness
        self.ledger = ledger if ledger is not None else Ledger()
        self.snapshots: dict[str, Snapshot] = {}
        self.unverified: dict[str, Unverified] = defaultdict(Unverified)
        # Orders authorized at or after this time do not ship. Permanent, so remembered through outages.
        self.void_from: dict[str, int] = {}
        self.checks = 0

    def authorize(self, request: Request, now: int) -> HoldId:
        """Admit the payment and return its hold, or raise `Refused`."""
        return self.decide(self.authenticate(request, now), now)

    def authenticate(self, request: Request, now: int) -> Request:
        return verify(request, self.roots, now)

    def decide(self, request: Request, now: int) -> HoldId:
        links = [(grant, grant.digest()) for grant in request.grants]
        return self.decide_links(links, request.id, request.amount, now)

    def decide_links(self, links: list[tuple[Grant, str]], payment_id: str, amount: int, now: int) -> HoldId:
        hold_id = (links[-1][1], payment_id)
        if hold_id in self.ledger.holds:
            raise Refused("replay")
        for grant, digest in links:
            if self.ledger.spent[digest] + amount > grant.limits.budget:
                raise Refused("budget_exceeded", grant.id)
        self._require_live(links, hold_id, amount, now, now)
        self.ledger.holds[hold_id] = Hold(links, amount, now)
        for _, digest in links:
            self.ledger.spent[digest] += amount
            self.unverified[digest].add(hold_id, now, amount)
        return hold_id

    def confirm(self, hold_id: HoldId, amount: int, now: int) -> None:
        """Ask once more, right before goods worth `amount` leave. Raise `Refused` and nothing leaves.
        A revocation closes the hold. An outage does not, so the merchant can wait and ask again."""
        hold = self._hold(hold_id, amount)
        if hold.closed:
            raise Refused("hold_closed")
        if now - hold.at >= HOLD_TTL:
            self.void(hold_id)
            raise Refused("hold_expired")
        if hold.confirmed + amount > hold.amount:
            raise Refused("over_authorized")
        try:
            self._require_live(hold.links, hold_id, amount, now, hold.at)
        except Refused as refused:
            if refused.code == "revoked":
                self.void(hold_id)
            raise
        for _, digest in hold.links:  # the same money at a later time, so it is moved and not added
            self.unverified[digest].drop(hold_id, amount)
            self.unverified[digest].add((hold_id, hold.confirmed), now, amount)
        hold.confirmed += amount

    def capture(self, hold_id: HoldId, amount: int) -> None:
        """Take money for goods that left. No status is asked: that question belongs before shipping."""
        hold = self._hold(hold_id, amount)
        if hold.captured + amount > hold.confirmed:
            raise Refused("over_confirmed")
        hold.captured += amount

    def void(self, hold_id: HoldId) -> None:
        """Give back what has not shipped."""
        hold = self._hold(hold_id)
        if not hold.closed:
            hold.closed, rest = True, hold.amount - hold.confirmed
            for _, digest in hold.links:
                self.ledger.spent[digest] -= rest
                self.unverified[digest].drop(hold_id, rest)

    def _hold(self, hold_id: HoldId, amount: int = 1) -> Hold:
        if hold_id not in self.ledger.holds:
            raise Refused("unknown_hold")
        if type(amount) is not int or amount <= 0:
            raise Refused("bad_amount")
        return self.ledger.holds[hold_id]

    def _require_live(self, links: list[tuple[Grant, str]], hold_id: HoldId, amount: int, now: int, ordered: int) -> None:
        for grant, digest in links[-1:] if self.freshness.leaf_only else links:
            if self._stale(grant.signer, digest, hold_id, amount, now, ordered):
                self._refresh(grant, digest, hold_id, amount, now, ordered)
            if self._void(digest, ordered):
                raise Refused("revoked", grant.id)

    def _void(self, digest: str, ordered: int) -> bool:
        return ordered >= self.void_from.get(digest, math.inf)

    def _stale(self, issuer: str, digest: str, hold_id: HoldId, amount: int, now: int, ordered: int) -> bool:
        rule, snapshot = self.freshness, self.snapshots.get(issuer)
        waiting = self.unverified[digest]
        if snapshot is not None:
            if digest in snapshot.revoked:  # listed means no orders from now on, whatever time it names
                known = self.void_from.get(digest, snapshot.issued_at)
                self.void_from[digest] = min(known, snapshot.revoked[digest])
            if self._void(digest, ordered):
                return False
            waiting.settle(snapshot.issued_at)
            if snapshot.issued_at >= now:
                return False
        if rule.max_age is not None and (snapshot is None or now - snapshot.issued_at > rule.max_age):
            return True
        held = waiting.held(hold_id)
        if rule.max_count is not None and len(waiting.entries) + (held != amount) > rule.max_count:
            return True
        return rule.max_spend is not None and waiting.total + amount - min(held, amount) > rule.max_spend

    def _refresh(self, grant: Grant, digest: str, hold_id: HoldId, amount: int, now: int, ordered: int) -> None:
        self.checks += 1
        try:
            fresh = self.status.fetch(grant.signer, now)
        except StatusUnavailable:
            fresh, problem = None, "status_unavailable"
        else:
            held, problem = self.snapshots.get(grant.signer), "status_too_old"
            if held is None or fresh.issued_at > held.issued_at:  # a replayed old list must not win
                self.snapshots[grant.signer] = fresh
        if fresh is not None and not self._stale(grant.signer, digest, hold_id, amount, now, ordered):
            return
        waiting = self.unverified[digest]
        if waiting.total + amount - min(waiting.held(hold_id), amount) > self.freshness.outage_spend:
            raise Refused(problem, grant.id)
