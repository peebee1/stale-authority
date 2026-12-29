"""The gate: the one place that sees every payment, so the one place that can hold state.

`authenticate` is offline proof. `decide` adds what a token cannot carry: replay, the budget shared
by siblings, and how much has been admitted since the last trustworthy revocation status.
"""

from collections import defaultdict, deque
from dataclasses import dataclass, field

from authority.grants import Grant, Refused, Request, verify
from authority.status import Snapshot, StatusSource, StatusUnavailable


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
class Ledger:
    """Spend and payment ids. Gates that share a budget must share one of these."""

    spent: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    seen: set[tuple[str, str]] = field(default_factory=set)


class Unverified:
    """Payments admitted under one grant since its issuer last signed a status."""

    def __init__(self):
        self.entries: deque[tuple[int, int]] = deque()
        self.total = 0

    def add(self, at: int, amount: int) -> None:
        self.entries.append((at, amount))
        self.total += amount

    def settle(self, issued_at: int) -> None:
        while self.entries and self.entries[0][0] <= issued_at:
            self.total -= self.entries.popleft()[1]


class Gate:
    def __init__(self, roots: dict[str, str], status: StatusSource, freshness: Freshness, ledger: Ledger | None = None):
        self.roots, self.status, self.freshness = roots, status, freshness
        self.ledger = ledger if ledger is not None else Ledger()
        self.snapshots: dict[str, Snapshot] = {}
        self.unverified: dict[str, Unverified] = defaultdict(Unverified)
        self.dead: set[str] = set()  # revocation is permanent, so remember it through outages
        self.checks = 0

    def pay(self, request: Request, now: int) -> None:
        """Admit the payment or raise `Refused`."""
        self.decide(self.authenticate(request, now), now)

    def authenticate(self, request: Request, now: int) -> Request:
        return verify(request, self.roots, now)

    def decide(self, request: Request, now: int) -> None:
        links = [(grant, grant.digest()) for grant in request.grants]
        self.decide_links(links, request.id, request.amount, now)

    def decide_links(self, links: list[tuple[Grant, str]], payment_id: str, amount: int, now: int) -> None:
        payment = (links[-1][1], payment_id)
        if payment in self.ledger.seen:
            raise Refused("replay")
        for grant, digest in links:
            if self.ledger.spent[digest] + amount > grant.limits.budget:
                raise Refused("budget_exceeded", grant.id)
        for grant, digest in links[-1:] if self.freshness.leaf_only else links:
            if digest not in self.dead and self._stale(grant.signer, digest, amount, now):
                self._refresh(grant, digest, amount, now)
            if digest in self.dead:
                raise Refused("revoked", grant.id)
        self.ledger.seen.add(payment)
        for _, digest in links:
            self.ledger.spent[digest] += amount
            self.unverified[digest].add(now, amount)

    def _stale(self, issuer: str, digest: str, amount: int, now: int) -> bool:
        rule, snapshot = self.freshness, self.snapshots.get(issuer)
        waiting = self.unverified[digest]
        if snapshot is not None:
            if digest in snapshot.revoked:
                self.dead.add(digest)
                return False
            waiting.settle(snapshot.issued_at)
            if snapshot.issued_at >= now:
                return False
        if rule.max_age is not None and (snapshot is None or now - snapshot.issued_at > rule.max_age):
            return True
        if rule.max_count is not None and len(waiting.entries) + 1 > rule.max_count:
            return True
        return rule.max_spend is not None and waiting.total + amount > rule.max_spend

    def _refresh(self, grant: Grant, digest: str, amount: int, now: int) -> None:
        self.checks += 1
        try:
            fresh = self.status.fetch(grant.signer, now)
        except StatusUnavailable:
            fresh, problem = None, "status_unavailable"
        else:
            held, problem = self.snapshots.get(grant.signer), "status_too_old"
            if held is None or fresh.issued_at > held.issued_at:  # a replayed old list must not win
                self.snapshots[grant.signer] = fresh
        if fresh is not None and not self._stale(grant.signer, digest, amount, now):
            return
        if self.unverified[digest].total + amount > self.freshness.outage_spend:
            raise Refused(problem, grant.id)
