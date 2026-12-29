"""Revocation status, published by whoever signed the grant.

The issuer of a grant is the only party that can revoke it, so each issuer signs its own list. A
snapshot carries the time it was signed. Its age counts from then, not from when it was fetched.
"""

from dataclasses import dataclass, replace
from typing import Callable, Iterable, Protocol

from authority.grants import Key, canonical, signed_by


class StatusUnavailable(Exception):
    """No answer that can be trusted: an outage, a bad signature or the wrong issuer."""


@dataclass(frozen=True)
class Snapshot:
    issuer: str
    issued_at: int
    revoked: frozenset[str]  # grant digests
    signature: str = ""

    def body(self) -> bytes:
        return canonical({"issuer": self.issuer, "issued_at": self.issued_at, "revoked": sorted(self.revoked)})

    def is_revoked(self, digest: str) -> bool:
        return digest in self.revoked


class StatusSource(Protocol):
    def fetch(self, issuer: str, now: int) -> Snapshot: ...


class PlainStatus:
    """Revocation lists without signatures. The bench uses it: a signature costs time and never
    changes which payment is admitted."""

    def __init__(self, publish_every: int = 1, outages: dict[str, list[tuple[int, int]]] | None = None):
        self.publish_every = publish_every
        self.outages = outages or {}
        self.revoked_at: dict[str, dict[str, int]] = {}

    def revoke(self, digest: str, issuer: str, at: int) -> None:
        self.revoked_at.setdefault(issuer, {})[digest] = at

    def fetch(self, issuer: str, now: int) -> Snapshot:
        if any(start <= now < end for start, end in self.outages.get(issuer, ())):
            raise StatusUnavailable(issuer)
        issued_at = now - now % self.publish_every
        revoked = frozenset(d for d, at in self.revoked_at.get(issuer, {}).items() if at <= issued_at)
        return Snapshot(issuer, issued_at, revoked)


class SignedStatus(PlainStatus):
    """The same lists, signed by the issuer and checked on arrival."""

    def __init__(self, issuers: Iterable[Key], **kwargs):
        super().__init__(**kwargs)
        self.keys = {key.public: key for key in issuers}
        self.tamper: Callable[[Snapshot], Snapshot] = lambda snapshot: snapshot  # network attacker hook

    def fetch(self, issuer: str, now: int) -> Snapshot:
        if issuer not in self.keys:
            raise StatusUnavailable(issuer)
        plain = super().fetch(issuer, now)
        received = self.tamper(replace(plain, signature=self.keys[issuer].sign(plain.body())))
        if received.issuer != issuer or received.issued_at > now:
            raise StatusUnavailable(issuer)
        if not signed_by(issuer, received.body(), received.signature):
            raise StatusUnavailable(issuer)
        return received
