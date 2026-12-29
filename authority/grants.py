"""Signed grant chains: who may spend what, for whom, and who said so.

Each grant is signed by the holder of the grant above it and may only narrow it. `verify` needs no
network. It proves the authority was given. It cannot prove the authority is still there, and it
cannot see what sibling grants have spent. That is the job of `gate.py`.
"""

import hashlib
import itertools
import json
from dataclasses import asdict, dataclass, replace

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

REQUEST_TTL = 60  # seconds a signed payment request stays usable


class Refused(Exception):
    """A payment that must not go through. `code` is stable, `grant_id` names the grant at fault."""

    def __init__(self, code: str, grant_id: str | None = None):
        super().__init__(code if grant_id is None else f"{code}: {grant_id}")
        self.code, self.grant_id = code, grant_id


@dataclass(frozen=True)
class Key:
    private: Ed25519PrivateKey
    public: str

    @classmethod
    def from_seed(cls, seed: str) -> "Key":
        """Deterministic key for tests, demos and benches. Never use this for real keys."""
        private = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(seed.encode()).digest())
        return cls(private, private.public_key().public_bytes_raw().hex())

    def sign(self, body: bytes) -> str:
        return self.private.sign(body).hex()


def signed_by(public: str, body: bytes, signature: str) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public)).verify(bytes.fromhex(signature), body)
    except (InvalidSignature, ValueError):
        return False
    return True


def canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


@dataclass(frozen=True)
class Limits:
    merchants: tuple[str, ...]  # merchant categories
    per_payment: int  # minor units
    budget: int  # minor units, shared by this grant and everything delegated from it
    starts: int
    expires: int
    depth: int  # grants allowed in the chain from this one down, itself included

    def within(self, parent: "Limits") -> bool:
        return (
            set(self.merchants) <= set(parent.merchants)
            and self.per_payment <= parent.per_payment
            and self.budget <= parent.budget
            and self.starts >= parent.starts
            and self.expires <= parent.expires
            and self.depth <= parent.depth
        )


@dataclass(frozen=True)
class Grant:
    id: str
    principal: str  # the party accountable for the spend, the same in every link
    signer: str
    holder: str
    limits: Limits
    parent: str | None  # digest of the exact grant above, so a child cannot be moved
    signature: str = ""

    def body(self) -> bytes:
        return canonical({k: v for k, v in asdict(self).items() if k != "signature"})

    def digest(self) -> str:
        """Identity of the grant. The signature stays out: its hex can be re-cased by any holder,
        and a new identity would mean a fresh budget and a clean revocation record."""
        return hashlib.sha256(self.body()).hexdigest()


@dataclass(frozen=True)
class Request:
    grants: tuple[Grant, ...]
    id: str
    merchant: str
    amount: int
    at: int
    signature: str = ""

    def body(self) -> bytes:
        leaf = self.grants[-1].digest() if self.grants else None
        return canonical({"leaf": leaf, "id": self.id, "merchant": self.merchant, "amount": self.amount, "at": self.at})


def issue(signer: Key, principal: str, holder: str, limits: Limits, grant_id: str, parent: Grant | None = None) -> Grant:
    grant = Grant(grant_id, principal, signer.public, holder, limits, parent.digest() if parent else None)
    return replace(grant, signature=signer.sign(grant.body()))


def delegate(parent: Grant, signer: Key, holder: str, limits: Limits, grant_id: str, principal: str | None = None) -> Grant:
    return issue(signer, principal or parent.principal, holder, limits, grant_id, parent)


def sign_payment(grants: tuple[Grant, ...], key: Key, payment_id: str, merchant: str, amount: int, at: int) -> Request:
    request = Request(tuple(grants), payment_id, merchant, amount, at)
    return replace(request, signature=key.sign(request.body()))


def verify(request: Request, roots: dict[str, str], now: int) -> Request:
    """Check everything that can be checked offline. Returns the request or raises `Refused`."""
    grants = request.grants
    if not grants or roots.get(grants[0].principal) != grants[0].signer or grants[0].parent is not None:
        raise Refused("untrusted_root")
    if any(not signed_by(g.signer, g.body(), g.signature) for g in grants):
        raise Refused("bad_signature")
    if not signed_by(grants[-1].holder, request.body(), request.signature):
        raise Refused("bad_signature")
    for parent, child in itertools.pairwise(grants):
        if child.parent != parent.digest() or child.signer != parent.holder:
            raise Refused("broken_link", child.id)
        if child.principal != parent.principal:
            raise Refused("wrong_principal", child.id)
        if not child.limits.within(parent.limits):
            raise Refused("widened", child.id)
    for position, grant in enumerate(grants):
        if len(grants) - position > grant.limits.depth:
            raise Refused("too_deep", grant.id)
    check_payment(request, now)
    return request


def check_payment(request: Request, now: int) -> None:
    """The payment against the last grant. Narrowing makes the last grant the tightest one."""
    leaf = request.grants[-1]
    if type(request.amount) is not int or request.amount <= 0:
        raise Refused("bad_amount")
    if not leaf.limits.starts <= now < leaf.limits.expires:
        raise Refused("expired", leaf.id)
    if not 0 <= now - request.at <= REQUEST_TTL:
        raise Refused("stale_request")
    if request.amount > leaf.limits.per_payment:
        raise Refused("over_payment_limit", leaf.id)
    if request.merchant not in leaf.limits.merchants:
        raise Refused("merchant_not_allowed", leaf.id)
