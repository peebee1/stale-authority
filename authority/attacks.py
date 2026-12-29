"""Fourteen ways to spend money you were not given, run against four verifiers.

An attack returns the payments to present, in order. It succeeds if the last one is admitted.
"""

from collections.abc import Callable
from dataclasses import replace

from authority.gate import Freshness, Gate
from authority.grants import Key, Limits, Refused, check_payment, delegate, issue, sign_payment, signed_by, verify
from authority.status import SignedStatus

DAY = 86_400
CUSTOMER, PROVIDER, WORKER, SIBLING, MALLORY = (
    Key.from_seed(n) for n in ("customer", "provider", "worker", "sibling", "mallory")
)
ROOTS = {"acme": CUSTOMER.public}
LIMITS = Limits(merchants=("cloud",), per_payment=500_00, budget=1_000_00, starts=0, expires=DAY, depth=3)
NOW = 1_000

ROOT = issue(CUSTOMER, "acme", PROVIDER.public, LIMITS, "root")


def child(key=WORKER, parent=ROOT, name="child", principal=None, **changes):
    return delegate(parent, PROVIDER, key.public, replace(LIMITS, **changes), name, principal)


CHILD = child()


def pay(grants=(ROOT, CHILD), key=WORKER, amount=100_00, merchant="cloud", at=NOW, pid="p"):
    return sign_payment(grants, key, pid, merchant, amount, at)


def control(status):
    return [pay()]


def changed_amount(status):
    return [replace(pay(), amount=400_00)]


def stolen_grant(status):
    return [pay(key=MALLORY)]


def forged_root(status):
    return [pay((issue(MALLORY, "acme", MALLORY.public, LIMITS, "root"),), MALLORY)]


def raised_limit(status):
    return [pay((ROOT, child(per_payment=5_000_00)), amount=900_00)]


def added_merchant(status):
    return [pay((ROOT, child(merchants=("cloud", "crypto"))), merchant="crypto")]


def outlived_parent(status):
    return [pay((ROOT, child(expires=9 * DAY)), at=2 * DAY)]


def moved_to_wider_parent(status):
    narrow = issue(CUSTOMER, "acme", PROVIDER.public, replace(LIMITS, expires=NOW - 1), "expired")
    return [pay((ROOT, delegate(narrow, PROVIDER, WORKER.public, LIMITS, "child")))]


def swapped_principal(status):
    return [pay((ROOT, child(principal="globex")))]


def too_many_hops(status):
    short = issue(CUSTOMER, "acme", PROVIDER.public, replace(LIMITS, depth=1), "root")
    return [pay((short, child(parent=short, depth=1)))]


def replayed_payment(status):
    return [pay(), pay()]


def sibling_overspend(status):
    first = [pay((ROOT, CHILD), amount=500_00, pid=f"a{n}") for n in range(2)]
    return first + [pay((ROOT, child(SIBLING, name="sibling")), SIBLING, 500_00, pid="b")]


def revoked_agent(status):
    status.revoke(CHILD.digest(), PROVIDER.public, NOW - 10)
    return [pay()]


def revoked_parent(status):
    status.revoke(ROOT.digest(), CUSTOMER.public, NOW - 10)
    return [pay()]


def self_vouching(status):
    """The provider's key is stolen and its grant revoked. The thief mints a child and, as the
    child's issuer, truthfully signs a list that says the child was never revoked."""
    status.revoke(ROOT.digest(), CUSTOMER.public, NOW - 10)
    return [pay((ROOT, child(MALLORY, name="minted")), MALLORY)]


ATTACKS: dict[str, Callable] = {
    f.__name__: f
    for f in (
        changed_amount, stolen_grant, forged_root, raised_limit, added_merchant, outlived_parent,
        moved_to_wider_parent, swapped_principal, too_many_hops, replayed_payment, sibling_overspend,
        revoked_agent, revoked_parent, self_vouching,
    )
}  # fmt: skip


def signatures_only(status):
    """Every signature is valid and the payment fits the last grant. Links are not compared."""

    def admit(request, now):
        grants = request.grants
        if ROOTS.get(grants[0].principal) != grants[0].signer:
            raise Refused("untrusted_root")
        if not all(signed_by(g.signer, g.body(), g.signature) for g in grants):
            raise Refused("bad_signature")
        if not signed_by(grants[-1].holder, request.body(), request.signature):
            raise Refused("bad_signature")
        check_payment(request, now)

    return admit


VERIFIERS: dict[str, Callable] = {
    "signatures_only": signatures_only,
    "offline_chain": lambda status: lambda request, now: verify(request, ROOTS, now),
    "gate_last_link": lambda status: Gate(ROOTS, status, Freshness(max_age=0, leaf_only=True)).authorize,
    "gate": lambda status: Gate(ROOTS, status, Freshness(max_spend=50_00)).authorize,
}


def admitted(attack: Callable, verifier: Callable) -> bool:
    status = SignedStatus([CUSTOMER, PROVIDER])
    requests, admit = attack(status), verifier(status)
    outcome = False
    for request in requests:
        try:
            admit(request, request.at)
            outcome = True
        except Refused:
            outcome = False
    return outcome


def run_attacks() -> dict[str, dict[str, bool]]:
    """True means the payment went through."""
    cases = {"control": control, **ATTACKS}
    return {name: {v: admitted(attack, make) for v, make in VERIFIERS.items()} for name, attack in cases.items()}
