import math
import random

import pytest

from authority.gate import Freshness, Gate, Ledger
from authority.grants import Key, Limits, Refused, delegate, issue, sign_payment
from authority.status import SignedStatus

DAY = 86_400
CUSTOMER, PROVIDER, WORKER, SIBLING = (Key.from_seed(n) for n in ("customer", "provider", "worker", "sibling"))
ROOTS = {"acme": CUSTOMER.public}
LIMITS = Limits(merchants=("cloud",), per_payment=100_00, budget=1_000_00, starts=0, expires=DAY, depth=3)
ROOT = issue(CUSTOMER, "acme", PROVIDER.public, LIMITS, "root")
CHILD = delegate(ROOT, PROVIDER, WORKER.public, LIMITS, "worker")
OTHER = delegate(ROOT, PROVIDER, SIBLING.public, LIMITS, "sibling")
ONLINE = Freshness(max_age=0)


def setup(freshness, **status):
    source = SignedStatus([CUSTOMER, PROVIDER], **status)
    return source, Gate(ROOTS, source, freshness)


def pay(gate, at, amount=10_00, pid=None, grants=(ROOT, CHILD), key=WORKER):
    gate.authorize(sign_payment(grants, key, pid or f"p{at}", "cloud", amount, at), at)


def code(gate, *args, **kwargs):
    with pytest.raises(Refused) as caught:
        pay(gate, *args, **kwargs)
    return caught.value.code


def test_same_payment_twice_is_refused():
    _, gate = setup(ONLINE)
    pay(gate, 1, pid="same")
    assert code(gate, 2, pid="same") == "replay"


def test_a_refused_payment_can_be_retried():
    _status, gate = setup(ONLINE, outages={CUSTOMER.public: [(1, 2)]})
    assert code(gate, 1, pid="same") == "status_unavailable"
    pay(gate, 2, pid="same")


def test_siblings_share_the_parent_budget():
    _, gate = setup(ONLINE)
    for at in range(1, 7):
        pay(gate, at, 100_00)
    for at in range(7, 11):
        pay(gate, at, 100_00, grants=(ROOT, OTHER), key=SIBLING)
    assert code(gate, 11, 1, grants=(ROOT, OTHER), key=SIBLING) == "budget_exceeded"


def test_gates_sharing_a_ledger_share_the_budget():
    status, ledger = SignedStatus([CUSTOMER, PROVIDER]), Ledger()
    first, second = (Gate(ROOTS, status, ONLINE, ledger) for _ in range(2))
    for at in range(1, 11):
        pay(first, at, 100_00)
    assert code(second, 11, 1) == "budget_exceeded"


@pytest.mark.parametrize(("grant", "issuer"), [(CHILD, PROVIDER), (ROOT, CUSTOMER)])
def test_revoking_any_link_stops_the_payment(grant, issuer):
    status, gate = setup(ONLINE)
    status.revoke(grant.digest(), issuer.public, at=5)
    pay(gate, 4)
    assert code(gate, 5) == "revoked"


def test_checking_only_the_last_link_misses_a_revoked_parent():
    status, gate = setup(Freshness(max_age=0, leaf_only=True))
    status.revoke(ROOT.digest(), CUSTOMER.public, at=5)
    pay(gate, 6)


def test_a_known_revocation_is_never_forgotten_during_an_outage():
    status, gate = setup(Freshness(max_age=0, outage_spend=math.inf), outages={CUSTOMER.public: [(10, 20)]})
    status.revoke(ROOT.digest(), CUSTOMER.public, at=5)
    assert code(gate, 6) == "revoked"
    assert code(gate, 12) == "revoked"


def test_max_age_reuses_the_answer_until_it_is_too_old():
    status, gate = setup(Freshness(max_age=60))
    status.revoke(ROOT.digest(), CUSTOMER.public, at=5)
    pay(gate, 4)
    pay(gate, 64)
    assert code(gate, 65) == "revoked"


def test_dollar_lease_checks_only_when_the_lease_would_be_passed():
    _, gate = setup(Freshness(max_spend=25_00))
    pay(gate, 1), pay(gate, 2)
    assert gate.checks == 0
    pay(gate, 3)
    assert gate.checks == 2  # one per issuer in the chain
    pay(gate, 4), pay(gate, 5)
    assert gate.checks == 2


def test_dollar_lease_keeps_paying_through_an_outage_until_it_is_used_up():
    _, gate = setup(Freshness(max_spend=25_00), outages={CUSTOMER.public: [(0, 100)]})
    pay(gate, 1), pay(gate, 2)
    assert code(gate, 3) == "status_unavailable"
    pay(gate, 100)


def test_a_payment_larger_than_the_lease_needs_a_status_signed_now():
    _, gate = setup(Freshness(max_spend=25_00), publish_every=60)
    assert code(gate, 61, 90_00) == "status_too_old"
    pay(gate, 120, 90_00)


@pytest.mark.parametrize("publish_every", [1, 30])
def test_stale_spend_per_revoked_grant_never_exceeds_the_lease(publish_every):
    lease, rng, hit = 250_00, random.Random(7), 0
    for trial in range(40):
        status, gate = setup(Freshness(max_spend=lease), publish_every=publish_every)
        revoked, issuer = rng.choice([(ROOT, CUSTOMER), (CHILD, PROVIDER)])
        cut, stale = rng.randrange(20, 300), 0
        status.revoke(revoked.digest(), issuer.public, at=cut)
        for at in range(1, 400, 3):
            grants, key = rng.choice([((ROOT, CHILD), WORKER), ((ROOT, OTHER), SIBLING)])
            amount = rng.randrange(1, 60_00)
            try:
                pay(gate, at, amount, grants=grants, key=key)
            except Refused:
                continue
            if at >= cut and revoked in grants:
                stale += amount
        assert stale <= lease
        hit += stale > 0
    assert hit > 5  # the bound was exercised, not vacuous


def test_a_replayed_old_status_does_not_reset_the_lease():
    status, gate = setup(Freshness(max_spend=25_00))
    old = {key.public: status.fetch(key.public, 0) for key in (CUSTOMER, PROVIDER)}
    status.revoke(ROOT.digest(), CUSTOMER.public, at=5)
    pay(gate, 1, 20_00), pay(gate, 4, 20_00), pay(gate, 6, 20_00)
    status.tamper = lambda snapshot: old[snapshot.issuer]
    assert code(gate, 7, 20_00) == "status_too_old"


def test_outage_lease_pays_a_little_and_then_stops():
    status, gate = setup(Freshness(max_age=0, outage_spend=25_00), outages={CUSTOMER.public: [(2, 100)]})
    status.revoke(ROOT.digest(), CUSTOMER.public, at=2)
    pay(gate, 1, 90_00)  # verified, so it does not use the lease
    pay(gate, 2), pay(gate, 3)
    assert code(gate, 4) == "status_unavailable"
    assert code(gate, 100) == "revoked"


def test_a_replayed_old_status_does_not_hide_a_siblings_revocation():
    status, gate = setup(Freshness(max_spend=25_00))
    old = status.fetch(PROVIDER.public, 0)
    status.revoke(OTHER.digest(), PROVIDER.public, at=5)
    pay(gate, 6, 90_00)  # fetches the list that names the sibling
    status.tamper = lambda snapshot: old if snapshot.issuer == PROVIDER.public else snapshot
    assert code(gate, 7, 90_00) == "status_too_old"
    assert code(gate, 8, 1_00, grants=(ROOT, OTHER), key=SIBLING) == "revoked"
