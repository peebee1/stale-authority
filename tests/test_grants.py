from dataclasses import replace

import pytest

from authority.grants import Key, Limits, Refused, delegate, issue, sign_payment, verify

DAY = 86_400
CUSTOMER, PROVIDER, WORKER, MALLORY = (Key.from_seed(n) for n in ("customer", "provider", "worker", "mallory"))
ROOTS = {"acme": CUSTOMER.public}
WIDE = Limits(merchants=("cloud", "travel"), per_payment=100_00, budget=500_00, starts=0, expires=DAY, depth=3)


def chain(limits=WIDE, child=WIDE):
    root = issue(CUSTOMER, "acme", PROVIDER.public, limits, "g0")
    return (root, delegate(root, PROVIDER, WORKER.public, child, "g1"))


def pay(grants, key=WORKER, amount=10_00, merchant="cloud", at=100, pid="p1"):
    return sign_payment(grants, key, pid, merchant, amount, at)


def refusal(request, now=100):
    with pytest.raises(Refused) as caught:
        verify(request, ROOTS, now)
    return caught.value.code


def test_valid_chain_is_accepted():
    assert [g.id for g in verify(pay(chain()), ROOTS, 100).grants] == ["g0", "g1"]


def test_payment_changed_after_signing_is_refused():
    assert refusal(replace(pay(chain()), amount=99_00)) == "bad_signature"


def test_grant_presented_by_another_key_is_refused():
    assert refusal(pay(chain(), key=MALLORY)) == "bad_signature"


def test_unknown_root_is_refused():
    root = issue(MALLORY, "acme", WORKER.public, WIDE, "g0")
    assert refusal(pay((root,))) == "untrusted_root"


@pytest.mark.parametrize(
    "wider",
    [{"per_payment": 200_00}, {"budget": 900_00}, {"merchants": ("cloud", "crypto")}, {"expires": 2 * DAY}, {"starts": -5}],
)
def test_child_wider_than_parent_is_refused(wider):
    assert refusal(pay(chain(child=replace(WIDE, **wider)))) == "widened"


def test_child_moved_under_a_different_parent_is_refused():
    narrow = issue(CUSTOMER, "acme", PROVIDER.public, replace(WIDE, per_payment=5_00), "narrow")
    child = delegate(narrow, PROVIDER, WORKER.public, replace(WIDE, per_payment=5_00), "g1")
    broad = issue(CUSTOMER, "acme", PROVIDER.public, WIDE, "broad")
    assert refusal(pay((broad, child), amount=1_00)) == "broken_link"


def test_child_signed_by_someone_other_than_the_parent_holder_is_refused():
    root = chain()[0]
    assert refusal(pay((root, delegate(root, MALLORY, WORKER.public, WIDE, "g1")))) == "broken_link"


def test_child_naming_another_principal_is_refused():
    root = chain()[0]
    child = delegate(root, PROVIDER, WORKER.public, WIDE, "g1", principal="globex")
    assert refusal(pay((root, child))) == "wrong_principal"


def test_chain_longer_than_the_root_allows_is_refused():
    assert refusal(pay(chain(limits=replace(WIDE, depth=1), child=replace(WIDE, depth=1)))) == "too_deep"


@pytest.mark.parametrize(
    ("kwargs", "now", "code"),
    [
        ({"amount": 100_01}, 100, "over_payment_limit"),
        ({"amount": 0}, 100, "bad_amount"),
        ({"amount": -5}, 100, "bad_amount"),
        ({"merchant": "casino"}, 100, "merchant_not_allowed"),
        ({"at": DAY}, DAY, "expired"),
        ({"at": 100}, 100 + 61, "stale_request"),
    ],
)
def test_payment_outside_the_grant_is_refused(kwargs, now, code):
    assert refusal(pay(chain(), **kwargs), now) == code


def test_empty_chain_is_refused():
    with pytest.raises(Refused, match="untrusted_root"):
        verify(replace(pay(chain()), grants=()), ROOTS, 100)


def test_recasing_a_signature_does_not_create_a_new_grant():
    leaf = chain()[-1]
    recased = replace(leaf, signature=leaf.signature.upper())
    assert recased != leaf and recased.digest() == leaf.digest()


def test_a_child_cannot_pose_as_a_root_by_hiding_its_parent():
    narrow = issue(CUSTOMER, "acme", CUSTOMER.public, replace(WIDE, expires=50), "g0")
    child = delegate(narrow, CUSTOMER, WORKER.public, WIDE, "g1")
    assert refusal(pay((narrow, child))) == "widened"
    assert refusal(pay((child,))) == "untrusted_root"
