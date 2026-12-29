from dataclasses import replace

import pytest

from authority.grants import Key
from authority.status import SignedStatus, StatusUnavailable

ISSUER, OTHER = Key.from_seed("issuer"), Key.from_seed("other")


def test_revocation_is_visible_from_the_second_it_happens():
    status = SignedStatus([ISSUER])
    status.revoke("g1", ISSUER.public, at=50)
    assert not status.fetch(ISSUER.public, 49).is_revoked("g1")
    assert status.fetch(ISSUER.public, 50).is_revoked("g1")


def test_published_list_carries_its_own_age():
    status = SignedStatus([ISSUER], publish_every=60)
    status.revoke("g1", ISSUER.public, at=50)
    snapshot = status.fetch(ISSUER.public, 59)
    assert snapshot.issued_at == 0 and not snapshot.is_revoked("g1")
    assert status.fetch(ISSUER.public, 60).is_revoked("g1")


def test_outage_raises_instead_of_answering():
    status = SignedStatus([ISSUER], outages={ISSUER.public: [(10, 20)]})
    status.fetch(ISSUER.public, 9)
    with pytest.raises(StatusUnavailable):
        status.fetch(ISSUER.public, 10)
    status.fetch(ISSUER.public, 20)


def test_forged_snapshot_counts_as_no_answer():
    status = SignedStatus([ISSUER])
    status.tamper = lambda snapshot: replace(snapshot, revoked=frozenset())
    status.revoke("g1", ISSUER.public, at=1)
    with pytest.raises(StatusUnavailable):
        status.fetch(ISSUER.public, 5)


def test_snapshot_from_another_issuer_counts_as_no_answer():
    status = SignedStatus([ISSUER, OTHER])
    genuine = status.fetch(OTHER.public, 5)
    status.tamper = lambda snapshot: genuine
    with pytest.raises(StatusUnavailable):
        status.fetch(ISSUER.public, 5)


def test_unknown_issuer_counts_as_no_answer():
    with pytest.raises(StatusUnavailable):
        SignedStatus([]).fetch(ISSUER.public, 5)


def test_a_list_dated_in_the_future_counts_as_no_answer():
    status = SignedStatus([ISSUER])
    future = replace(status.fetch(ISSUER.public, 5), issued_at=10**9)
    future = replace(future, signature=ISSUER.sign(future.body()))
    status.tamper = lambda snapshot: future
    with pytest.raises(StatusUnavailable):
        status.fetch(ISSUER.public, 5)
