import itertools

from authority.attacks import ATTACKS, VERIFIERS, run_attacks


def test_valid_payment_passes_every_verifier():
    assert all(run_attacks()["control"].values())


def test_full_gate_refuses_every_attack():
    results = run_attacks()
    assert [name for name in ATTACKS if results[name]["gate"]] == []


def test_offline_chain_check_misses_exactly_what_needs_shared_state():
    results = run_attacks()
    missed = {name for name in ATTACKS if results[name]["offline_chain"]}
    assert missed == {"replayed_payment", "sibling_overspend", "revoked_agent", "revoked_parent", "self_vouching"}


def test_every_weaker_verifier_misses_something_the_next_one_catches():
    results = run_attacks()
    missed = {v: {name for name in ATTACKS if results[name][v]} for v in VERIFIERS}
    order = list(VERIFIERS)
    assert all(missed[strong] < missed[weak] for weak, strong in itertools.pairwise(order))
