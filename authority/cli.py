"""stale-authority demo | orders | reasons | attacks | bench | show | ui"""

import argparse
import json
from pathlib import Path

from authority.attacks import VERIFIERS, run_attacks
from authority.gate import Freshness, Gate
from authority.grants import Key, Limits, Refused, delegate, issue, sign_payment
from authority.orders import MOMENTS
from authority.report import POLICIES, write_results
from authority.status import SignedStatus
from authority.ui import page

RESULTS = Path(__file__).parent.parent / "results"
PAGE = Path(__file__).parent.parent / "docs" / "index.html"
THREE_AM = 3 * 3_600


def clock(at: int) -> str:
    return f"{at // 3600:02}:{at // 60 % 60:02}:{at % 60:02}"


def demo() -> dict[str, int]:
    """One night, two gates, real signatures. Returns what each gate paid after the revocation."""
    acme, opsbot, fixbot = (Key.from_seed(name) for name in ("acme", "opsbot", "fixbot"))
    limits = Limits(("cloud",), per_payment=500_00, budget=20_000_00, starts=0, expires=86_400, depth=2)
    root = issue(acme, "acme", opsbot.public, limits, "acme to opsbot")
    grants = (root, delegate(root, opsbot, fixbot.public, limits, "opsbot to fixbot"))
    status = SignedStatus([acme, opsbot])
    status.revoke(root.digest(), acme.public, THREE_AM)
    rules: dict[str, Freshness] = {name: POLICIES[name] for name in ("5 min lifetime", "$250 lease")}
    gates = {name: Gate({"acme": acme.public}, status, rule) for name, rule in rules.items()}
    stale = dict.fromkeys(gates, 0)

    print("acme lets opsbot spend, opsbot delegates to fixbot. At 03:00:00 acme revokes opsbot.")
    print("fixbot's key is stolen and keeps paying every 20 seconds.\n")
    print(f"{'time':10}{'USD':>8}   " + "".join(f"{name:26}" for name in gates))
    night = [(THREE_AM - 120, 40_00)] + [(THREE_AM + 5 + 20 * n, (90_00, 120_00, 450_00)[n % 3]) for n in range(12)]
    for number, (at, amount) in enumerate(night):
        request, cells = sign_payment(grants, fixbot, f"p{number}", "cloud", amount, at), []
        for name, gate in gates.items():
            try:
                gate.authorize(request, at)
                cells.append("paid" if at < THREE_AM else "PAID, already revoked")
                stale[name] += amount if at >= THREE_AM else 0
            except Refused as refused:
                cells.append(f"refused: {refused.code}")
        print(f"{clock(at):10}{amount / 100:>8.2f}   " + "".join(f"{cell:26}" for cell in cells))
    print(f"\n{'after 03:00':18}   " + "".join(f"USD {amount / 100:<22,.2f}" for amount in stale.values()))
    return stale


def orders() -> dict[str, dict[str, int]]:
    """One stolen order, three merchants who ask at different moments. Returns who is out of pocket."""
    acme, opsbot = Key.from_seed("acme"), Key.from_seed("opsbot")
    limits = Limits(("cloud",), per_payment=500_00, budget=20_000_00, starts=0, expires=86_400, depth=1)
    root = issue(acme, "acme", opsbot.public, limits, "acme to opsbot")
    status = SignedStatus([acme])
    status.revoke(root.digest(), acme.public, THREE_AM)
    ordered, ships, captures, amount = THREE_AM - 600, 9 * 3_600, 18 * 3_600, 450_00
    request = sign_payment((root,), opsbot, "laptop", "cloud", amount, ordered)
    story, losses = {}, {}
    for moment in MOMENTS:
        gate = Gate({"acme": acme.public}, status, POLICIES["$250 lease"])
        hold, asks = gate.authorize(request, ordered), dict(zip(MOMENTS, (ordered, ships, captures)))[moment]
        try:
            gate.confirm(hold, amount, asks)
            gate.capture(hold, amount)
            story[moment], losses[moment] = ("ships", "paid"), {"customer": amount, "merchant": 0}
        except Refused as refused:
            gone = asks > ships
            story[moment] = (
                "ships" if gone else f"stopped: {refused.code}",
                f"refused: {refused.code}" if gone else "nothing to pay",
            )
            losses[moment] = {"customer": 0, "merchant": amount * gone}

    print("A thief holding opsbot's key orders a laptop. Ten minutes later acme revokes opsbot.")
    print("Three merchants, same gate. Each asks about the authority at a different moment.\n")
    print(f"{'time':10}{'':16}" + "".join(f"{'asks ' + moment:24}" for moment in MOMENTS))
    print(f"{clock(ordered):10}{'order, 450.00':16}" + f"{'authorized':24}" * 3)
    print(f"{clock(THREE_AM):10}{'acme revokes':16}")
    for at, label, step in ((ships, "shipping", 0), (captures, "capture", 1)):
        print(f"{clock(at):10}{label:16}" + "".join(f"{story[moment][step]:24}" for moment in MOMENTS))
    for who in ("customer", "merchant"):
        print(f"{'':10}{who + ' loses':16}" + "".join(f"USD {losses[moment][who] / 100:<20,.2f}" for moment in MOMENTS))
    return losses


def reasons() -> dict[str, list[bool]]:
    """Two open orders, one from the agent and one from a thief. Returns which of them ship."""
    acme, opsbot = Key.from_seed("acme"), Key.from_seed("opsbot")
    limits = Limits(("cloud",), per_payment=500_00, budget=20_000_00, starts=0, expires=86_400, depth=1)
    root = issue(acme, "acme", opsbot.public, limits, "acme to opsbot")
    stolen = THREE_AM - 900
    waiting = {"server parts, ordered by opsbot": 3_600, "laptop, ordered by the thief": THREE_AM - 600}
    says, ships = {"stop everything": 0, "no new orders": THREE_AM, "stolen since 02:45": stolen}, {}
    for reason, orders_from in says.items():
        status = SignedStatus([acme])
        status.revoke(root.digest(), acme.public, THREE_AM, orders_from)
        gate, ships[reason] = Gate({"acme": acme.public}, status, POLICIES["$250 lease"]), []
        requests = [(sign_payment((root,), opsbot, name, "cloud", 450_00, at), at) for name, at in waiting.items()]
        for hold in [gate.authorize(request, at) for request, at in requests]:
            try:
                gate.confirm(hold, 450_00, 9 * 3_600)
                ships[reason].append(True)
            except Refused:
                ships[reason].append(False)

    print("opsbot's key was stolen at 02:45. At 03:00 acme revokes opsbot. Both orders ship at 09:00.\n")
    print(f"{'open order':34}{'authorized':12}" + "".join(f"{reason:22}" for reason in says))
    for number, (name, at) in enumerate(waiting.items()):
        print(f"{name:34}{clock(at):12}" + "".join(f"{'ships' if ships[r][number] else 'stopped':22}" for r in says))
    print('\n"no new orders" is right when a contract ends. Said about a stolen key, it pays the thief.')
    return ships


def attacks() -> None:
    print(f"{'':24}" + "".join(f"{name:18}" for name in VERIFIERS))
    for name, row in run_attacks().items():
        print(f"{name:24}" + "".join(f"{'PAID' if paid else 'refused':18}" for paid in row.values()))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="stale-authority")
    parser.add_argument("command", choices=("demo", "orders", "reasons", "attacks", "bench", "show", "ui"))
    command = parser.parse_args(argv).command
    if command == "demo":
        demo()
    elif command == "orders":
        orders()
    elif command == "reasons":
        reasons()
    elif command == "attacks":
        attacks()
    elif command == "ui":
        PAGE.write_text(page(json.loads((RESULTS / "bench.json").read_text())))
        print(f"Open {PAGE}")
    else:
        if command == "bench":
            write_results(RESULTS)
        print((RESULTS / "results.md").read_text())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
