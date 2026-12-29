"""stale-authority demo | attacks | bench | show"""

import argparse
from pathlib import Path

from authority.attacks import VERIFIERS, run_attacks
from authority.gate import Freshness, Gate
from authority.grants import Key, Limits, Refused, delegate, issue, sign_payment
from authority.report import POLICIES, write_results
from authority.status import SignedStatus

RESULTS = Path(__file__).parent.parent / "results"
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
                gate.pay(request, at)
                cells.append("paid" if at < THREE_AM else "PAID, already revoked")
                stale[name] += amount if at >= THREE_AM else 0
            except Refused as refused:
                cells.append(f"refused: {refused.code}")
        print(f"{clock(at):10}{amount / 100:>8.2f}   " + "".join(f"{cell:26}" for cell in cells))
    print(f"\n{'after 03:00':18}   " + "".join(f"USD {amount / 100:<22,.2f}" for amount in stale.values()))
    return stale


def attacks() -> None:
    print(f"{'':24}" + "".join(f"{name:18}" for name in VERIFIERS))
    for name, row in run_attacks().items():
        print(f"{name:24}" + "".join(f"{'PAID' if paid else 'refused':18}" for paid in row.values()))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="stale-authority")
    parser.add_argument("command", choices=("demo", "attacks", "bench", "show"))
    command = parser.parse_args(argv).command
    if command == "demo":
        demo()
    elif command == "attacks":
        attacks()
    else:
        if command == "bench":
            write_results(RESULTS)
        print((RESULTS / "results.md").read_text())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
