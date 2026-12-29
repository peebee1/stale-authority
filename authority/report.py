"""Run every comparison and write `results/`. No clock, no network, same bytes every time."""

import json
import math
from concurrent.futures import ProcessPoolExecutor
from dataclasses import asdict
from pathlib import Path

from authority.attacks import VERIFIERS, run_attacks
from authority.bench import Score, match_checks, score, score_all
from authority.gate import Freshness
from authority.orders import MOMENTS, Orders, score_orders_all
from authority.world import World, build

SEEDS = range(1, 11)
HOUR, DAY = 3_600, 86_400
LEASES = (100_00, 250_00, 1_000_00)
POLICIES = {
    "never ask": Freshness(),
    "5 min lifetime, last link only": Freshness(max_age=300, leaf_only=True),
    "5 min lifetime": Freshness(max_age=300),
    "1 hour lifetime": Freshness(max_age=HOUR),
    "24 hour lifetime": Freshness(max_age=DAY),
    "every 3rd payment": Freshness(max_count=3),
    "$100 lease": Freshness(max_spend=100_00),
    "$250 lease": Freshness(max_spend=250_00),
    "$250 lease, 24 hour lifetime": Freshness(max_spend=250_00, max_age=DAY),
    "always ask, refuse in outages": Freshness(max_age=0),
    "always ask, pay in outages": Freshness(max_age=0, outage_spend=math.inf),
    "always ask, $250 lease in outages": Freshness(max_age=0, outage_spend=250_00),
}
BLOCKED = ("5 min lifetime", "$250 lease", *list(POLICIES)[-3:])
CURVES = {
    "Cache lifetime": [Freshness(max_age=a) for a in (60, 300, 900, HOUR, 4 * HOUR, 12 * HOUR, DAY, 2 * DAY, 4 * DAY)],
    "Payment count": [Freshness(max_count=n) for n in (1, 2, 3, 5, 10, 20, 50)],
    "Dollar lease": [Freshness(max_spend=100 * d) for d in (25, 50, 100, 250, 500, 1_000, 2_500, 5_000)],
}
VARIANTS = {
    "no stolen keys": {"hostile_share": 0.0},
    "thief pays every 5 s": {"drain_every": 5.0},
    "agents 10x faster": {"payments_per_day": 40.0, "customers": 30},
    "payments nearly equal in size": {"amount_spread": 0.3},
    "10 gateways": {"gateways": 10},
}
ORDER_RULES = ("$250 lease", "always ask, refuse in outages")
ORDER_WORLDS = {
    "base": {},
    "thief buys only instant goods": {"thief_instant": True},
    "no stolen keys": {"hostile_share": 0.0},
    "orders ship in 3 days": {"ship_hours": 72.0},
    "9 in 10 delivered at once": {"instant_share": 0.9},
}


def row(s: Score) -> dict:
    return {
        "checks_per_100": round(100 * s.checks / s.good_count, 1),
        "stale": s.stale,
        "worst_revocation": s.worst_revocation,
        "worst_at_one_gateway": s.worst_at_one_gateway,
        "good_declined": s.good_declined,
        "good_declined_pct": round(100 * s.good_declined / (s.good_admitted + s.good_declined), 2),
        "longest_stale_hours": round(s.longest_stale / HOUR, 1),
    }


def matched(job: tuple[dict, int]) -> dict:
    change, lease = job
    worlds = [build(seed, World(**change)) for seed in SEEDS]
    mine = score_all(worlds, Freshness(max_spend=lease))
    out = {"lease": lease, **row(mine)}
    for name in ("max_age", "max_count"):
        setting, rival = match_checks(worlds, name, mine.checks)
        wins = sum(score(w, Freshness(max_spend=lease)).stale < score(w, Freshness(**{name: setting})).stale for w in worlds)
        out[name] = {"setting": setting, **row(rival), "times_worse": round(rival.stale / mine.stale, 1), "lease_wins": wins}
    return out


def order_row(job: tuple[dict, str, str]) -> dict:
    change, rule, moment = job
    o: Orders = score_orders_all([build(seed, World(**change)) for seed in SEEDS], POLICIES[rule], moment)
    return {"rule": rule, "moment": moment, "checks_per_100": round(100 * o.checks / o.honest_orders, 1), **asdict(o)}


def run_bench() -> dict:
    worlds = [build(seed) for seed in SEEDS]
    blocked = [build(seed, World(thief_blocks_status=True)) for seed in SEEDS]
    jobs = [({}, lease) for lease in LEASES] + [(change, 250_00) for change in VARIANTS.values()]
    with ProcessPoolExecutor() as pool:
        matches = pool.map(matched, jobs)
        orders = pool.map(order_row, [({}, rule, moment) for rule in ORDER_RULES for moment in MOMENTS])
        elsewhere = pool.map(order_row, [(w, "$250 lease", m) for w in ORDER_WORLDS.values() for m in MOMENTS[:2]])
        matches, orders, elsewhere = list(matches), list(orders), list(elsewhere)
    attempts = [a for w in worlds for a in w.attempts]
    good = sorted(a.amount for a in attempts if a.kind == "good")
    return {
        "book": {
            "config": asdict(World()),
            "seeds": len(SEEDS),
            "good_payments": len(good),
            "good_value": sum(good),
            "good_median": good[len(good) // 2],
            "stale_attempts": sum(a.kind == "stale" for a in attempts),
            "stale_attempted_value": sum(a.amount for a in attempts if a.kind == "stale"),
            "revocations": sum(len(w.revoked_at) for w in worlds),
            "stolen_keys": sum(len(w.drains) for w in worlds),
        },
        "policies": {name: row(score_all(worlds, rule)) for name, rule in POLICIES.items()},
        "matched": matches[: len(LEASES)],
        "blocked": {name: row(score_all(blocked, POLICIES[name])) for name in BLOCKED},
        "published_every": {
            str(every): {name: row(score_all(worlds, POLICIES[name], every)) for name in ("5 min lifetime", "$250 lease")}
            for every in (1, 60, 300)
        },
        "variants": dict(zip(VARIANTS, matches[len(LEASES) :])),
        "orders": orders,
        "order_worlds": dict(zip(ORDER_WORLDS, zip(elsewhere[::2], elsewhere[1::2]))),
        "curves": {name: [row(score_all(worlds, rule)) for rule in rules] for name, rules in CURVES.items()},
    }


def usd(minor: int) -> str:
    return f"{minor / 100:,.0f}"


def table(head: list[str], rows: list[list]) -> str:
    lines = [head, ["---"] * len(head), *rows]
    return "\n".join("| " + " | ".join(str(cell) for cell in line) + " |" for line in lines) + "\n"


def span(seconds: int) -> str:
    return f"{seconds / HOUR:.1f} h" if seconds >= HOUR else f"{seconds / 60:.1f} min"


def policy_table(rows: dict[str, dict]) -> str:
    return table(
        ["Rule", "Checks per 100 good payments", "Stale USD", "Worst revocation USD", "Good USD declined", "Declined %", "Longest stale h"],
        [[n, r["checks_per_100"], usd(r["stale"]), usd(r["worst_revocation"]), usd(r["good_declined"]),
          r["good_declined_pct"], r["longest_stale_hours"]] for n, r in rows.items()],
    )  # fmt: skip


def matched_table(label: str, rows: dict[str, dict]) -> str:
    return table(
        [label, "Checks per 100", "Stale USD", "Lifetime with as many checks", "Its stale USD", "Times worse",
         "Count with as many checks", "Its stale USD", "Times worse", "Weeks the lease wins, of 10"],
        [[n, r["checks_per_100"], usd(r["stale"]), span(r["max_age"]["setting"]), usd(r["max_age"]["stale"]),
          r["max_age"]["times_worse"], r["max_count"]["setting"], usd(r["max_count"]["stale"]), r["max_count"]["times_worse"],
          f"{r['max_age']['lease_wins']} and {r['max_count']['lease_wins']}"] for n, r in rows.items()],
    )  # fmt: skip


def orders_table(rows: list[dict]) -> str:
    return table(
        ["Rule", "Merchant asks", "Checks per 100 good orders", "Paid, ordered after USD", "Paid, ordered before and shipped after USD",
         "Worst revocation USD", "Shipped and unpaid USD", "Thief's orders stopped USD", "Honest orders stopped USD"],
        [[r["rule"], r["moment"], r["checks_per_100"], *(usd(r[k]) for k in ("paid_new", "paid_open", "worst_revocation",
          "unpaid", "stopped_thief", "stopped_honest"))] for r in rows],
    )  # fmt: skip


def order_worlds_table(rows: dict[str, tuple[dict, dict]]) -> str:
    def harm(r: dict) -> int:
        return r["paid_new"] + r["paid_open_thief"]

    return table(
        ["World", "Asked at authorization USD", "Asked before shipping USD", "Reduction %", "Honest orders stopped USD"],
        [[n, usd(harm(a)), usd(harm(b)), round(100 - 100 * harm(b) / harm(a)), usd(b["stopped_honest"])] for n, (a, b) in rows.items()],
    )  # fmt: skip


def markdown(bench: dict, attacks: dict) -> str:
    book = bench["book"]
    verdict = {True: "**paid**", False: "refused"}
    return "\n".join([
        "# Results\n",
        "Generated by `stale-authority bench`. Synthetic data, every rate is stated in `authority/world.py`.\n",
        (f"{book['seeds']} synthetic weeks, {book['good_payments']:,} good payments worth USD {usd(book['good_value'])}, "
        f"median USD {book['good_median'] / 100:.2f}. {book['revocations']} revocations, {book['stolen_keys']} of them stolen keys. "
        f"{book['stale_attempts']:,} payments worth USD {usd(book['stale_attempted_value'])} were attempted on revoked authority.\n"),
        "## Freshness rules\n", policy_table(bench["policies"]),
        "## Same number of checks\n",
        "The rival gets the loosest setting that still makes at least as many checks as the lease.\n",
        matched_table("Lease", {f"${usd(r['lease'])}": r for r in bench["matched"]}),
        "## The thief blocks the status endpoint\n", policy_table(bench["blocked"]),
        "## Status published on a schedule\n",
        *(f"Every {every} s\n\n{policy_table(rows)}" for every, rows in bench["published_every"].items()),
        "## Other worlds, $250 lease\n", matched_table("World", bench["variants"]),
        "## Authorize, ship, capture\n", orders_table(bench["orders"]),
        "## Authorize, ship, capture in other worlds, $250 lease\n",
        "Money paid for orders placed after the revocation, or placed by a thief before it.\n",
        order_worlds_table(bench["order_worlds"]),
        "## Attacks\n",
        table(["Attack", *VERIFIERS], [[name, *(verdict[paid] for paid in row.values())] for name, row in attacks.items()]),
    ])  # fmt: skip


COLORS = {"Cache lifetime": "#b42318", "Payment count": "#8a6100", "Dollar lease": "#1a56db"}


def chart(curves: dict[str, list[dict]]) -> str:
    left, right, top, bottom, low, high = 90, 740, 70, 400, 3, 6.3
    x = lambda checks: left + (right - left) * checks / 210
    y = lambda minor: bottom - (bottom - top) * (math.log10(minor / 100) - low) / (high - low)
    out = [
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 880 460" font-family="system-ui, sans-serif" font-size="13" fill="#1f2328">',
        '<rect width="880" height="460" fill="#ffffff"/>',
        '<text x="20" y="28" font-size="17" font-weight="600">Money paid on revoked authority, by how often the gate asks</text>',
        '<text x="20" y="48" fill="#59636e">Stale USD over ten synthetic weeks, log scale. Lower and further left is better.</text>',
    ]
    for power in range(3, 7):
        at = y(100 * 10**power)
        out.append(f'<line x1="{left}" x2="{right}" y1="{at:.1f}" y2="{at:.1f}" stroke="#d1d9e0"/>')
        out.append(f'<text x="{left - 10}" y="{at + 4:.1f}" text-anchor="end">{10**power:,}</text>')
    for checks in range(0, 201, 50):
        out.append(f'<text x="{x(checks):.1f}" y="{bottom + 22}" text-anchor="middle">{checks}</text>')
    out.append(
        f'<text x="{(left + right) / 2}" y="{bottom + 46}" text-anchor="middle">Status checks per 100 good payments</text>'
    )
    for name, rows in curves.items():
        points = [(x(r["checks_per_100"]), y(r["stale"])) for r in rows]
        path = " ".join(f"{a:.1f},{b:.1f}" for a, b in points)
        out.append(f'<polyline points="{path}" fill="none" stroke="{COLORS[name]}" stroke-width="2.5"/>')
        out += [f'<circle cx="{a:.1f}" cy="{b:.1f}" r="4" fill="{COLORS[name]}"/>' for a, b in points]
        a, b = max(points)
        out.append(f'<text x="{a + 10:.1f}" y="{b + 5:.1f}" fill="{COLORS[name]}" font-weight="600">{name}</text>')
    return "\n".join([*out, "</svg>\n"])


def write_results(directory: Path) -> dict:
    bench, attacks = run_bench(), run_attacks()
    directory.mkdir(exist_ok=True)
    (directory / "bench.json").write_text(json.dumps(bench, indent=1) + "\n")
    (directory / "attacks.json").write_text(json.dumps(attacks, indent=1) + "\n")
    (directory / "results.md").write_text(markdown(bench, attacks))
    (directory / "frontier.svg").write_text(chart(bench["curves"]))
    return bench
