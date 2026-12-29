"""Write the demo page: one file, no server, no network. Everything on it is recorded from the Python code.

The page only looks things up. The gate decides what happens to each order here, for every combination of
settings, so the page cannot drift from the code. CI writes it again and compares the bytes.
"""

import base64
import json
from pathlib import Path

from authority.attacks import run_attacks
from authority.report import unwanted
from authority.story import DOWN, ENDED, MOMENTS, REVOKED, RULES, SAYS, SCRIPT, STOLEN, THEFT, at, tell

HERE = Path(__file__).parent
STEPS = [  # title, what to look at, then the settings in the order of `tell`
    (
        "A cached answer",
        (
            'Most systems remember "this agent is fine" for a few minutes. This gate asked at 02:59:30, '
            "so it pays the thief on its old answer until 03:04:30."
        ),
        (STOLEN, "stop everything", "5 min lifetime", "at authorization", False),
    ),
    (
        "A dollar limit",
        (
            "Now the gate asks again once USD 250 has gone through unchecked. After 03:00 the thief gets one gift card. "
            "But the laptop and the phone were ordered before 03:00, and they still ship."
        ),
        (STOLEN, "stop everything", "$250 lease", "at authorization", False),
    ),
    (
        "Ask before shipping",
        (
            "The merchant asks once more, right before goods leave. The laptop and the phone stay in the warehouse. "
            'So do the honest orders, because the list only says "revoked".'
        ),
        (STOLEN, "stop everything", "$250 lease", "before shipping", False),
    ),
    (
        "Ask too late",
        "The same question, asked at capture. The goods have left, so stopping the money only moves the loss to the merchant.",
        (STOLEN, "stop everything", "$250 lease", "at capture", False),
    ),
    (
        "Say since when",
        (
            "Halden Foods adds that the key was stolen at 02:40. What was ordered before that ships. "
            "Only the fans are lost: the real agent ordered them after the theft."
        ),
        (STOLEN, "stolen since 02:40", "$250 lease", "before shipping", False),
    ),
    (
        "Give the wrong reason",
        'Halden Foods has not noticed the theft and says "no new orders". The laptop and the phone ship to the thief.',
        (STOLEN, "no new orders", "$250 lease", "before shipping", False),
    ),
    (
        "Lose the status server",
        (
            "No theft this time. The list of revocations is offline from 02:45 to 08:00. At checkout that costs a sale: the fans. "
            "Before shipping it only costs time: the network switch leaves an hour late."
        ),
        (ENDED, "no new orders", "always ask", "before shipping", True),
    ),
]
ATTACKS = {  # plain name, what the thief does
    "control": ("An honest payment", "Nothing is wrong with this one. It has to go through."),
    "changed_amount": ("Change the amount", "Edit a signed payment from USD 100 to USD 400."),
    "stolen_grant": ("Copy somebody's grant", "Present a grant that belongs to another agent."),
    "forged_root": ("Forge the first grant", "Write a grant in the customer's name and sign it yourself."),
    "raised_limit": ("Raise the limit", "Pass on more spending power than you were given."),
    "added_merchant": ("Add a merchant", "Pass on a type of shop you were never allowed to use."),
    "outlived_parent": ("Outlive the grant", "Pass on a grant that ends later than your own."),
    "moved_to_wider_parent": ("Swap the parent", "Take a grant made under an expired parent and attach it to a live one."),
    "swapped_principal": ("Bill somebody else", "Change which customer the payment is for."),
    "too_many_hops": ("Delegate too far", "Pass authority on when you were told not to."),
    "replayed_payment": ("Pay twice", "Send the same signed payment again."),
    "sibling_overspend": ("Share one budget twice", "Two agents under one grant each spend the full budget."),
    "revoked_agent": ("Pay after being revoked", "The agent was revoked ten seconds ago."),
    "revoked_parent": ("Pay after your boss was revoked", "The company above the agent was revoked ten seconds ago."),
    "self_vouching": ("Vouch for yourself", "A revoked provider creates a new agent and signs that it is fine."),
}


def recording() -> dict:
    """Every combination of settings, played through the real gate."""
    runs = {}
    for happened, reasons in SAYS.items():
        for says in reasons:
            for rule in RULES:
                for moment in MOMENTS:
                    for down in (False, True):
                        fates, money = tell(happened, says, rule, moment, down)
                        rows = [
                            [f.refused or "", f.stopped or "", f.unpaid or "", f.shipped or 0, f.captured or 0, *f.checks]
                            for f in fates
                        ]
                        runs["|".join((happened, says, rule, moment, str(int(down))))] = {"rows": rows, "money": money}
    orders = {
        happened: [
            {"at": at(t), "what": what, "who": who, "usd": usd, "ship": at(s) if s else 0, "capture": at(c) if c else 0}
            for t, what, who, usd, s, c in script
        ]
        for happened, script in SCRIPT.items()
    }
    return {
        "settings": {"says": {h: list(s) for h, s in SAYS.items()}, "rules": list(RULES), "moments": MOMENTS},
        "clock": {"start": at("22:00"), "end": at("18:00"), "revoked": REVOKED, "theft": THEFT, "down": DOWN},
        "steps": [{"title": t, "text": x, "choice": [*c[:4], int(c[4])]} for t, x, c in STEPS],
        "orders": orders,
        "runs": runs,
    }


def measured(bench: dict) -> dict:
    """The part of the bench the page shows."""
    silent = bench["reasons"]["no reason, stop everything"]
    shares = {"right reason": 0, "1 theft in 10 missed": 10, "1 theft in 4 missed": 25, "1 theft in 2 missed": 50}
    said = {**{share: bench["reasons"][name] for name, share in shares.items()}, 100: bench["reasons"]["every theft missed"]}
    keep = ("rule", "moment", "checks_per_100", "unpaid", "stopped_honest")
    return {
        "book": bench["book"],
        "policies": bench["policies"],
        "curves": {n: [[r["checks_per_100"], r["stale"]] for r in rows] for n, rows in bench["curves"].items()},
        "moments": [{**{k: r[k] for k in keep}, "paid": r["paid_new"] + r["paid_open"]} for r in bench["orders"][:3]],
        "missed": [
            [share, silent["stopped_honest"] - r["stopped_honest"], unwanted(r) - unwanted(silent)] for share, r in said.items()
        ],
        "break_even": bench["reason_worlds"]["base"]["break_even"],
    }


def page(bench: dict) -> str:
    attacks = [
        {"name": ATTACKS[key][0], "how": ATTACKS[key][1], "paid": list(row.values())} for key, row in run_attacks().items()
    ]
    data = {"story": recording(), "attacks": attacks, "bench": measured(bench)}
    font = base64.b64encode((HERE / "assets" / "geist-latin.woff2").read_bytes()).decode()
    text = (HERE / "assets" / "demo.html").read_text()
    for slot, value in (("%FONT%", font), ("%DATA%", json.dumps(data, separators=(",", ":")).replace("</", "<\\/"))):
        assert text.count(slot) == 1, slot
        text = text.replace(slot, value)
    return text
