import re
from pathlib import Path

from authority.cli import demo, main, orders, reasons

ROOT = Path(__file__).parent.parent


def test_demo_shows_the_lease_stopping_the_drain_sooner():
    outcome = demo()
    assert 0 < outcome["$250 lease"] <= 250_00 < outcome["5 min lifetime"]


def test_orders_demo_shows_who_loses_at_each_moment():
    assert orders() == {
        "at authorization": {"customer": 450_00, "merchant": 0},
        "before shipping": {"customer": 0, "merchant": 0},
        "at capture": {"customer": 0, "merchant": 450_00},
    }


def test_reasons_demo_shows_which_order_ships():
    assert reasons() == {
        "stop everything": [False, False],
        "no new orders": [True, True],
        "stolen since 02:45": [True, False],
    }


def test_commands_print_something(capsys):
    for command in ("demo", "orders", "reasons", "attacks", "show"):
        assert main([command]) == 0
        assert capsys.readouterr().out


def test_every_table_row_in_the_readme_comes_from_the_committed_results():
    committed = set((ROOT / "results/results.md").read_text().splitlines())
    section = (ROOT / "README.md").read_text().split("## Results")[1].split("## Limits")[0]
    rows = [line for line in section.splitlines() if re.match(r"\| (?!---)", line)]
    assert len(rows) > 15
    assert [row for row in rows if row not in committed] == []
