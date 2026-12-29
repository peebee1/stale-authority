"""A synthetic week of agent payments. Every rate here is invented and stated, none is measured.

Two kinds of revocation matter and they behave differently. In a routine one a contract ends and
the agent, which nobody told, keeps paying at its normal pace. In a hostile one a key was stolen
and the thief drains as fast as the limits allow, before and after the cut.
"""

import math
import random
from dataclasses import dataclass, field

from authority.grants import Grant, Key, Limits, delegate, issue, sign_payment, verify

WEEK = 7 * 86_400


@dataclass(frozen=True)
class World:
    customers: int = 300
    providers: int = 12
    specialists: int = 30
    gateways: int = 3
    payments_per_day: float = 4.0  # median agent, the mean is about twice that
    pace_spread: float = 1.2  # log-normal sigma of agent pace
    median_amount: int = 40_00
    amount_spread: float = 1.3  # log-normal sigma of payment size
    revoked_share: float = 0.08  # chance that a grant is revoked during the week
    hostile_share: float = 0.25  # share of revocations caused by a stolen key
    drain_every: float = 20.0  # seconds between payments while draining
    drain_before: int = 600  # seconds of draining before anyone revokes
    drain_after: int = 3_600
    outages_per_week: float = 1.0  # per status issuer
    outage_seconds: float = 2_700.0
    thief_blocks_status: bool = False  # the revoking issuer is unreachable for the whole drain
    instant_share: float = 0.4  # orders delivered in the second they are authorized
    ship_hours: float = 24.0  # median wait before the other orders ship, at most nine days
    capture_hours: float = 6.0  # median wait between shipping and capture
    fulfilment_spread: float = 0.8  # log-normal sigma of both waits
    thief_instant: bool = False  # the thief buys only what is delivered at once


@dataclass(frozen=True)
class Attempt:
    at: int
    gateway: int
    amount: int
    ship_at: int
    capture_at: int
    kind: str  # good, stale, or early: a thief paying before the revocation
    links: tuple[tuple[Grant, str], ...] = field(repr=False)


@dataclass
class Built:
    config: World
    roots: dict[str, str]
    attempts: list[Attempt]
    revoked_at: dict[str, int]
    revoked_by: dict[str, str]
    outages: dict[str, list[tuple[int, int]]]
    drains: list[tuple[int, str]] = field(default_factory=list)  # revocation time and issuer
    thefts: dict[str, tuple[int, float]] = field(default_factory=dict)  # digest to when the key was stolen,
    # and a draw from 0 to 1: the customer misses the theft when it is below the share of thefts missed


def build(seed: int, config: World = World()) -> Built:
    providers = [Key.from_seed(f"provider{n}") for n in range(config.providers)]
    specialists = [Key.from_seed(f"specialist{n}") for n in range(config.specialists)]
    world = Built(config, {}, [], {}, {}, {})
    for n in range(config.customers):
        name = f"customer{n}"
        customer = Key.from_seed(name)
        world.roots[name] = customer.public
        _customer_week(seed, config, world, name, [customer, *_partners(seed, name, providers, specialists)])
    world.attempts.sort(key=lambda a: a.at)
    for issuer in sorted({grant.signer for a in world.attempts for grant, _ in a.links}):
        rng = _stream(seed, issuer, "outages")
        world.outages[issuer] = [
            (start, start + 1 + int(rng.expovariate(1 / config.outage_seconds)))
            for start in _arrivals(rng, config.outages_per_week / WEEK, 0, WEEK)
        ]
        rng = _stream(seed, issuer, "outages after the week")  # orders still ship then
        world.outages[issuer] += [
            (start, start + 1 + int(rng.expovariate(1 / config.outage_seconds)))
            for start in _arrivals(rng, config.outages_per_week / WEEK, WEEK, 4 * WEEK)
        ]
    if config.thief_blocks_status:
        for cut, issuer in world.drains:
            world.outages[issuer].append((cut - config.drain_before, cut + config.drain_after))
    return world


def _stream(seed: int, who: str, what: str) -> random.Random:
    """One random stream per concern, so changing one rate does not redraw the rest of the world."""
    return random.Random(f"stale-authority/{seed}/{who}/{what}")


def _partners(seed: int, name: str, providers: list[Key], specialists: list[Key]) -> list[Key]:
    rng = _stream(seed, name, "partners")
    return [rng.choice(providers), *rng.sample(specialists, 2)]


def _arrivals(rng: random.Random, per_second: float, start: int, end: int) -> list[int]:
    times, at = [], float(start)
    while per_second > 0 and (at := at + rng.expovariate(per_second)) < end:
        times.append(int(at))
    return times


def _customer_week(seed: int, config: World, world: Built, name: str, keys: list[Key]) -> None:
    rng = _stream(seed, name, "contract")
    hops = rng.choices((1, 2, 3), (20, 50, 30))[0]
    per_payment = rng.choices((200_00, 1_000_00, 5_000_00), (50, 35, 15))[0]
    pace = min(config.payments_per_day * math.exp(rng.gauss(0, config.pace_spread)), 300) / 86_400
    mean_amount = config.median_amount * math.exp(config.amount_spread**2 / 2)
    budget = max(4 * per_payment, int(3 * pace * WEEK * mean_amount))
    limits = Limits(("cloud",), per_payment, budget, 0, 2 * WEEK, 3)

    grants = [issue(keys[0], name, keys[1].public, limits, f"{name}/0")]
    for hop in range(1, hops):
        limits = Limits(("cloud",), limits.per_payment // rng.choice((1, 2)), budget, 0, 2 * WEEK, 3)
        grants.append(delegate(grants[-1], keys[hop], keys[hop + 1].public, limits, f"{name}/{hop}"))
    verify(sign_payment(tuple(grants), keys[hops], "probe", "cloud", 1, 0), world.roots, 0)
    links = tuple((grant, grant.digest()) for grant in grants)

    rng, drains = _stream(seed, name, "revocation"), []
    for depth, (grant, digest) in enumerate(links, 1):
        revoked, cut, hostile = rng.random(), int(rng.uniform(0.05, 0.95) * WEEK), rng.random()
        if revoked < config.revoked_share:
            world.revoked_at[digest], world.revoked_by[digest] = cut, grant.signer
            if hostile < config.hostile_share:
                drains.append((cut, links[:depth]))
                world.drains.append((cut, grant.signer))
                missed = _stream(seed, name, f"missed/{depth}").random()
                world.thefts[digest] = max(0, cut - config.drain_before), missed

    gateway = _stream(seed, name, "gateway")

    def attempt(
        at: int, amount: int, used: tuple[tuple[Grant, str], ...], kind: str, waits: random.Random, instant: float
    ) -> None:
        stale = any(world.revoked_at.get(digest, WEEK) <= at for _, digest in used)
        now, ship, capture = waits.random(), waits.gauss(0, config.fulfilment_spread), waits.gauss(0, config.fulfilment_spread)
        ship_at = at if now < instant else at + min(int(3_600 * config.ship_hours * math.exp(ship)), 9 * 86_400)
        capture_at = ship_at + int(3_600 * config.capture_hours * math.exp(capture))
        lane = gateway.randrange(config.gateways)
        world.attempts.append(Attempt(at, lane, amount, ship_at, capture_at, "stale" if stale else kind, used))

    rng, sizes, waits = (_stream(seed, name, what) for what in ("arrivals", "sizes", "fulfilment"))
    for at in _arrivals(rng, pace, 0, WEEK):
        amount = int(config.median_amount * math.exp(sizes.gauss(0, config.amount_spread)))
        attempt(at, max(1_00, min(amount, limits.per_payment)), links, "good", waits, config.instant_share)
    for cut, used in drains:
        rng, top = _stream(seed, name, f"drain/{len(used)}"), used[-1][0].limits.per_payment
        waits, instant = _stream(seed, name, f"fulfilment/{len(used)}"), 1.0 if config.thief_instant else config.instant_share
        for at in _arrivals(rng, 1 / config.drain_every, cut - config.drain_before, min(cut + config.drain_after, WEEK)):
            attempt(at, int(rng.uniform(0.5, 1) * top), used, "early", waits, instant)
