# stale-authority

You revoke an AI agent. How much can it still spend?

Your bank card has a good answer. After about EUR 150 of taps it wants a PIN, however fast or slow you
tapped. The agent delegation drafts answer in minutes instead: trust a cached status until it is too
old. This repo gives agents the card's answer and measures the difference.

Over ten synthetic weeks, a gate with a five minute cache asked for revocation status 187.9 times per
100 good payments. It still paid USD 51,575 on revoked authority, up to USD 7,368 after a single
revocation. A gate with a USD 100 lease asked 63.8 times and paid USD 19,066, never more than USD 279
after one revocation.

Those numbers are for orders placed after the revocation. Orders placed before it and not shipped yet
are the bigger hole: USD 602,260 in the same weeks, **even for a gate that asks on every single
authorization**. One more question, right before shipping, closes it.
[Jump to that part](#orders-that-have-not-shipped-yet).

![Stale spend against status checks for three rules](results/frontier.svg)

## Problem

A customer lets a provider's agent spend. The provider delegates to a specialist agent at another
company. Then the customer cancels.

```mermaid
flowchart LR
    A[Customer] -- "grant: 5,000 a week" --> B[Provider agent]
    B -- "narrower grant" --> C[Specialist agent]
    C -- "signed payment" --> G[Payment gate]
    A -. "revoked at 03:00" .-> S[(Status list)]
    G -. "when does it ask?" .-> S
```

The signatures on that chain stay valid until the grants expire. The only thing that changed is a line
in a status list at another company, and the gate acts on it when it next asks. Until then the agent spends
authority that no longer exists.

The usual setting is a time: trust a status answer for five minutes. That fits badly, because agents
do not spend at one speed. An agent that pays eight times a day finds the cache expired on almost
every payment, so you ask nearly every time. A thief who pays every 20 seconds gets up to
fifteen payments through on one answer. The rule spends its checks on the agent that is not the problem.

## Why it matters

a16z's Big Ideas 2027 names this gap in "Unlocking multi-enterprise agents": build it "before we see
the first instances of enterprise agents acting on authority that should have been revoked".
An IETF gap analysis says a delegation model
[must declare its stale-authority window](https://www.ietf.org/archive/id/draft-cea-list-vaultys-oauth-agent-deleg-reqs-gaps-00.html)
and what happens when fresher status cannot be had. It does not say how to choose the window. For
payments the useful unit is money: a risk team can sign off on USD 250, not on 300 seconds.

## Design

**The idea is borrowed.** EMV cards keep a
[cumulative offline amount](https://www.europeanpaymentscouncil.eu/sites/default/files/KB/files/EPC020-08%20Book%204%20-%20Security%20-%20SCS%20Volume%20v7.5.pdf)
and must go online once it passes a limit. [PSD2 rules](https://www.legislation.gov.uk/eur/2018/389/article/11)
let a contactless payment skip strong authentication until EUR 150 or five payments have gone by. What is
different here is the chain: several companies, each able to revoke its own link, and children that share
a parent's limit.

**The rule.** For every grant, the gate counts what it has paid since the issuer last signed a status.
If this payment would take that count past the lease, it asks first. So a small payment on a quiet
grant costs nothing, and a large one is always checked.

**The bound.** After a grant is revoked, one gate can pay at most the lease on it, counting everything
delegated below it. This holds for any payment speed and any size. It comes from the counting, not
from the data, and a test drives random traffic against it.

**Ask again before shipping.** A shop authorizes, ships, then captures, and the customer can revoke in
between. So the merchant makes one extra call, `confirm`, right before goods leave:

```mermaid
sequenceDiagram
    participant M as Merchant
    participant G as Gate
    M->>G: authorize
    G-->>M: hold
    Note over M,G: the customer can revoke here
    M->>G: confirm, right before shipping
    G-->>M: ship it, or stop
    M->>G: capture
    G-->>M: paid, no question asked
```

`confirm` uses the same rule and the same lease, and counts each order once. If every shipment is
confirmed as it leaves, the bound covers what **ships** after a revocation, whenever it was ordered. A
confirmed amount can always be captured. An unconfirmed one never can. Split shipments are confirmed one
by one, and `void` gives back what has not shipped.

**Say what happens to open orders.** A contract that ends and a stolen key need different things. So a
revocation carries one signed time, `orders_from`: orders authorized at or after it do not ship.

| The customer says | `orders_from` | Open orders |
|---|---|---|
| Stop everything, or nothing at all | 0 | All stopped |
| No new orders | The second of the revocation | Ship |
| Stolen since 02:45 | 02:45 | Ship if ordered before the theft |

It is a time and not a word because of the lease: a gate can admit an order after "no new orders" was signed
and before it hears about it. The gate compares the time with its own record of the order, so nobody can
backdate one. A revocation can be tightened later and never loosened. Each one opens one lease, so "no new
orders" followed by "stop everything" is bounded by two.

The count starts when the status was **signed**, not when it was fetched. An old list served late, or
replayed by an attacker, does not reset it.

| Piece | File | What it does |
|---|---|---|
| Grants | `authority/grants.py` | Ed25519 chain. Each grant narrows the one above and is tied to it by hash |
| Status | `authority/status.py` | Each issuer signs the list of grants it has revoked, and from when orders are void |
| Gate | `authority/gate.py` | Replay, shared budget, the freshness rule, and authorize, confirm, capture, void |
| Attacks | `authority/attacks.py` | Fourteen attacks, four verifiers |
| World and bench | `authority/world.py`, `authority/bench.py` | Synthetic weeks, same traffic for every rule |
| Demo page | `authority/story.py`, `authority/ui.py`, `docs/index.html` | One night, recorded from the same gate and replay as the bench |
| Orders | `authority/orders.py` | The same weeks with shipping and capture, asked at three moments, with right and wrong reasons |

### Decisions and tradeoffs

| Decision | Why | What it costs |
|---|---|---|
| Count dollars, not seconds or calls | Loss is in dollars, and payment sizes vary by a factor of a thousand | Useless for authority that is not money, such as reading data |
| Check every link, not only the last | A stolen middle key can mint a child and truthfully say the child was never revoked | About two checks per refresh, one per issuer in the chain |
| Count per grant, not per chain | Revoking a parent has to bound all its children together | A busy parent with many children uses its lease faster |
| A plain grant format of my own | Small enough to read in one sitting | It is not a standard. Good ones exist, see Related work |
| The grant's identity leaves out its signature | Signature hex can be re-cased, and a new identity would reset the budget and the revocation | None found |
| Ask before shipping, never at capture | Stopping an unshipped order costs little. Refusing a capture bills the merchant for goods that left | One new call in the merchant's shipping flow |
| An end date is checked at authorization only | An end date says until when the agent may order. A revocation says stop | An order can ship after the grant ran out |
| No reason means stop everything | A customer in a hurry gets the safe answer | Honest orders stop until somebody gives a reason |
| One lease per gate | No shared state between gates | N gates means N times the lease |

## Run

```bash
open docs/index.html             # the demo page, nothing to install

uv sync
uv run stale-authority demo      # one night, two gates, real signatures
uv run stale-authority orders    # one stolen order, asked about at three moments
uv run stale-authority reasons   # two open orders, three kinds of revocation
uv run stale-authority attacks   # fourteen attacks, four verifiers
uv run pytest
uv run stale-authority bench     # rewrites results/, about a minute on ten cores
```

The demo page is one file that works offline: a tour of one night with 16 orders, the fourteen attacks, and the
results. Every combination of settings on it was played through the Python gate and recorded. The page only
looks outcomes up, and a test fails if it no longer matches the code. `stale-authority ui` writes it again.

No network, no API keys, no clock. Two bench runs give identical bytes, and CI fails if the committed
results move.

## Results

Ten synthetic weeks: 157,705 good payments worth USD 11.3 million, 474 revocations, 110 of them because
a key was stolen. Good payments had live authority. Stale USD is money paid after a grant in the chain
was revoked. Declined is good money refused because no fresh status could be had. The first tables treat a
payment as done once it is authorized. Shipping comes [further down](#orders-that-have-not-shipped-yet).

| Rule | Checks per 100 good payments | Stale USD | Worst revocation USD | Good USD declined | Declined % | Longest stale h |
| --- | --- | --- | --- | --- | --- | --- |
| never ask | 0.0 | 1,789,717 | 265,873 | 0 | 0.0 | 156.9 |
| 5 min lifetime, last link only | 91.1 | 734,663 | 141,586 | 46,229 | 0.41 | 156.9 |
| 5 min lifetime | 187.9 | 51,575 | 7,368 | 95,390 | 0.85 | 0.1 |
| 1 hour lifetime | 119.5 | 565,297 | 87,602 | 78,856 | 0.7 | 1.0 |
| 24 hour lifetime | 26.3 | 866,330 | 135,408 | 11,223 | 0.1 | 22.9 |
| every 3rd payment | 34.3 | 107,977 | 4,504 | 23,000 | 0.2 | 134.4 |
| $100 lease | 63.8 | 19,066 | 279 | 66,211 | 0.59 | 135.9 |
| $250 lease | 30.2 | 65,613 | 649 | 42,534 | 0.38 | 138.4 |
| $250 lease, 24 hour lifetime | 43.3 | 38,217 | 636 | 45,347 | 0.4 | 23.7 |
| always ask, refuse in outages | 205.5 | 0 | 0 | 95,631 | 0.85 | 0.0 |
| always ask, pay in outages | 206.0 | 247 | 209 | 0 | 0.0 | 9.4 |
| always ask, $250 lease in outages | 206.0 | 247 | 209 | 26,984 | 0.24 | 9.4 |

**Checking only the last link is close to not checking.** It paid USD 734,663, because a revoked
parent was never looked at.

**At an equal number of checks**, each rival gets the loosest setting that still makes at least as
many checks as the lease:

| Lease | Checks per 100 | Stale USD | Lifetime with as many checks | Its stale USD | Times worse | Count with as many checks | Its stale USD | Times worse | Weeks the lease wins, of 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| $100 | 63.8 | 19,066 | 5.0 h | 765,975 | 40.2 | 1 | 42,251 | 2.2 | 10 and 10 |
| $250 | 30.2 | 65,613 | 19.4 h | 852,361 | 13.0 | 3 | 107,977 | 1.6 | 10 and 10 |
| $1,000 | 7.0 | 264,021 | 162.8 h | 1,726,802 | 6.5 | 13 | 342,608 | 1.3 | 10 and 10 |

I set the bar before running this: at equal checks the lease had to at least halve the stale money
against the best cache lifetime, or the project stops. It passed. Against counting payments, which
[earlier work](https://arxiv.org/abs/2603.09875) proposes, the gain is smaller, 1.3 to 2.2 times.
What the dollar lease adds there is the cap on a single revocation.

### Why not just ask every time?

Often you should. It pays nothing for orders placed after the revocation. The price is that every payment
now waits on about two other companies, and when one is down you must choose. A thief can make that choice for you by blocking the
status endpoint while draining the account:

| Rule | Checks per 100 good payments | Stale USD | Worst revocation USD | Good USD declined | Declined % | Longest stale h |
| --- | --- | --- | --- | --- | --- | --- |
| 5 min lifetime | 187.9 | 47 | 47 | 123,906 | 1.1 | 0.0 |
| $250 lease | 30.2 | 57,920 | 649 | 54,305 | 0.48 | 138.4 |
| always ask, refuse in outages | 205.4 | 0 | 0 | 124,147 | 1.1 | 0.0 |
| always ask, pay in outages | 206.0 | 755,526 | 131,943 | 0 | 0.0 | 9.4 |
| always ask, $250 lease in outages | 206.0 | 2,771 | 366 | 35,810 | 0.32 | 9.4 |

Paying through outages lost USD 755,526. Refusing lost nothing and declined 1.1 percent of good money.
**Asking every time, with a USD 250 lease only for outages, lost USD 2,771 and declined 0.32 percent.**
If you can afford the calls, that is the rule I would start with. If you cannot, use the lease alone.

### Orders that have not shipped yet

Same weeks, now with shipping. Four in ten orders are delivered at once. The rest ship after a median of
24 hours, and capture follows about 6 hours later. The merchant asks at one of three moments:

| Rule | Merchant asks | Checks per 100 good orders | Paid, ordered after USD | Paid, ordered before and shipped after USD | Worst revocation USD | Shipped and unpaid USD | Thief's orders stopped USD | Honest orders stopped USD |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| $250 lease | at authorization | 30.2 | 65,613 | 603,339 | 22,218 | 0 | 0 | 0 |
| $250 lease | before shipping | 46.9 | 32,821 | 22,212 | 620 | 0 | 411,604 | 169,845 |
| $250 lease | at capture | 57.3 | 18,218 | 11,120 | 607 | 979,438 | 0 | 0 |
| always ask, refuse in outages | at authorization | 205.5 | 0 | 602,260 | 22,100 | 0 | 0 | 0 |
| always ask, refuse in outages | before shipping | 326.2 | 0 | 0 | 0 | 0 | 415,773 | 186,838 |
| always ask, refuse in outages | at capture | 407.0 | 0 | 0 | 0 | 976,154 | 0 | 0 |

**Asking at authorization misses the open orders.** They are 90 percent of what the lease pays after a
revocation, and asking every time does not help, because the authority was live when the order was placed.

**Asking at capture is the wrong fix.** The customer is safe, but USD 979,438 of goods left and were never
paid for. The loss moved to the merchant.

**Asking before shipping costs little.** With a USD 250 lease, money paid after a revocation falls from USD
668,952 to USD 55,033, and no merchant goes unpaid. The price is 16.7 more checks per 100 orders, and 143
of 157,705 orders shipped late, by up to four hours, because a status list was down. An outage at checkout
loses a sale. An outage before shipping only delays a parcel.

**It also stops honest orders.** USD 169,845 was ordered by a working agent before the customer revoked. The
list in this table only says "revoked", so everything stops.
[A reason fixes most of that](#saying-why). The next table leaves honest orders out and counts only orders placed
after the revocation, or by a thief before it:

| World | Asked at authorization USD | Asked before shipping USD | Reduction % | Honest orders stopped USD |
| --- | --- | --- | --- | --- |
| base | 480,757 | 36,669 | 92 | 169,845 |
| thief buys only instant goods | 65,613 | 42,010 | 36 | 169,403 |
| no stolen keys | 65,954 | 34,392 | 48 | 165,215 |
| orders ship in 3 days | 480,757 | 32,224 | 93 | 345,677 |
| 9 in 10 delivered at once | 120,095 | 61,828 | 49 | 26,641 |

My bar was to cut the money at least in half. **Three of these five worlds miss it.** A thief who buys gift
cards or API credit has the goods in the same second, and no later question brings them back. This check
pays off when goods take time to leave.

### Saying why

Same weeks, USD 250 lease, asked before shipping. Now contract ends say "no new orders" and stolen keys say
"stop everything". Unwanted orders are those placed after the revocation, or by a thief before it.

| What customers say | Checks per 100 good orders | Honest orders stopped USD | Paid for unwanted orders USD | Thief's orders stopped USD |
| --- | --- | --- | --- | --- |
| no reason, stop everything | 46.9 | 169,845 | 36,669 | 411,604 |
| right reason | 47.1 | 49,438 | 37,019 | 411,604 |
| right reason and the time of the theft | 47.1 | 201 | 36,906 | 411,604 |
| 1 theft in 10 missed | 47.1 | 43,491 | 83,543 | 365,080 |
| 1 theft in 4 missed | 47.1 | 39,524 | 156,319 | 292,237 |
| 1 theft in 2 missed | 47.1 | 20,343 | 249,230 | 199,086 |
| every theft missed | 47.1 | 0 | 448,047 | 0 |
| every theft missed, corrected after 24 h | 47.1 | 16,562 | 268,757 | 179,537 |
| every theft missed, corrected after 6 h | 47.1 | 36,471 | 64,416 | 384,094 |

**The right reason saves most honest orders and costs almost nothing.** Honest orders stopped fall by 71
percent, and unwanted orders rise by 1 percent. Naming the time of the theft saves nearly all the rest, if
the customer knows it exactly.

**The wrong reason pays the thief.** Customers often find out about a theft later. In this data a reason stops
being worth it once they take **one theft in three** for a contract that ended. That counts a stopped honest
order as a full loss. It is usually less, so the real limit is lower.

**Correcting it helps if it is quick.** With every theft missed at first, a correction after 6 hours still
beats giving no reason. After 24 hours it does not, because half the parcels have left.

The limit depends on how goods ship:

| World | Honest orders stopped, no reason USD | With the right reason USD | Unwanted, no reason USD | With the right reason USD | Worse than no reason once customers miss |
| --- | --- | --- | --- | --- | --- |
| base | 169,845 | 49,438 | 36,669 | 37,019 | 33% of thefts |
| thief buys only instant goods | 169,403 | 48,997 | 42,010 | 42,360 | no thief's orders waiting |
| no stolen keys | 165,215 | 0 | 34,392 | 34,758 | no thief's orders waiting |
| orders ship in 3 days | 345,677 | 93,734 | 32,224 | 32,462 | 79% of thefts |
| 9 in 10 delivered at once | 26,641 | 8,423 | 61,828 | 61,963 | 41% of thefts |

### Where the gain shrinks

Back to authorizations only. The comparison at equal checks, in other worlds, with a USD 250 lease:

| World | Checks per 100 | Stale USD | Lifetime with as many checks | Its stale USD | Times worse | Count with as many checks | Its stale USD | Times worse | Weeks the lease wins, of 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| no stolen keys | 30.2 | 65,954 | 19.4 h | 107,547 | 1.6 | 3 | 82,136 | 1.2 | 8 and 7 |
| thief pays every 5 s | 30.2 | 60,030 | 19.4 h | 1,107,296 | 18.4 | 3 | 86,986 | 1.4 | 9 and 8 |
| agents 10x faster | 39.3 | 10,802 | 2.7 h | 243,505 | 22.5 | 3 | 41,452 | 3.8 | 9 and 9 |
| payments nearly equal in size | 19.4 | 72,187 | 38.7 h | 508,054 | 7.0 | 5 | 98,761 | 1.4 | 10 and 9 |
| 10 gateways | 26.9 | 174,472 | 95.8 h | 1,239,237 | 7.1 | 3 | 277,286 | 1.6 | 10 and 10 |

**With no stolen keys the lease is only 1.6 times better than a cache lifetime, which is below my own
bar of two.** The gain comes from fast, hostile spending. If your revocations are all ended contracts,
a long cache lifetime is close to as good, and simpler.

### Attacks

"signatures_only" checks that every signature is valid and the payment fits the last grant.
"offline_chain" also checks that each grant narrows its parent. "gate_last_link" adds state but asks
only about the last grant. "gate" is the full gate, here with a USD 50 lease against payments of USD
100 and up. Below the lease, a revoked agent does get paid. That is the deal the lease makes.

| Attack | signatures_only | offline_chain | gate_last_link | gate |
| --- | --- | --- | --- | --- |
| control | **paid** | **paid** | **paid** | **paid** |
| changed_amount | refused | refused | refused | refused |
| stolen_grant | refused | refused | refused | refused |
| forged_root | refused | refused | refused | refused |
| raised_limit | **paid** | refused | refused | refused |
| added_merchant | **paid** | refused | refused | refused |
| outlived_parent | **paid** | refused | refused | refused |
| moved_to_wider_parent | **paid** | refused | refused | refused |
| swapped_principal | **paid** | refused | refused | refused |
| too_many_hops | **paid** | refused | refused | refused |
| replayed_payment | **paid** | **paid** | refused | refused |
| sibling_overspend | **paid** | **paid** | refused | refused |
| revoked_agent | **paid** | **paid** | refused | refused |
| revoked_parent | **paid** | **paid** | **paid** | refused |
| self_vouching | **paid** | **paid** | **paid** | refused |

Five attacks pass a perfect offline check. No token format can stop them, because the token does not
know what its siblings spent or what happened after it was signed.

## Limits

- **All traffic is synthetic and every rate is invented.** They are stated in `authority/world.py`. Read
  the tables as a comparison of rules, not as a forecast of losses.
- **The lease bounds dollars, not time.** A slow agent stayed alive for up to 138 hours after its
  revocation, spending small amounts. Adding a 24 hour lifetime cuts that to 23.7 hours for 13 more
  checks per 100 payments.
- **Large payments need a status signed at that moment.** If the issuer publishes a list every 60
  seconds instead of answering live, a USD 250 lease alone declined 23.7 percent of good value.
- **The bound is per gate.** Three gates mean three times the lease, and the bench uses three.
- **Counting payments has no setting between "every payment" and "every other one"**, so very small
  leases have no rival at equal checks. That is why the comparison starts at USD 100.
- **A merchant can confirm early.** One who confirms at checkout is guaranteed the money and the customer
  loses the chance to stop the order. The gate cannot see a parcel leave. That needs a contract term or a
  carrier scan.
- **A reason is only as good as the customer's guess.** Nothing here detects a theft. How often real customers
  get it wrong is unknown, and that number decides whether to offer "no new orders" at all.
- The gate does not check who calls `confirm`, `capture` or `void`. In production that is the merchant's own
  login. An agent must never have it.
- Shipping and capture times are invented too. Refunds, returns and recalled parcels are not modelled.
- The gate is single threaded and keeps state in memory. A real one needs an atomic store.
- The bench skips signatures on payments and status lists, since they never change which payment is
  admitted. The demo, the tests and the attacks use real ones.
- `Key.from_seed` makes predictable keys for tests. Never use it for anything else.

## Related work

- Signed delegation chains: [draft-asor-wimse-agent-delegation-chain](https://datatracker.ietf.org/doc/draft-asor-wimse-agent-delegation-chain/),
  Biscuit, Macaroons, UCAN, and [AuTHENA](https://arxiv.org/abs/2612.19981). Section 9.4 of the first
  describes the sibling overspend attack.
- The same rule on cards: EMV cumulative offline limits and PSD2 RTS Article 11, linked under Design.
- Shipping as the moment that counts: Visa dates a shipped purchase on or after the day it ships
  ([Core Rules](https://usa.visa.com/dam/VCOM/download/about-visa/visa-rules-public.pdf), 7.6.1.1).
- Checking a mandate again at capture:
  [Mandate Lifecycle Extensions](https://www.tdcommons.org/dpubs_series/11517), Kirby, August 2026.
- Saying why, and since when: X.509 revocation lists have a reason code and an invalidity date
  ([RFC 5280](https://www.rfc-editor.org/rfc/rfc5280), 5.3.1 and 5.3.2). For agents,
  [draft-sato-soos-mad](https://datatracker.ietf.org/doc/draft-sato-soos-mad/) separates a compromise from an
  ordinary revocation.
- Bounding stale authority by operation count: [arXiv 2603.09875](https://arxiv.org/abs/2603.09875).
- Measuring when a revocation is really complete: [arXiv 2610.15991](https://arxiv.org/abs/2610.15991).
- The idea: [a16z, Big Ideas 2027](https://a16z.com/newsletter/big-ideas-2027-part-1/).

I did not find earlier work that applies a money bound to delegated agent authority. My search was
short. If you know some, open an issue.

## Next

The full plan is in [docs/PLAN.md](docs/PLAN.md). First: a lease shared between
gates, then the gate inside
[agentic-commerce-protocol-poc](https://github.com/peebee1/agentic-commerce-protocol-poc).
