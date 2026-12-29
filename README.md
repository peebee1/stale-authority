# stale-authority

You revoke an AI agent. How much can it still spend?

Your bank card has a good answer. After about EUR 150 of taps it wants a PIN, however fast or slow you
tapped. The agent delegation drafts answer in minutes instead: trust a cached status until it is too
old. This repo gives agents the card's answer and measures the difference.

Over ten synthetic weeks, a gate with a five minute cache asked for revocation status 187.9 times per
100 good payments. It still paid USD 51,575 on revoked authority, up to USD 7,368 after a single
revocation. A gate with a USD 100 lease asked 63.8 times and paid USD 19,066, never more than USD 279
after one revocation.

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

The count starts when the status was **signed**, not when it was fetched. An old list served late, or
replayed by an attacker, does not reset it.

| Piece | File | What it does |
|---|---|---|
| Grants | `authority/grants.py` | Ed25519 chain. Each grant narrows the one above and is tied to it by hash |
| Status | `authority/status.py` | Each issuer signs the list of grants it has revoked |
| Gate | `authority/gate.py` | Replay, shared budget and the freshness rule |
| Attacks | `authority/attacks.py` | Fourteen attacks, four verifiers |
| World and bench | `authority/world.py`, `authority/bench.py` | Synthetic weeks, same traffic for every rule |

### Decisions and tradeoffs

| Decision | Why | What it costs |
|---|---|---|
| Count dollars, not seconds or calls | Loss is in dollars, and payment sizes vary by a factor of a thousand | Useless for authority that is not money, such as reading data |
| Check every link, not only the last | A stolen middle key can mint a child and truthfully say the child was never revoked | About two checks per refresh, one per issuer in the chain |
| Count per grant, not per chain | Revoking a parent has to bound all its children together | A busy parent with many children uses its lease faster |
| A plain grant format of my own | Small enough to read in one sitting | It is not a standard. Good ones exist, see Related work |
| The grant's identity leaves out its signature | Signature hex can be re-cased, and a new identity would reset the budget and the revocation | None found |
| One lease per gate | No shared state between gates | N gates means N times the lease |

## Run

```bash
uv sync
uv run stale-authority demo      # one night, two gates, real signatures
uv run stale-authority attacks   # fourteen attacks, four verifiers
uv run pytest
uv run stale-authority bench     # rewrites results/, about 40 seconds on ten cores
```

No network, no API keys, no clock. Two bench runs give identical bytes, and CI fails if the committed
results move.

## Results

Ten synthetic weeks: 157,705 good payments worth USD 11.3 million, 474 revocations, 110 of them because
a key was stolen. Good payments had live authority. Stale USD is money paid after a grant in the chain
was revoked. Declined is good money refused because no fresh status could be had.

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

Often you should. It pays nothing stale. The price is that every payment now waits on about two other
companies, and when one is down you must choose. A thief can make that choice for you by blocking the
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

### Where the gain shrinks

Same comparison in other worlds, with a USD 250 lease:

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
- Money already authorized when the revocation lands, and captured after it, is not modelled.
- The gate is single threaded and keeps state in memory. A real one needs an atomic store.
- The bench skips signatures on payments and status lists, since they never change which payment is
  admitted. The demo, the tests and the attacks use real ones.
- `Key.from_seed` makes predictable keys for tests. Never use it for anything else.

## Related work

- Signed delegation chains: [draft-asor-wimse-agent-delegation-chain](https://datatracker.ietf.org/doc/draft-asor-wimse-agent-delegation-chain/),
  Biscuit, Macaroons, UCAN, and [AuTHENA](https://arxiv.org/abs/2612.19981). Section 9.4 of the first
  describes the sibling overspend attack.
- The same rule on cards: EMV cumulative offline limits and PSD2 RTS Article 11, linked under Design.
- Bounding stale authority by operation count: [arXiv 2603.09875](https://arxiv.org/abs/2603.09875).
- Measuring when a revocation is really complete: [arXiv 2610.15991](https://arxiv.org/abs/2610.15991).
- The idea: [a16z, Big Ideas 2027](https://a16z.com/newsletter/big-ideas-2027-part-1/).

I did not find earlier work that applies a money bound to delegated agent authority. My search was
short. If you know some, open an issue.

## Next

The full plan is in [docs/PLAN.md](docs/PLAN.md). First: authorize and capture, then a lease shared
between gates, then the gate inside
[agentic-commerce-protocol-poc](https://github.com/peebee1/agentic-commerce-protocol-poc).
