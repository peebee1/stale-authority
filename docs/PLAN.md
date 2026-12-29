# Plan: stale-authority

## Where the idea comes from

a16z, Big Ideas 2027, "Unlocking multi-enterprise agents" (Christian Crowley, 16 December 2026):

> especially before we see the first instances of enterprise agents acting on authority that should
> have been revoked

A customer grants an agent provider the right to spend. The provider delegates to a specialist
agent at another company. The customer cancels. Every gateway that cached the old answer keeps
paying until it checks again. This project measures that gap in money and closes it.

## What already exists, and what does not

| Area | Prior work | Left open |
|---|---|---|
| Signed delegation chains | Macaroons, Biscuit, UCAN, draft-asor-wimse-agent-delegation-chain, AuTHENA (JPMorgan) | Nothing worth adding. Do not invent a token format |
| Requirement to declare the stale window | draft-cea-list-vaultys-oauth-agent-deleg-reqs-gaps, R6 | It asks for a declared window. It does not say how to choose one |
| Bounding stale operations | arXiv 2603.09875 bounds staleness by operation count, arXiv 2610.15991 counts stale calls per gateway | Both count calls. A payment is not a unit: one can be USD 5 or USD 5,000 |
| Bounding offline spend by amount | EMV cumulative offline limits, PSD2 RTS Article 11 (EUR 150 or five taps) | One card, one issuer. No chain, no shared parent limit, no revocation by several companies |
| Sibling overspend | draft-asor section 9.4, draft-das-wimse-fanout | Named clearly, needs shared state |

The open piece is the unit. Cards bound offline spend in money. The agent drafts bound stale authority
in time or in calls. This project brings the card rule to delegated agents and measures it.

## Claim to test

A cache lifetime bounds time, not money. It re-checks a slow agent on nearly every payment and a
fast one almost never, which is backwards, because the fast one is the one draining the account.
A dollar lease, "re-check once USD L has been admitted since the last signed status", should lose
less money for the same number of checks.

**It fails if** at an equal number of status checks the dollar lease does not at least halve the
stale value against the best cache lifetime. Then the repo says so and stops at v0.1.

**Result, v0.1.** Passed: 6.5 to 40.2 times less stale money at equal checks. It drops to 1.6 times when
no revocation comes from a stolen key, which is under the bar. The gain is protection against theft.

## Stage 1: core, done in v0.1

| # | Slice | Files | Done when |
|---|---|---|---|
| 1 | Signed grant chain: narrowing, linkage, depth, principal, holder proof | `authority/grants.py` | Every widening or splice has a named refusal and a test |
| 2 | Signed revocation status per issuer | `authority/status.py` | A forged or wrong-issuer snapshot is refused |
| 3 | Gate: replay, subtree budget, freshness rule | `authority/gate.py` | Stale spend per grant per gateway never exceeds L, tested on random traffic |
| 4 | Attack suite against four verifiers | `authority/attacks.py` | A valid control passes everywhere, the full gate refuses every attack |
| 5 | Synthetic world and bench | `authority/world.py`, `authority/bench.py` | Same book for every policy, two runs give identical bytes |
| 6 | CLI, README, CI | `authority/cli.py`, `.github/workflows/ci.yml` | Clean checkout runs with one command, CI re-derives `results/` |

## Stage 2: make it usable

### 2.1 Authorize and capture (v0.2)

v0.1 treats a payment as one event. A shop makes it three: authorize, ship, capture. The customer can
revoke between any two of them, and v0.1 has nothing to say about an order that was authorized with
live authority and has not shipped yet.

**What exists.** Visa dates a shipped purchase on or after the day it ships (Core Rules 7.6.1.1), and
an unused approval has to be reversed. "Mandate Lifecycle Extensions" (Kirby, August 2026) re-checks a
mandate at capture. I found no numbers on what each choice of moment costs, or who pays for it.

**Claim to test.** The moment that matters is shipping, not capture. Before shipping, stopping an order
costs nobody anything. After shipping, a refused capture only moves the loss to the merchant.

**The rule.** One new call, `confirm`, that a merchant makes before goods leave. It runs the same
freshness rule as an authorization. A confirmed amount can always be captured. An unconfirmed one never.

**The bar, written before any numbers.** With a USD 250 lease, against checking only at authorization:

1. Money that ships after a revocation must fall by at least half.
2. No merchant ships and goes unpaid because of the rule.
3. If open orders turn out to be less than a tenth of the money paid after revocations, the problem is
   too small to deserve a new call, and the repo says so.

**Result, v0.2.** All three parts pass in the base world: USD 668,952 falls to USD 55,033, no merchant goes
unpaid, and open orders were 90 percent of the problem. The first part is too kind, though. It counts
honest open orders as harm, and a customer who only ended a contract may still want them. Without those,
the cut is 92 percent in the base world and under half in three of the five worlds: 36 percent when the
thief buys only instant goods, 48 with no stolen keys, 49 when nine in ten orders are delivered at once.

| # | Slice | Files | Done when |
|---|---|---|---|
| 1 | Holds: authorize, confirm, capture, void, split shipments, expiry | `authority/gate.py` | Every misuse has a named refusal |
| 2 | The lease covers shipping too, each payment counted once | `authority/gate.py` | Random orders never ship more than the lease after a revocation, per gate |
| 3 | Shipping and capture times in the synthetic world | `authority/world.py` | v0.1 results do not move by a byte |
| 4 | Same orders, three moments to ask | `authority/orders.py` | Every order is accounted for once |
| 5 | Results, demo, README | `authority/report.py`, `authority/cli.py` | CI re-derives everything |

### 2.2 onwards

2. A reason on a revocation: "no new orders" or "stop everything". Without it, asking before shipping
   stops USD 169,845 of honest orders in the base world.
3. Shared lease across gateways. Today the bound is L per gateway, so N gateways means N times L.
   Compare a split lease with a central counter.
4. Hold a large payment until the next published list instead of declining it. With a list every 60
   seconds, a USD 250 lease alone declined 23.7 percent of good value.
5. Plug the gate into `agentic-commerce-protocol-poc` at checkout completion, and `confirm` before its
   order ships.
6. Read an existing token format (draft-asor JWT chains) so the gate works on tokens it did not mint.

Exit: the acp-poc demo refuses a revoked agent with a named reason, end to end.

## Stage 3: find out whether anyone needs it

1. Put real models on it: add revocation tasks to `agentpay-bench` and record what an agent does
   after a `revoked` refusal. Does it stop, retry, or look for another route?
2. Show the results to five people who own authorization or risk at a PSP, a marketplace or an agent
   platform. One question: what is your stale window today, in dollars?
3. Continue only if two of the five cannot answer and want to. Otherwise it stays a reference repo.

## Out of scope

New token formats, blockchains, a hosted service, key management, real money, real customer data.
