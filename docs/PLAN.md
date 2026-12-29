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

1. Authorize and capture. A payment authorized before the revocation and captured after it is the
   case every card team will ask about first. Add a capture-time rule and price it.
2. Shared lease across gateways. Today the bound is L per gateway, so N gateways means N times L.
   Compare a split lease with a central counter.
3. Hold a large payment until the next published list instead of declining it. With a list every 60
   seconds, a USD 250 lease alone declined 23.7 percent of good value.
4. Plug the gate into `agentic-commerce-protocol-poc` at checkout completion.
5. Read an existing token format (draft-asor JWT chains) so the gate works on tokens it did not mint.

Exit: the acp-poc demo refuses a revoked agent with a named reason, end to end.

## Stage 3: find out whether anyone needs it

1. Put real models on it: add revocation tasks to `agentpay-bench` and record what an agent does
   after a `revoked` refusal. Does it stop, retry, or look for another route?
2. Show the results to five people who own authorization or risk at a PSP, a marketplace or an agent
   platform. One question: what is your stale window today, in dollars?
3. Continue only if two of the five cannot answer and want to. Otherwise it stays a reference repo.

## Out of scope

New token formats, blockchains, a hosted service, key management, real money, real customer data.
