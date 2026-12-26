# Spec 464 · The Name Registered station

Status: proposed 2026-12-24. Implements the naming half of [spec 462](462-federation-email.md) for the AP1 pilot. Amends Ring 0 spec 462 §5.3 by owner decision (decision register K21).

## 1. Why

A person on AP1 can own a `.me` name on AP Commons and cannot hold a credential that says so. The issuer library already has the naming path (`/registered`, `settled`, `verifyNameRegistration`). Nothing deployed can serve it: every app module, provisioning script and broker schema is email-only, no record of settled registrations exists, and nothing proves that the AP1 agent and the Commons owner are one subject.

Ring 0 spec 462 §5.3 asked for that proof "under 459" (one address from the canonical factory on both chains). It cannot be checked: the owner of a name bought from a town has no account deployed on Commons. The registry holds only the address text, which §5.3 itself calls insufficient.

## 2. The binding is the origin act

A name bought from a town is claimed by one path, and every link of it is enforced by a contract:

1. On the town chain the person's Smart Agent calls `EstateCredits.pay`. The contract refuses unless `msg.sender == p.person`, and emits `Paid(estate, rule, person, chainId, service, kind, amount, message)` where `message` is the bridge message hash.
2. `APrimBridge` on the town records `sent[message] = true`. The message carries the claim ticket, whose `owner` is hash-bound into `message`.
3. On Commons `APrimBridge.receiveMessage` emits `MessageReceived(message, srcChain, desk, amount)` and calls `CommonsNameDesk`, which claims the name and emits `NameClaimedFrom(srcChain, payer, node, label, price)`. The registry emits `NameRegistered(node, parent, label, owner)` in the same transaction.

So: the agent that sent the payment is `person`; the message it paid for names `ticket.owner`; the registry owner is `ticket.owner`. When all three addresses are equal and the chain ids are the pinned ones, the origin Smart Agent itself, under its own custody on its own chain, asked for this name to be owned by its own address. That is an act of the subject, which is more than equal address text and more than a payment.

**Origin-act evidence** (`OriginActV1`): `{ originChainId, credits, bridge, originTx, originBlockNumber, originBlockHash, paidLogIndex, message }`.

**The reader** (`verifyOriginAct`, pure, in the issuer package; pinned contracts and chain ids come from the operator, never from the holder) returns a nonzero commitment or null. It checks, at a block each chain's consensus proved final:

- the origin receipt succeeded, is in the named block, and its log at `paidLogIndex` is `Paid` from the pinned `EstateCredits` with `person == subject.account`, `chainId == Commons`, `service ==` the pinned desk and `message == evidence.message`;
- `bridge.sent(message)` is true on the origin chain at its final block;
- the Commons registration receipt (already matched by `verifyNameRegistration`) contains `MessageReceived(message, originChainId, desk, ·)` from the pinned Commons bridge and `NameClaimedFrom(originChainId, ·, node, label, ·)` from the pinned desk;
- `subject.chainId == originChainId` and `subject.account == owner.account`.

The commitment is the digest of the evidence and both final block hashes. It is the `binding` in the reservation's verification record and its kind, `origin-act-v1`, is named in the credential's evidence.

What this does not cover, and refuses: a name claimed directly on Commons, a name paid by a treasury without `EstateCredits`, a name transferred after purchase to another address (the registry owner no longer equals the origin person; `verifyNameRegistration` already refuses on owner change). A second binding kind (spec 459 one-address) can be added when its contracts are live; one kind is checked per request (ADR-0013).

Final blocks: Commons through the existing QBFT reader. The origin chain needs the same reader with the town's validator set, pinned by the operator per origin chain. A town with no pinned reader gets `pending`, never a weaker read.

## 3. Enrolment replaces the purchase ledger

`settled(operationId)` was specified as a private ledger of sponsored purchases. No sponsor is built, and a person who already owns a name must not be charged again. The chain is the ledger.

- **Operation id.** `operationId = digest({ type: 'name.enrolment.v1', commons: {chainId, registry, transactionHash, logIndex}, origin: {chainId, transactionHash, paidLogIndex} })`. `quoteDigest = digest({ name, owner, epoch, price, message })`. Both are functions of public chain facts; anyone can recompute them.
- **Coordinates.** The naming station finds the two transactions for the Home, on the private route `POST /locate-name` with `{name, subject}`. The station already holds the pinned readers for both chains, and a Home has no Commons reader. The answer is public coordinates and grants nothing: enrolment and every later step check each one at final blocks. A name the subject does not own now answers `unknown`. The search uses no log scans (ADR-0012): a search over block heights for the block where `recordState(node)` first becomes live on Commons, then the receipts of that block; `MessageReceived` there gives `message`; the same search for `bridge.sent(message)` on the town gives the origin block. About 13 heights per chain (measured live on 2026-12-24 for a name at Commons block 2838 and town block 1361: 44 reads, 12.8 s from a workstation, once per name). A block with more than 64 transactions is not searched. New purchases skip the search: the Home already holds the origin transaction.
- **`POST /enrol-name`** (naming issuer): one holder proof with intent `name.register` over `{operationId, quoteDigest, name}` plus the coordinates. The issuer recomputes both digests, stores `operationId → coordinates` in the naming authority's ledger and answers `enrolled`. The store is a pointer to public facts: a wipe is a re-enrolment.
- **`settled(operationId)`** reads the pointer, then reads the chain. It returns nothing it has not just verified.
- `/registered {proof, operationId}` and `/offer` are the library's existing routes, unchanged.

No payment, no sponsorship consent and no email credential is involved. `FEDERATED_PROTECTED_NAMING` stays `false`.

## 4. The station

A separate Worker set, because pins and Durable Objects are per issuer. Same custody rule as email: the naming key signs only under evidence bound to one exact credential digest, inside custody.

| Piece | Change |
|---|---|
| `packages/federated-email` | `NameIssuerConfig`: profiles, vaults and `settled` for `NameRegistered` only; no mailbox, receipt pin or code. `createFederatedIssuers` accepts it. `verifyOriginAct`, the digests of §3 and the locator. |
| `apps/federated-email` | `name-worker.ts` (routes `/enrol-name`, `/registered`, `/offer`), `name-authority.ts` (proof type `name.register`, enrolment ledger), `origin-reader.ts`; the trust, vault, envelope, facet, resources, custody-gateway and publication modules take the claim type, tenant and facet keys as configuration instead of constants. `commons-reader.ts` gains `eth_getTransactionReceipt` and maps `finalized` to the verified head. |
| Evidence broker and publisher (tunnel VM) | naming schema: rebuilds the Name Registered credential from pins and the reservation; same ledger rule as email. Both are separate processes from the email ones, with their own directory (`/etc/ap-names`), ledgers, callers and custody tenants. The status publisher and its Worker take the station as an installation setting (`PUBLICATION_STATION`); an unknown station is refused. Loopback ports on that host: email authority 8792, email publication 8793, naming authority 8796, naming publication 8797 (8791, 8794 and 8795 are in use by the estate evidence, custody transport and grant status services). |
| Home runtime | holder `NameRegistered` issuer and `name.register` proof without a mailbox grant; journey action `enrol` (locate, enrol, registered, accept); a router so `FEDERATED_ISSUERS` reaches both stations; `TRUST_OWNERS` service using `verifyNameRegistration` and `verifyOriginAct`. |
| Home UI | Credentials card: "Get Name Registered for *name*", then the existing accept and decline. |
| Studio | real catalog URLs in `NameRegistered-v2.json`; naming grant and paired-installation compilers. |

Provisioning repeats the email sequence with a claim-type parameter: catalog and DID host, custody tenants and callers, the naming Smart Agent and facets on Commons, grants signed by the same root organization, status host, broker and publisher, VPC services, private Workers, then the paired Home release. Issuer host: `names.agenticprimitives.net`. The naming issuer is a distinct account with its own keys and lists under the same framework digest, as Studio's pair compiler requires.

## 5. Waves

| Wave | Content | Gate |
|---|---|---|
| N1 | Issuer package: naming-only station, `verifyOriginAct`, digests, locator. Offline tests with recorded receipts of a real registration. | Package tests; the negative tests of §6. |
| N2 | App modules parameterised by claim type; naming Workers; origin-chain final reader; broker and publisher schema. | Disposable local ceremony: enrol, registered, offer, verified. |
| N3 | Provisioning on the pilot: catalog, custody, Smart Agent, grants, hosts, Workers. | Public DID and status readable; issuer role resolves to `match`. |
| N4 | Home holder, journey, `TRUST_OWNERS`, UI; paired release on AP1. | A person who owns a name gets the credential in one click with no payment; it shows valid after reload; a second person without a name is refused. |

## 6. Negative tests

A registration whose origin `Paid.person` differs from the owner is refused. A message hash not marked sent on the origin chain is refused. A Commons receipt without `MessageReceived` for that message is refused. A name claimed directly on Commons is refused. A subject on another chain than the origin is refused. A name whose owner changed is refused at issue and reads not current on reliance. A recomputed `operationId` or `quoteDigest` that differs from the request is refused. An origin chain with no pinned final reader is `pending`.

## 7. Reference: smart-agent patterns

smart-agent has no cross-chain name issuer. Ported: its idempotent operation record keyed by an id derived from the facts it commits to. The origin-act binding has no analog there.

## 8. Not in this spec

Sponsored or protected purchase, the spec 459 one-address binding, names claimed on Commons directly, renewal of the credential, and other name roots than `.me`.
