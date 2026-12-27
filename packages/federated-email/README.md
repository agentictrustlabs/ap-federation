# Independent email and name issuers

For email alone, use the [private issuer Worker and separate receipt verifier](../../apps/federated-email/README.md). This path requires no naming issuer.

The authenticated service agent installs `createIssuerBinding(config)` behind a private Cloudflare service binding. Keep routes, workers.dev and preview URLs disabled. The estate installs `createConnectReceiptBinding(pin)` on a **separate holder-side binding** with its independently resolved public receipt key. For both bindings use JSON POST requests to `https://issuers.internal`. All responses carry `Cache-Control: no-store`.

| Path | Body | Success |
| --- | --- | --- |
| /send | proof | accepted and opaque challenge, including on refusal |
| /confirm | proof, challenge, code | recorded with receiptRef and offerRef |
| /resume | proof, challenge | the same two references after a lost response |
| /receipt | proof, receiptRef | receipt containing the signed connection JWT |
| /registered | proof, operationId | recorded with offerRef after finalized owner and holder checks |
| /offer | proof, offerRef | type, format and compact credential |
| /verify-receipt on the holder binding | jwt, expected | verified equals true |

Each proof covers the operation, purpose, issuer, request and any challenge or reference. The operator's `authorize` capability must consume the proof once and load the current private request. The service also calls `current` for the exact action, request and issuer profile. Check consent, the live delegation and signing facet here. A settled name operation binds the exact quote, holder, normalized name, finalized event and originating account. Use `sendCode` only with a fixed template and the immutable private mailbox version. Never log proofs, codes, message bodies or JWTs.

## Connect the operator capabilities

1. Pin distinct service agents, the current did:web documents, issuer key facets, status origins, catalog versions, policy digests, framework and protected grant roots. Use the definition IDs and signed context from the independently approved catalog. The credential holder field identifies the subject on the private offer. Only the approved predicate goes to a sponsor.
2. Supply the pinned Core exports through `IssuerCore` in [contracts.ts](src/contracts.ts). Bind `checkIssuanceProfile` to the approved definitions and policies. Bind `resolveProtectedRole` to the grant bundle and finalized readers, and `verifyNameRegistration` to the operator's Commons RPC, authoritative registry and cross-chain account reader. Fail closed on unknown standing. Never use fixture readers in a deployment.
3. Bind external signing to the existing credential issuance purpose and exact evidence. Use a different delegated key and payload class for connection receipts. A retried signing call can occur after a failed enrollment. Custody should deduplicate by reservation and payload digest. The service releases only the committed result.
4. Install `createIssuerVault` inside each issuer's authorized encrypted vault. The store must supply serializable transactions, insert-only writes, tombstone detection, and an authoritative check of all historical status allocations. The `credential.handoff:` keys are private delivery indexes. The transaction commits `credential.issued:`, `credential.status:` and the immutable sealed handoff together. Supply the latest finalized status readback separately. A new offer stays unavailable until its status is published. Only transient challenge counters use SQLite.
5. Mount `createTrqpBinding` from [the federation door](../../apps/door/src/trqp.ts) on an operator-controlled reader. Supply Core `answerTrqp` and `answerTrqpRecognition`, trusted roots, pinned policies and current chain and status readers. Bind it as `TRQP` on the door. Public POST requests to `/trqp/authorization` and `/trqp/recognition` return checkable evidence. Missing bindings return 503. Neither operation grants authority.

## Offline acceptance

Run from the repository root. Set `AP_ISSUER_CORE` to a matching Core checkout with built verifiable-credentials, attestations and issuer-trust packages, and `AP_ISSUER_STUDIO` to the candidate Studio checkout. Candidate tests use local synthetic agents, simulated chains and signed credentials.

```sh
pnpm --filter @ap-federation/federated-email test
pnpm --filter @ap-federation/door test
pnpm exec tsx packages/federated-email/test/acceptance.mts
pnpm exec tsx apps/door/test/trqp-acceptance.mts
```

### Four-field authorization queries

Clients can send just the TRQP entity, authority, action and resource. Configure
the private reader’s optional `locate` function to obtain one public accreditation
pointer from a local directory projection keyed by those four values. Return
`null` if no record exists and throw if the index is unavailable or ambiguous.
Treat every value as an identifier. Never fetch a caller’s URL. Core verifies
the same live chain, root, scope and status for a supplied or discovered pointer.
An explicit locator always takes precedence. The verified response includes it
for independent resolution. Recognition uses its own local policy.
