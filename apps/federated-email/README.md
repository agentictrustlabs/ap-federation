# Estate email connection

A person requests a mailbox challenge in Home. The estate's holder agent proves the exact request to the independent federation issuer. The issuer delivers an eight-digit code using [Cloudflare Email Sending](https://developers.cloudflare.com/email-service/api/send-emails/workers-api/). After confirmation the issuer returns two opaque references. Estate Connect verifies a signed local connection receipt. The person can accept a separate Email Verified credential into their vault once its status is published. The credential contains the verified predicate. The address stays private.

## Deployment ownership

The federation deploys the private email issuer service. The independent [receipt checker](../email-receipt/src/index.ts) has its own operator pin. It can be bundled for an estate by its owning repository. The federation never deploys into an estate account. Use the private split environment for a same-account integration. A separate operator's A2A ingress must establish the authenticated service relationship across accounts. Keep both bindings off public routes, workers.dev and preview URLs.

The [private contract](../../packages/federated-email/README.md) uses POST with JSON to `https://issuers.internal`. This email service supports `/send`, `/confirm`, `/resume`, `/receipt` and `/offer`. A naming authority is unnecessary. Each call needs a fresh holder proof, including observation after a lost reply. Wire the estate's `FEDERATED_ISSUERS` binding to `ap-federation-email-split` and `FEDERATED_RECEIPTS` to `ap-federation-email-receipt-split` in the shared split deployment.

## Operator setup

1. In the email agent’s approved release, supply `EMAIL_ISSUER` as a JSON string matching [EmailPins](src/worker.ts). Use the catalog profile, published issuer key, both origin-bound status URLs, token list ID, policy, framework and protected root digests. Set `from` to the approved sender on a domain enabled for Email Sending. Restrict the provider binding to that sender. The AKCS configuration names the tenant, key resource ID and HTTPS origin. The credential facet ID is distinct from the key resource ID.
2. Give the separate receipt service only `EMAIL_RECEIPT_PIN`, a JSON string containing `did`, `kid` and a public P-256 `publicKeyJwk` with exactly `kty`, `crv`, `x` and `y`. Resolve the approved pin independently on the holder side. The connection key must differ from the credential key. Keep every issuer authority out of this service.
3. Bind the following private capabilities to the issuer. The [Worker configuration](wrangler.toml) names split targets. Supply the corresponding operator implementations before activation. Use RPC methods on service entrypoints for structured calls and a private fetch binding for AKCS. Keep tracing of request bodies and response bodies disabled.
4. Run the checks below. The build checks and Wrangler previews perform no activation. Use the same repository wrappers without the preview flag for an independently approved release. Confirm the target's finalized status readback, protected grant, and holder receipt signature after installation.

| Binding | Operator contract |
| --- | --- |
| `AUTHORITY` | `redeem` consumes a fresh holder proof bound to the operation, issuer, purpose, nonce and challenge or reference. Check expiry and consent. Resolve [EmailRequest](../../packages/federated-email/src/contracts.ts) from the current private record. Return only those fields with independently derived abuse buckets. `current` checks the entire request, service wire, mandate and signing facet on each release. `mailbox` rechecks permission and returns the address for the exact immutable version, request and holder. |
| `TRUST` | Resolve pinned protected authority using Core `resolveProtectedRole`, finalized anchors and current signed status. Evaluate the exact approved definition and policy with Core `checkIssuanceProfile`. A mapped local mailbox or estate membership confers no issuer standing. |
| `ISSUER_VAULT` | Install the [private issuer vault](vault/README.md) using the named broker, status and issuance bindings. Provide serializable transactions with historical slot checks, an independently authenticated published status reader and Core `createCredentialStatusHistory`. Expose the five methods on this issuer's private RPC entrypoint. The publisher must reconcile newly enrolled histories, sign revisions through status custody and verify publication independently. An offer waits until status is valid. |
| `DELEGATION` | Issue a workload grant for the named tenant, key, origin, agent and `ES256_ISSUE_SHA256` with `expiresAt` in milliseconds within sixty seconds. Issue a separate evidence token scoped to the exact reservation, credential, digest, type, suite and facet. Recheck standing at release. Sign only the typed connection receipt through a distinct delegated key. |
| `AKCS` | Private fetch to the approved custody service. Pin its origin and restrict the worker to reading its public key and authorized signing. The pinned key-custody client refuses redirections and local protection, validates the returned public key and checks each ES256 result. |
| `MAIL`, `CHALLENGES` | Email Sending delivers only fixed plain text to the authorized address. One SQLite Durable Object enforces shared abuse limits, one-time use and bounded recovery. It stores temporary challenge checks and counters. Long-lived observations, status history and the handoff remain in the issuer vault. |

The operator's Core services own policy evaluation and status history initialization. The published credential library in this worker supplies JWT issuance, DID handling, randomized status allocation and canonical credential digests. The [fixture](test/interactive.mts) uses disposable credentials, a local custody transport and an in-memory delivery function. It is excluded from both Worker entrypoints.

## Checks

From the repository root, with the pinned dependencies installed, run

```sh
pnpm check:foundation
pnpm check
pnpm --filter @ap-federation/email-worker run deploy --env split --dry-run
pnpm --filter @ap-federation/email-receipt run deploy --env split --dry-run
```

## Public Email Verified resources

The independent [catalog](https://email.agenticprimitives.net/.well-known/ap-email-resources.json) publishes the versioned definition, subject schema, policy and term mappings. Resolve each URI and verify its canonical digest against the independently approved grant before installation. Treat any change to the v1 data as a new version. The descriptor supplies no trust root or issuance rights.

The catalog keeps its five static URLs available independently of enrollment. For a live issuer, set `EMAIL_ISSUER_ADDRESS` to the lowercase, nonzero Commons address from the approved enrollment. Leave the pin unset to serve only the static documents. Bind `TRUST_FACETS` to the independently installed [facet reader](facets/README.md) and `PUBLICATION` to the private publication reader. Keep mail, vault access, custody and signing off the public Worker.

The public surface accepts GET and HEAD only. It builds `/a/<address>/did.json` with registry-kit from both live facets. It asks `PUBLICATION.serve(url)` for the verified current revision and the three approved status lists. The publisher returns `{body,contentType}` for the exact absolute URL, or `null` if the approved set is unavailable. No live response is cached. A failed check returns 503 without operator details.

| Path | Media type |
| --- | --- |
| `/a/<address>/did.json` | `application/did+json` |
| `/status/revision` | `application/ap-status-revision+jwt` |
| `/status/issuer-key%3Avc-jose%3Aemail-verified-v1/revocation/0` | `application/vc+jwt` |
| `/status/issuer-key%3Avc-jose%3Aemail-verified-v1/suspension/0` | `application/vc+jwt` |
| `/status/issuer-key%3Asd-jwt%3Aemail-verified-v1/token/0` | `application/statuslist+jwt` |

Deploy from `resources/` using `node ../../../scripts/wrangler-deploy.mjs --env split` after checking the pins, bindings and tests. Attach only the dedicated catalog origin, with no DNS overrides. The issuer and its receipt verifier stay private.

### Private holder verification

Install [the authority manifest](authority/wrangler.toml) as the issuer's private AUTHORITY binding. Set
`HOLDER_APPROVAL` from independently approved release data. Include
`origin`, `estate`, `chainId`, the Connect address as `audience`, the issuer
CAIP-10 as `issuer`, the canonical issuer profile digest as `profileDigest`,
and the estate holder custodian's `kid` and P-256 `publicKeyJwk`.
Bind HOLDER_RELEASE to that estate's private consent and mailbox resolver.
Use one instance per pinned estate and issuer. Bind no public routes.

The signed compact ES256 JWT uses type `ap-email-holder+jwt`. Its claims are
`iss` (canonical Home origin), `aud` (issuer CAIP-10), `sub` (holder CAIP-10),
`jti` (request nonce), `iat` and `exp` (Unix seconds), and `request` (the exact
Home HolderProofRequest). The signed request supplies the precise expiry in
milliseconds, at most 30 seconds from issue. The issuer independently rebuilds
the intent, checks the signature and active consent, and serializes redemption
by nonce. Resuming, reading an offer and reading a receipt each need a new proof.
Only an authorized send may resolve the immutable destination. The challenge code
and address must never enter the ledger, release manifest or service logs.
