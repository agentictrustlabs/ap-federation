# Private federation email vault

The issuer uses the default RPC entrypoint on `ap-federation-email-vault-split`. Only this private Worker holds the issuer's encrypted reservation ledger, sealed handoffs, issuance records and status histories. The issuer, operator broker and publisher each receive a different interface. The publisher handles projections. The grantor keeps grant status and its signing authority in a separate service.

## Bindings

Install `EMAIL_VAULT` as a JSON string matching [VaultPins](../src/issuer-vault.ts). Use the identical `profile` and `receipt` objects from the issuer pin, the estate Connect `audience`, the approved issuer role's leaf `grantDigest` and the external envelope `keyId`. Use the exact token facet key ID for `profile.tokenList`. The vault binds the complete configuration digest to its records. Changing a pin requires a migration of existing records under the old binding.

| Consumer | Capability |
| --- | --- |
| Issuer | Default entrypoint for credential reservation, verified enrollment, lookup and published status |
| Broker | `IssuerState.current(reservationDigest)` returns the matching reservation digest, holder `subject`, original request `validUntil`, `grantDigest` and `freshUntil` in milliseconds. An unavailable or completed reservation returns null. |
| Publisher | `StatusSource.current()` returns a candidate `{issuer, sequence, count, inventoryDigest, freshUntilMs}` or null. `restore(head)` returns only verified list IDs, indices and statuses. `authorizeRelease(head)` rechecks the exact candidate and current grant. |

Keep these private service bindings isolated. The HTTP handlers answer 404. A broker or publisher outside the Worker network needs an authenticated bridge restricted to its specific entrypoint.

- `TRUST` checks finalized issuer standing and current signed grant status. `CONFIRMED` binds the email Worker's named `VerifiedChallenge` entrypoint. Only verified mailbox consumption or an authorized resume opens an in-flight authorization. The authority rechecks consent and the holder proof's expiry. The proof remains in that request's memory and is removed on completion. A restart requires fresh authorization.
- `VAULT_KEYS` is the private workload broker. Provision a dedicated `CVM_WRAPPED` ENVELOPE key in `commons-email-vault-v1`. Its purpose is `vault-kek:` followed by the lowercase issuer account address. Bind caller `commons-email-vault-v1-data` only to `data-key-generate` and `data-key-unwrap` for that key. Each operation uses a fresh lease of at most 60 seconds. The AP key-custody client sends a request for `https://email-kms.agenticprimitives.net` over the private `AKCS` service binding in [issuer-envelopes](../src/issuer-envelopes.ts). The gateway validates the origin and authorizes each operation before forwarding to its private endpoint. No public DNS route is needed. The workload never receives a signing or wrapping key. AP Vault seals records with a temporary data key and authenticated owner, resource, class and key version.
- `PUBLISHED.current({issuer,sequence,count,inventoryDigest})` must independently verify the live signed publication and return those exact fields plus `freshUntilMs` within five minutes, or null. The operator publisher must enforce durable sequence monotonicity and reject a conflicting digest at the same sequence. A locally proposed head cannot prove its own publication. A held or unauthenticated publication keeps the offer unavailable.

The SQLite Durable Object commits allocation, enrollment and publication inventory changes with revision guards. It authenticates journal entries and checks all committed ciphertexts when projecting status. Initial enrollment adds a Core status history. This interface grants no power to change an existing credential's standing. The issuance gate checks the live role, current holder approval, exact signature, credential, receipt, history and inventory. The grantor's suspension service and the credential issuer's status operations are distinct.

## Suspend, reinstate or revoke

`StatusChange.change(command, signature)` changes the status of one credential the issuer already issued. It covers every type in the pins. No Worker is bound to it and it has no route.

- The signature is the issuer account's own, over the EIP-712 `CredentialStatusChange` in [status-change.ts](../src/status-change.ts). `TRUST` checks it with ERC-1271 at a final block and requires the account to have exactly its one enrolled custodian. A signature is accepted for 15 minutes. A bearer token, session or delegate cannot make a change.
- The command names the credential, its policy, the issuer's grant for that type and the number of earlier changes. Core decides the transition. Revoked is final.
- The command, its signature and the new history are one guarded write. The issued record does not change. The same `operationId` with the same command answers `duplicate` and starts the publication again. With another command it is refused.
- The issuer stops offering a suspended or revoked credential at once. It offers a reinstated one again when the live lists carry the change. A verifier outside sees a change when the next lists are published.
- A change does not need the issuer's standing. Publishing does.

Prepare a command with [prepare-status-change.mts](../names/prepare-status-change.mts). It prints what is to be signed and stops. Deploy `TRUST` before the vault: a vault whose `TRUST` cannot judge a change refuses it.

## Release checks

Use the Core checkout to verify the build in memory while developing. The deployment artifact can only be emitted from the package versions locked in this product.

```sh
pnpm --filter @ap-federation/email-worker run typecheck
AP_ISSUER_CORE=/path/to/built/core pnpm --filter @ap-federation/email-worker test
node apps/federated-email/vault/bundle.mjs --check-core /path/to/built/core
(cd apps/federated-email/authority && node ../../../scripts/wrangler-deploy.mjs --env split --dry-run)
(cd apps/federated-email/vault && node ../../../scripts/wrangler-deploy.mjs --env split --dry-run)
(cd apps/federated-email && node ../../scripts/wrangler-deploy.mjs --env split --dry-run)
```

Provision the service graph while admission is disabled. Deploy the authority's `confirmedUntil` operation and the issuer's `VerifiedChallenge` entrypoint with this release. Before opening admission, exercise a fresh grant, a real data-key round trip, an operator-verified publication and a read through the holder's vault. Observe the time remaining on the short-lived proof. Missing bindings and stale or unavailable evidence stop the operation.
