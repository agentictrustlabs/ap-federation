# Credential requests

The existing spec 467 exchange and two-credential Credential Check application retain their original APIs. Spec 470 §5.1 adds an independent comparison in [organization-membership.ts](src/organization-membership.ts). This is a library for synthetic tests. It adds no deployed route or default behavior.

## Grace Church and the workshop

Grace Church approves Maya as a member. A workshop organizer asks Maya to prove that membership. The workshop chooses an issuer agreement from its own trusted records before contacting Maya.

| Who signs the membership VC | Private agreement | What the workshop checks |
| --- | --- | --- |
| Grace Church | Set `issuerRole` to `organization`. Pin Grace's account, full issuer DID and `issuerKeyId`. Omit `estate`. | Grace authorized that key to speak for it at issuance and remains trusted for membership. Harbor may separately vouch for Grace. |
| Harbor Estate | Keep the existing `estate` account and full issuer DID. Omit `issuerRole` and `issuerKeyId`. | Harbor held the mandate for Grace at issuance and remains trusted for that church. |

Grace, Maya and the workshop have distinct accounts on one network. When Harbor issues it also has its own distinct account. The two agreements use separate requests, approvals, issuer keys, reservations, signed credentials and status records. A workshop that accepts both starts each exchange with one explicit choice. A refusal ends that exchange.

### When the church receives an A2A request

An authenticated private request records the member's account and the intended issuer in protected storage. Its A2A message carries only a fresh opaque `requestRef` (32 random bytes in base64url). The church can handle that data part with `fulfillOrganizationRequest`. Its `takeRequest` adapter authenticates the caller, checks the grant, audience and expiry, then atomically claims the matching record once. The reference alone grants nothing. The church agent checks the private roster and the steward's authorization for this exact issue. Its signing service releases the authorized key under evidence bound to the signing input. Its `deliver` adapter commits the issuance receipt and queues the signed bytes for the member's vault, under the grant for this request. Reconcile interrupted deliveries from the protected record before retrying. Return a generic acknowledgement to A2A. Keep the credential and membership decision out of task history. Changing the A2A address leaves the signing agreement intact.

### From issuance to admission

Maya can have a different Home and needs no registered name, web DID, agent card or public endpoint.

1. **Issue.** Supply an independently configured `OrganizationScope`. The selected issuer calls `issueOrganizationMember` with an authenticated source lookup, separate issue authorization, status allocation and the existing web signing facet. A current, accepted and approved membership must match the person, church and agreed issuer policy. Scope the private reservation by membership epoch and profile. Give the original compact `vc+jwt` to the holder through a protected channel. Preserve the bytes in a separate vault record.
2. **Check a copy.** `verifyOrganizationMember` checks the issuer signature, authority at issuance, current local trust and both shared signed status lists. The only subject fields are `id`, `organization` and `member: true`. A file alone proves the issuer's statement. Anyone could have copied it.
3. **Ask once.** The organizer and holder each select a previously authorized private contact from trusted local records. Both must know the same church, issuer policy, person, verifier account and verified web identities. `createOrganizationVerifier(...).ask()` delivers one signed request and a random salt through that contact. No directory query or publicly served request file is needed. The signed query ID commits to those pins, purpose and the two requested paths under `credentialSubject`. This is an AP agreement on the existing spec 467 request format.
4. **Choose whether to share.** Call `answerOrganizationRequest` on the trusted shared Home or local holder side. Verify the request and grant before vault access. Atomically admit it once. Display the verified requester, church, issuer, full disclosure, linkability and retention consequences. Ask for explicit approval of this request and specific credential. A refusal and a missing credential send the same decline. The approved presentation covers the original document, including its subject ID and status references. It provides no anonymity or selective disclosure.
5. **Decide.** Route only the verifier's existing HTTPS response to `receive` using its protected request context. The verifier consumes the outstanding request once and checks the nonce, audience, holder key, scope, type, issuer and status again. Return only success or a generic failure over HTTP. The verifier applies its own admission policy.

## Running the comparison

```sh
pnpm --filter @ap-federation/credential-request typecheck
pnpm --filter @ap-federation/credential-request test
```

The [comparison](test/organization-membership.test.ts) exercises real ES256 credentials, signed status lists, web requests and holder presentations. It uses synthetic records, in-memory private delivery and storage, a local response adapter, synthetic release evidence, an in-process A2A client and server and an ordinary test account standing in for deployed contract verification. It also tests wrong churches under one estate, a wrong estate, absent consent, grant withdrawal, expired requests, missing HTTPS, replay, signed extra claims, revoked status, recovered holder keys and a copied file. Existing Estate Member and Name Registered tests remain independent.

A real integration still needs authenticated church records, steward grants and any required estate mandates, durable atomic reservations and replay protection, issuer evidence and withdrawal handling, grant enforcement, trusted key and list sources, exact holder approval, protected storage and deployment-specific private routing. The library keeps these boundaries injectable. Never feed a credential-provided address into network policy or use a public roster to verify a member. This package has no production church data source, Home screen, public request handler or account-only exchange.
