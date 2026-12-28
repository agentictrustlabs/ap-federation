# Credential requests

The existing spec 467 exchange and two-credential Credential Check application retain their original APIs. Spec 470 §5.1 adds an independent comparison in [organization-membership.ts](src/organization-membership.ts). This is a library for synthetic tests. It adds no deployed route or default behavior.

## Grace Church and the workshop

Grace Church approves Maya as a member. Harbor Estate has authority to issue that fact for Grace Church. A workshop organizer asks Maya to prove that membership. The four participants have distinct accounts on the agreed network. Maya can have a different Home and needs no registered name, web DID, agent card or public endpoint.

1. **Issue.** Supply an independently configured `OrganizationScope`. The estate calls `issueOrganizationMember` with an authenticated source lookup, separate issue authorization, status allocation and the existing web signing facet. A current, accepted and approved membership must match the person, church, estate and issuer. Scope the private reservation by membership epoch and profile. Give the original compact `vc+jwt` to the holder through a protected channel. Preserve the bytes in a separate vault record.
2. **Check a copy.** `verifyOrganizationMember` checks the estate signature, mandate at issuance, current local trust and both shared signed status lists. The only subject fields are `id`, `organization` and `member: true`. A file alone proves the issuer's statement. Anyone could have copied it.
3. **Ask once.** The organizer and holder each select a previously authorized private contact from trusted local records. Both must know the same church, estate, person, verifier account and verified web identities. `createOrganizationVerifier(...).ask()` delivers one signed request and a random salt through that contact. No directory query or publicly served request file is needed. The signed query ID commits to those pins, purpose and the two requested paths under `credentialSubject`. This is an AP agreement on the existing spec 467 request format.
4. **Choose whether to share.** Call `answerOrganizationRequest` on the trusted shared Home or local holder side. Verify the request and grant before vault access. Atomically admit it once. Display the verified requester, church, estate, full disclosure, linkability and retention consequences. Ask for explicit approval of this request and specific credential. A refusal and a missing credential send the same decline. The approved presentation covers the original document, including its subject ID and status references. It provides no anonymity or selective disclosure.
5. **Decide.** Route only the verifier's existing HTTPS response to `receive` using its protected request context. The verifier consumes the outstanding request once and checks the nonce, audience, holder key, scope, type, issuer and status again. Return only success or a generic failure over HTTP. The verifier applies its own admission policy.

## Running the comparison

```sh
pnpm --filter @ap-federation/credential-request typecheck
pnpm --filter @ap-federation/credential-request test
```

The [comparison](test/organization-membership.test.ts) exercises real ES256 credentials, signed status lists, web requests and holder presentations. It uses synthetic records, in-memory private delivery and storage, a local response adapter and an ordinary test account standing in for deployed contract verification. It also tests wrong churches under one estate, a wrong estate, absent consent, grant withdrawal, expired requests, missing HTTPS, replay, signed extra claims, revoked status, recovered holder keys and a copied file. Existing Estate Member and Name Registered tests remain independent.

A real integration still needs authenticated church records and governing mandates, durable atomic reservations and replay protection, issuer evidence and withdrawal handling, grant enforcement, trusted key and list sources, exact holder approval, protected storage and deployment-specific private routing. The library keeps these boundaries injectable. Never feed a credential-provided address into network policy or use a public roster to verify a member. This package has no production church data source, Home screen, public request handler or account-only exchange.
