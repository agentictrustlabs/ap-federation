# Private EmailVerified trust reader

The issuer calls `TRUST.resolveProtectedRole` when checking standing and `TRUST.checkIssuanceProfile` before signing. The existing [issuer binding](../wrangler.toml) points to `ap-federation-issuer-trust-split`. The same role query can serve an independently pinned Home reader. The Worker exposes no public HTTP method. It holds no signing capability, mailbox or personal record.

## Operator settings

Install `EMAIL_TRUST_PINS` as the JSON encoding of [Pins](../src/issuer-trust.ts). Select these references independently of the issuer request. Use lowercase addresses and CAIP-10 identities.

- Pin the Commons HTTPS RPC origin, chain ID, genesis hash, factory, profile resolver and attestation registry against the signed deployment.
- Pin the root organization, service issuer and their distinct external custody addresses, the estate Connect audience and the approved framework, root and public resource digests. Use the same credential resource origin as the immutable catalog.
- Supply the two protected links in order. Each link contains the exact Studio grant, its confirmed association UID and its root signature. Retain the private enrollment journal under operator control. Only the association signatures belong here.

The reader checks the definition, policy and exact scope. It requires fresh finality and checks factory provenance, account type, custody, registry contents, revocation, signatures and grant status. Each chain read uses the selected height. It verifies the canonical hash and the finalized head again before returning a match.

Bind `ROLE_STATUS` to the independently operated grantor's status service. Its private `read(query)` accepts the challenge in [GrantStatus](../src/issuer-trust.ts). Read the latest authorized vault revision atomically, including suspension or terminal revocation. Return `{record, signature}` with these properties.

- The record contains the unchanged query, a nonzero 32-byte revision digest, positive sequence, current status and `freshUntil` in Unix seconds within 60 seconds of the request. Each query binds a fresh nonce, grantor, grant digest, status reference and finalized block.
- The signature must verify over Core's `credentialDigestOf(record)` against the enrolled grantor at that block. The grantor's external custodian must separately authorize this exact status operation. Keep revision enforcement and signing outside both issuer and verifier workloads.
- Return null when current standing cannot be established. Missing or stale status, a mismatched response or an unavailable chain cannot grant issuance.

## Checks and activation

From the repository root, run the standard checks. The optional candidate check uses a trusted, already built Core checkout. It exercises the real Core versions against offline contract responses and builds a Worker in memory. It never writes a candidate deployment artifact.

```sh
pnpm --filter @ap-federation/email-worker run typecheck
pnpm --filter @ap-federation/email-worker test
AP_ISSUER_CORE=/path/to/core pnpm --filter @ap-federation/email-worker test
node apps/federated-email/trust/bundle.mjs --check-core /path/to/core
```

The release build checks the approved product lock, exact app dependencies, installed versions and exported functions before emitting the private Worker. The current product lock lacks issuer-trust and its VC package lacks the issuance profile API. After publication, use the repository's `ap upgrade` workflow and add the exact approved issuer-trust pin to the email Worker. Recheck the Foundation lock digest. Run the repository deployment wrapper from this directory with `--env split --dry-run` before release.

By default the reader requires the RPC finalized tag. For AP Commons install the [private QBFT reader](../qbft/README.md) and set these additional public pins in the JSON configuration. Other deployment and registry pins must also match the compiled profile.

```json
{
  "finality": "commons-qbft-v1",
  "deploymentEpoch": "ep_cec0271ae98be2b6",
  "rpc": "https://commons-rpc.agenticprimitives.foundation"
}
```

Use the same read-only gateway subscription for the two Workers, installed separately through their private `COMMONS_RPC_TOKEN` secret bindings. An unavailable proof, changed block or expired grant status stops authorization. No mode retries another finality source.

For a separate relying deployment, use the [private facet and grant readers](../facets/README.md).
