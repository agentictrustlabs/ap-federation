# Relying operator's private issuer readers

The relying operator chooses the approved roots, grant bundle and signed facets. Install these templates under that operator's control for the AP1 split deployment. The issuer cannot supply a runtime grant, public key, chain or RPC address.

| Home binding | Private Worker | Method |
| --- | --- | --- |
| `TRUST_FACETS` | `ap-home-trust-facets-split` | `resolveFacet(keyId,{issuerDid,issuerAddress,kid})` for the VC reader |
| `TRUST_GRANTS` | `ap-home-trust-grants-split` | `resolveProtectedRole('EmailVerified',query)` |
| Publisher's checked facet source | `ap-home-trust-facets-split` | `liveness()` returns both fully verified entries as `{keyId,live:true,facet}` or refuses |

Supply the relying operator's own [EMAIL_TRUST_PINS](../trust/README.md) and read-only `COMMONS_RPC_TOKEN` on each Worker. Configure the explicit [Commons QBFT profile](../qbft/README.md). The [grant deployment](../grants/wrangler.toml) uses the same checked implementation as the issuer with an independent configuration, its own chain reads and live status challenges to the grantor. It has no binding to the issuer decision service.

For the facet reader, set `EMAIL_FACETS` to the JSON object containing only `did` and `facets` from the enrolled identity receipt. Each entry contains the suite, public key resource ID, attestation UID and signed facet document. The issuer must be a service agent from the pinned factory with the enrolled custodian. Both P-256 keys must be distinct and scoped to the exact EmailVerified definition. At one state the reader checks the issuer's smart account signatures, deterministic association UIDs, exact registry entries, revocation by content, current row validity and time bounds. It checks both facets again for expiry when it revalidates the finalized block. A changed or unavailable result yields no partial set.

Use these checks from the repository root before the relying operator provisions the two services.

```sh
AP_ISSUER_CORE=/path/to/built/core pnpm --filter @ap-federation/email-worker test
node apps/federated-email/facets/bundle.mjs --check-core /path/to/built/core
(cd apps/federated-email/facets && node ../../../scripts/wrangler-deploy.mjs --env split --dry-run)
(cd apps/federated-email/grants && node ../../../scripts/wrangler-deploy.mjs --env split --dry-run)
```

Candidate checks build in memory. The deployment wrapper needs the exact published Core dependencies in the application, product lock and installation.
