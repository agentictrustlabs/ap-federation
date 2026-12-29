# The publication observer

`ap-federation-observer` is the federation's independent reader of an estate issuer's public status (Ring 0 spec 465 §6.2.1, spec 462 §6). An estate issuer keeps a publication pending until a separate operator confirms that its status lists are public. This Worker is that operator. It reads what a stranger can read and signs a short acknowledgement with its own account on AP Commons.

It learns only public facts: which issuer published, which sequence, and when. It is never told a credential count, an inventory digest, a member or a holder, and it refuses a request that carries anything beyond the three fields below.

## Interface

| Call | Request body | Answer |
| --- | --- | --- |
| `POST /v1/observe` | `{ "issuer", "sequence", "commitment" }` | `IssuerStatusReadbackV1` as JSON, or 404 or 429 with no body |
| `POST /v1/observation` | the same | `IssuerPublicationWitnessV1` as JSON, or 404 or 429 with no body |

- `issuer` is `eip155:<chainId>:<lowercase address>`.
- `sequence` is a positive integer.
- `commitment` is the 32-byte value the issuer set on chain, as lowercase `0x` hex.

The request is `application/json`, at most 512 bytes, with exactly those three members. The same two calls are the RPC methods `observe(input)` and `observation(input)` of the default entrypoint, for a service binding in the same account. They answer the record or `null`.

A 404 carries no reason. An issuer that is not enrolled, a commitment that is not on chain, a list that does not verify and a key service that did not answer are indistinguishable from outside.

One reading serves both calls. `observe` returns the kept readback and `observation` returns the witness signed over that same readback, until the reading is 110 seconds old (`KEEP_MS`, 110 000 ms). Only then does either call read again, once, whoever asks. Inside three minutes every caller gets the same `receiptDigest`, so no caller can change what an issuer has confirmed. `observe` never calls the key service.

Estates should tick every two minutes. A witness is valid for 300 seconds from its read, so with a three-minute keep and a two-minute tick the estate always holds a witness with at least 60 seconds of life when the next reading appears.

A request for another sequence or commitment of the same issuer replaces the kept reading only when its own read succeeds, and that requires the new commitment to be the issuer's on chain at the proved block. A stale or invented commitment reads nothing and evicts nothing.

Each issuer has a budget of 30 new reads and signatures per minute. Kept answers are free. Past the budget the HTTP answer is 429 with no body and the RPC answer is `null`.

## What one reading checks

1. The issuer's chain. The chain's finality service names a block it proved final. The Worker reads that block back from the enrolled RPC and compares hash, state root and time. Every contract read then names the block by hash ([EIP-1898](https://eips.ethereum.org/EIPS/eip-1898), canonical required). At that block the issuer must be a contract account, the resolver's `getBytes32Property(issuer, predicate)` must equal the supplied commitment, and both enrolled key facets must be signed by the issuer account (ERC-1271) and anchored, valid and unrevoked on the attestation registry. The commitment must also be the same at the latest block. The block is read back again before the view is used. No log is read.
2. The Home origin. `readIssuerRevision` from `@agenticprimitives/verifiable-credentials` fetches the DID document, the signed revision and the three signed status lists from the enrolled origin. No redirect is followed, no credential is sent, no cache is consulted, each body is capped at 1 MiB and each request has an 8 second limit. The list keys are the facet keys from step 1. The revision key is the enrolled pin.
3. The chain again. Step 1 runs a second time after the last fetch. The commitment and the keys must be unchanged.

Any mismatch at any step answers nothing. There is no partial answer.

## What it signs

The witness body is `IssuerPublicationObservationV1`: the issuer, the observer account, the sequence, the digest of the readback, the time of the read and an end of freshness at most five minutes later. The Worker signs `issuerPublicationObservationDigest(body)`, a SHA-256 digest `D`.

The estate's vault verifies by calling `isValidSignature(D, signature)` on the observer's account at the finalized and the latest Commons block. `AgentAccount` accepts a 65-byte signature by one of its custodians over `D` itself or over the EIP-191 wrapping `keccak256("\x19Ethereum Signed Message:\n32" || D)`. This Worker asks the key service for the wrapped form under the purpose `PERSONAL_SIGN_DIGEST`. It never needs `RAW_32_BYTE_DIGEST`. Before a witness leaves, the Worker recovers the signer and compares it with the pinned custodian.

The key service checks the purpose against the caller's binding. It does not see the record, so it cannot check that the digest is an observation. A dedicated purpose that takes the observation body, checks its type and observer, and hashes it itself would close that gap. That is a key-service change and is not built here.

## Settings

| Name | Kind | Meaning |
| --- | --- | --- |
| `OBSERVER` | variable, JSON | The observer's pins: `{ "observerId", "custodian", "akcs": { "tenant", "keyId", "baseUrl"? } }`. `observerId` is the account on Commons as `eip155:3431798:<lowercase address>`. `custodian` is the lowercase address of the key-service key. |
| `OBSERVER_ENROLMENT` | variable, JSON | The enrolment table: an array of rows, one per issuer. |
| `OBSERVER_ISSUER_<NAME>` | variable, JSON, optional | One more row. One setting holds at most 5 KB, about two rows, so each further issuer has its own. |
| `AKCS_TOKEN_<TENANT>` | secret | The caller token for the tenant named in `OBSERVER`, bound to `PERSONAL_SIGN_DIGEST` on the one key. |
| each row's `chain.rpcSecret` | secret | A read-only token for that row's RPC, sent as a bearer token. Omit the field for an open gateway. |
| `WITNESSES` | Durable Object | One object per issuer. It keeps the last reading and its witness. |
| each row's `chain.finality.binding` | service binding | The town chain's finality service, when it runs in the same account. It exposes `verifiedHead()`. |
| `AKCS` | service binding, optional | A private route to the key service. Unbound, the key service is reached at `akcs.baseUrl`. |

All variables hold public references. No private key is ever a variable or a secret of this Worker.

### The enrolment row

```json
{
  "issuer": "eip155:<chainId>:<lowercase issuer address>",
  "home": "https://<the issuer's Home host>",
  "revisionKey": { "keyId": "<revision key id>", "publicKeyJwk": { "kty": "EC", "crv": "P-256", "x": "…", "y": "…" } },
  "facets": [
    { "suite": "es256-vc-jose", "document": { "facet": { }, "facetHash": "sha256:…", "signature": "0x…" }, "attestation": "0x…" },
    { "suite": "es256-sd-jwt", "document": { "facet": { }, "facetHash": "sha256:…", "signature": "0x…" }, "attestation": "0x…" }
  ],
  "chain": {
    "rpc": "https://<the issuer chain's RPC>",
    "rpcSecret": "<NAME_OF_THE_SECRET>",
    "finality": { "binding": "<BINDING_NAME>" },
    "epoch": "<the finality service's deployment epoch>",
    "genesisHash": "0x…",
    "resolver": "0x…",
    "predicate": "0x…",
    "attestationRegistry": "0x…"
  }
}
```

`finality` is either `{ "binding": "<NAME>" }` or `{ "url": "https://<host>/v1/head" }`, never both. Each `document` is the issuer's signed `IssuerKeyFacetV1` exactly as the estate published it (the `facets` entries of its `ap.estate-issuer.v1` document, without `akcsKeyId`). `resolver` and `predicate` are the estate's status profile: the same pair the issuer passes to `statusCommitmentCall`.

The table is refused whole if one row is malformed, if an issuer appears twice, if an issuer is on the observer's chain, or if the three keys of a row are not three different keys.

### What the operator pins

- The issuer account and its chain id, taken from the estate's publication manifest.
- The Home origin. It is never taken from a request or from a document the origin serves.
- The revision key. It is on no chain, so the pin is its only source.
- The two signed facet documents and their attestation UIDs. Their liveness is read from the chain on every reading. A rotated facet key needs a new row.
- The chain's RPC origin, genesis hash and finality deployment epoch.
- The resolver, the publication predicate and the attestation registry of that chain.
- The observer account, its custodian address and the key-service key.

The estate pins the other direction: its publication manifest names the observer account.

## The observer's account on AP Commons

The estate's vault requires the observer to be a contract account on a chain other than the issuer's. The account is an `AgentAccount` from the pinned Commons factory (`profile.factory` in [the Commons profile](../federated-email/src/commons-qbft.ts)) with one custodian: a secp256k1 key held by the federation's key service.

The operator's ceremony tools create it, as they created the station agents on Commons. Those tools are outside this repository. What this Worker needs from the ceremony:

1. A key in the federation's key-service tenant, and one caller for this Worker bound to the single purpose `PERSONAL_SIGN_DIGEST` on that key. See [the tenant runbook](../../docs/runbooks/kms-tenant-for-an-estate.md). [`scripts/akcs-key-address.mts`](../../scripts/akcs-key-address.mts) reads the key's address through that caller.
2. An account deployed from the Commons factory with that address as its only custodian. The account needs no name, no profile and no funds: it sends no transaction. The shape to check afterwards is the one [the trust reader](../federated-email/src/issuer-trust.ts) requires of a station agent (`accountMatches`): made by the factory, one custodian, no passkey.
3. The account and the custodian address in `OBSERVER`, and the account id given to each estate for its publication manifest.

Rotating the custodian changes the account's custody epoch but not its address. Update `custodian` and the caller binding together.

## Checks

From the repository root, with the pinned dependencies installed:

```sh
pnpm --filter @ap-federation/observer typecheck
pnpm --filter @ap-federation/observer test
(cd apps/observer && node ../../scripts/wrangler-deploy.mjs --env split --dry-run)
```

The dry run bundles the Worker and uploads nothing. [The manifest](wrangler.toml) declares the public hostname `observer.agenticprimitives.foundation` for the split environment.

Read-only checks against a deployment:

```sh
# The observer account holds contract code on Commons.
cast code <observer address> --rpc-url <Commons RPC>
# The custodian is the key-service key.
cast call <observer address> "isCustodian(address)(bool)" <custodian address> --rpc-url <Commons RPC>
# The issuer's commitment, as the observer will read it.
cast call <resolver> "getBytes32Property(address,bytes32)(bytes32)" <issuer address> <predicate> --rpc-url <issuer chain RPC>
# The town's finality service answers a recent head.
curl -s https://<finality host>/v1/head
```

A witness can be checked without the Worker: compute the JCS SHA-256 of its seven-member body and call `isValidSignature(bytes32,bytes)` on the observer account with that digest and the `signature`. The answer is `0x1626ba7e`.

## Limits

- The Worker's log lines contain the issuer, the sequence and an outcome word. Keep request and response body tracing off.
- An idle issuer chain cannot be observed. A proved head expires 300 seconds after its block time, and the observer sends no transaction to make a block.
- After a failed read, the same question is refused for 20 seconds. At most two different questions about one issuer are read at once. The HTTP surface is unauthenticated. The per-issuer budget bounds what junk can cost, but a caller who spends the whole budget can delay the next scheduled reading by up to a minute.
- The witness's times come from the Worker's clock. The estate's vault refuses a witness dated after its own clock, so the vault host's clock must not run behind.
