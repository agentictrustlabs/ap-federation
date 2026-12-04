# Before real users: settings relaxed for testing

There are no operational users yet (2026-10-16), so some settings are set for fast test cycles rather than for
production. Each row says what it is now, what it should be, and where to change it. Tighten every row, redeploy, and
re-run the named gate before the first real person relies on a door.

| # | Setting | Now (testing) | Before real users | Where | Re-run |
|---|---|---|---|---|---|
| 1 | Nullifier window at the impact-agent door (one visit per device key per audience per window) | 300 s (must exceed one gate run, whose reuse twin knocks minutes after the first) | 3600 s or longer, the door's real "one visit" rule | `federation.yaml` → `doors[impact-agent].credentialProofs.nullifier.windowSeconds`; then `pnpm door:deploy` | `gate:predicate`, `gate:member-payment` |
| 2 | Holder caller tokens for the key service, one per tenant (`ap-federation-holder` in faithnet, `ap-federation-holder-imb` in imb) | 90-day EdDSA tokens from the pilot issuer, in `.secrets/predicate-visitor.env` as `AKCS_HOLDER_TOKEN` and `AKCS_HOLDER_TOKEN_IMB` | A short-lived token from a workload identity, minted per run | faithkms `[auth]`; `akcs dev mint-token` is a pilot tool | `gate:predicate` |
| 3 | Bound-evidence issuer | The ceremony's own ES256 key (`PREDICATE_EVIDENCE_ES256_KEY`), pinned in the key service's `[authority_evidence]` JWKS | The Home runtime's own attestation key, held as a runtime secret, its JWKS pinned in place of the ceremony's | `/etc/akcs/evidence/jwks.json` on the CVM; ap-home runtime | `gate:predicate` |
| 4 | Member-payment ticket and predicate windows | 900 s each | Review against how long a real member takes to pay; shorter is safer | `doors[impact-agent].membershipPayments` | `gate:member-payment` |
| 5 | Receipt full-record window | 30 days | Set from the organization's dispute window, then leave | `doors[].receipts.fullRecordDays` and `RECEIPT_FULL_RECORD_DAYS` | `gate:predicate` |
| 6 | Membership issuer | imbnet's registry agent stands in for a visitor from ANOTHER estate (alice, faithnet); the organization's own agent issues to its own members on hopechain (`imbnet-org`, spec 444, LIVE 2026-10-16) | Cross-estate membership (spec 444 §2.2 option c); then retire the stand-in from the trust set | `credentials.issuers`, `credentialProofs.issuers` | `gate:predicate` |
| 7 | Bearer (v1) authority presentations at a door (`ACCEPT_BEARER_V1`, Ring 0 spec 445 §3.8) | **Not set on any door** (the default: a pre-445 `merkle-membership-v1` presentation is refused). It exists only as a changeover allowance: set to exactly `"true"` on one door env while a presenting estate has not yet re-anchored a v2 projection; such an admission is graded bearer on the receipt (`FOREIGN_ESTATE_BEARER_GRADE`) and forwards no standing header. If it is ever set, record here which door and since when | Unset on every door, once every presenting estate has re-anchored (`pnpm projector project`); `GET /health` → `presentations.acceptsBearerV1: false` | `apps/door/wrangler.toml` → `[env.<door>.vars] ACCEPT_BEARER_V1`; then `pnpm door:deploy` | `gate:door`, `gate:twin` |
| 8 | Issuer status left unchecked at a door (`credentialProofs.status: none` → the verifier's `acceptUncheckedStatus`, Ring 0 spec 445 DATA-18) | **Not used by any door**: the one door with a credential policy states `status: required`, and the verifier reads the issuer's live-credential row on neutral ground. An openac proof hides the credential's own expiry, so the status row is the only liveness a door gets; `status: none` is the door declaring that it checks none. A policy that states neither is refused (`status_check_unstated`) | Keep `required` on every door. If a door is ever set to `none` for a test, it goes on this list by name and comes off before real users | `federation.yaml` → `doors[].credentialProofs.status`; `apps/door/verifier/server.mjs` | `gate:predicate` |
| 9 | RFC 9421 at the federation doors (strict profile, every route but the public ones; 2026-12-04) | **Enforced on both doors** — no report-only setting exists. What is loose for testing: an EOA-class account (no custody epoch: a pairwise visitor, a gate's test agent) may bind a client key for up to **24 h** and its only revocation is expiry; the gates' client keys are ephemeral WebCrypto keys made per run; a Smart Agent's binding is accepted only where the door knows the chain's profile resolver (faithchain today — hopenet declares none, so a Smart Agent there is refused) | An EOA-class binding cap of 1 h or less, once a person's agent re-binds per session; a visitor's client key from the key service's P-256 kind (zkID Z6) rather than local material; `towns[].profileResolver` for every chain whose Smart Agents knock | `apps/door/src/client-key.ts` `EOA_MAX_BINDING_SECONDS`; `federation.yaml` `towns[].profileResolver`; then `pnpm door:deploy` | `gate:signature`, `gate:predicate`, `gate:door` |

Also relaxed in the tree, and not on the table above (audit P10-federation-13, 2026-12-02): every estate-level identity (each
`.estate` agent, projection signers, every issuer — `imbnet-org` included: its register row names the demo persona maya as
custodian — the membership treasuries, `faithnet-pap.svc`, the Ligonier door agent) is custodied by a demo persona on these
development estates (accepted); `PAP_CLIENT_KEY_P256` is a raw P-256 scalar
in a Worker secret and in `.secrets/pap-faithnet-client-key.env` (move it to the key service's P-256 kind); `pap-twin` runs with
`A2A_ALLOW_LOCAL_DEVICE_KEY=true`; the door session wire lives 90 days and the PAP door's Account Token 30 days without rotation;
all three ap-federation key-service caller identities hold `RAW_32_BYTE_DIGEST` (`projector-faithnet` and
`pap-door-ligonier` in the faithnet tenant, `projector-imb` in the imb tenant); the stand-in issuer's row signer and facet signer are the same
registry agent that anchors the estate; one `OPS_TOKEN` serves both estates' projector submissions; the verifier's base-image
digest and its lockfile (committed 2026-12-02) were taken from this machine's Docker and npm caches, and its verifying-key digests
from the cached keys the deployed verifier was built with — none is yet checked against its publisher (Docker Official Images,
the npm registry's provenance, the OpenAC release).

Not on this list because they are not test relaxations: the asserted nullifier grade, the linkable status proof, and
network privacy. Those are real limits, recorded in `docs/architecture/decisions-and-findings.md` and the essay.
