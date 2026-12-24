# Spec 463 · The email credential is one transaction

Status: proposed 2026-12-24. Supersedes the multi-step delivery of spec 462 B2. Keeps its security model.

## 1. Why

On 2026-12-24 one Email Verified credential took 70 to 110 seconds from code entry to a saved credential, crossed ten Workers, three VM services and two VMs, used dozens of 30 second tokens, and needed a second click in most runs. Stage tracing and an independent review found that none of this is required by the security model. The cost comes from asking one question many times and from doing publication work on the request path.

Target: **from code entry to "Saved in your vault" in under 4 seconds at the median and under 8 seconds at the 95th percentile, in one request, with no second click.** A failure at any step is resumable with the same code until the code expires.

## 2. What carries the security (unchanged)

1. **The federation key signs only under evidence bound to one exact digest**, inside custody. The broker rebuilds the credential from pins and the reservation and mints evidence for that digest only.
2. **A code is burned once**, before any await.
3. **A holder proof binds one intent** with a nonce, under the holder's custody and her mailbox delegation.
4. **Trust is read from a block that consensus proved final**, with signed status no older than 60 seconds.
5. **The Home verifies independently** before it saves: issuer key, signature, status, binding to the holder.

Every change below names which of these it relies on. Nothing here widens who may sign, for whom, or for how long.

## 3. Target design

### 3.1 One signed trust record per block (replaces per-call resolution)

- The status host signs **one record per finalized Commons block**: `{type, checkpoint{height,hash,stateRoot,timestamp,epoch}, grants[{authority,statusRef,grantDigest,index,state}], freshUntil}` with `freshUntil = checkpoint.timestamp + 90`. One signature covers both grants. No caller nonce: the record is bound to the block.
- The host produces it when its verified head advances and serves the latest one. A read is a file read, not a signing operation.
- `TrustRecords`, a Durable Object in the trust Worker, pulls the record once per block by alarm, verifies it in full (pins, final block, root account at that block, signature) and stores `{record, signature, leafDigest, path, until}`. Storage is a cache of public signed evidence: a wipe is a rebuild.
- `resolveProtectedRole` returns the stored decision **with the record and signature attached**. It never reads the chain or the status host on a request.
- The issuer reads it **once per transaction** and pins it in the reservation. The vault and the broker verify the carried record's signature and `freshUntil` against the pinned root custodian. They do not call trust again.
- Preserved: property 4. A revocation is seen within one block plus the pull interval, at most 90 seconds. Strengthened: the broker verifies the root's signature itself instead of accepting a relayed decision shape.
- No record, an expired record or a failed verification is `indeterminate`. There is no second mechanism (ADR-0013).

### 3.2 Status lists change only when a status changes

- The three lists are re-signed only when a bit changes (suspend, revoke, restore) or when their validity is within a quarter of its end. List validity becomes 24 hours.
- A separate small **revision** `{sequence, listDigests, issuedAt, expiresAt}` is signed every 60 seconds by a scheduled job on the private publisher and pushed to `PublishedSet`. Its validity is 5 minutes. Readers require a current revision that names the digests of the lists they hold.
- A new enrollment allocates a slot whose bit is already 0 in the published lists. **Enrollment does not publish and no reader waits on it.** The vault's status read no longer requires the published inventory to equal its own; it requires a current revision and the credential's slot index to be below the published list length.
- Preserved: property 5. Revocation latency equals the revision cadence, 60 seconds, as before. Lists are full length from creation; the vault refuses to allocate past it.
- A reader never starts a publication. If no current revision is held the answer is `unavailable`.

### 3.3 One issuance transaction

- `POST /issue-email` replaces `/confirm`, `/continue-email`, `/receipt` and `/offer`. Input: one holder proof whose signed intent is `email.verify-and-deliver` for this challenge, and the code. Output: `{receipt, credential}`.
- Steps inside the issuer, in order: redeem proof → burn code → read the trust record once → reserve (idempotent on `operationId`) → one broker command signs credential and receipt in parallel → enroll (idempotent) → return both.
- The reservation is the state machine and the record: `reserved → signed → enrolled → delivered`. Signed artifacts are written to the issuer vault **before** the response, sealed as today.
- **Resume**: `POST /issue-email` with the same proof intent and no code returns the artifacts of an existing reservation for that holder and challenge, or continues from its state. It never burns a second code and never creates a second credential.
- The Home verifies, saves the credential and the connection in one vault write, and answers. `ConfirmationRun`, the renewal loop and `continue-email` are deleted.
- Preserved: properties 1, 2, 3. One credential per code: id, slots and content are fixed by the reservation.

### 3.4 Custody: resumable ledger, one command, one token

- The broker ledger maps `issue:<reservationDigest>` to the **message digest it signed** instead of a consumed flag. A repeat for the same key signs again only if the rebuilt digest is byte-equal and the reservation's observation window is open. Any other digest under that key is refused and logged.
- One broker command, `issue-email`, rebuilds both documents, mints both evidences and requests both signatures in parallel.
- A workload token is reused until 10 seconds before its expiry. It is a role bearer (issuer, audience, subject, times); per-operation authority is the digest-bound evidence, which stays per signature.
- All token verifiers check `nbf` and `exp` with one fixed skew of 2 seconds and drop `iat <= now`.
- Preserved: property 1. The tunnel VM's exposure is unchanged: it already holds the exchange bearer.

### 3.5 Holder: two proofs per credential

- One proof for send, one for issue. The runtime mints a consent handle for every holder call. The raw-session path to `/proof` is removed, because the holder's mailbox object can never authorize it.
- The 30 second proof life and the 5 minute code life are unchanged. The separate 5 minute connect window is removed: connection is part of the one transaction.

### 3.6 Chain profile

- `firstExcludedHeight` is replaced by an approved validator-set epoch that does not expire by height. Until that lands the limit is raised, by its own reviewed change, before block 30,000 (about 2027-01-10).

## 4. Latency budget

| Step | Budget |
|---|---|
| Holder proof (custody check, delegation verify, sign) | 1.0 s |
| Proof redeem, code burn, trust record read, reserve | 0.3 s |
| Broker command: two evidences and two signatures in parallel | 1.2 s |
| Enroll and seal | 0.3 s |
| Home verify and one vault write | 0.7 s |
| **Total** | **3.5 s** |

Every step logs a fixed stage word and milliseconds. No address, code, proof or body is logged.

## 5. What is deleted

`/confirm`, `/continue-email`, `/receipt`, `/offer` for email; `ConfirmationRun` and proof renewal; per-call trust resolution in the vault and bridge; caller nonces on status reads; publication at enrollment and on read; the keep-warm polling in `TrustDecisions`; the consumed-flag ledger for issuance.

## 6. Waves

Each wave ends with the scripted end-to-end test (ten fresh test persons, one code each, no retry) and its gate.

| Wave | Content | Gate |
|---|---|---|
| W1 | §3.2 lists on change, revision on schedule, enrollment off the publication path. §3.4 token rule in every verifier. §3.6 limit raised. | 10 of 10 saved. No reader-started publication in the logs. |
| W2 | §3.3 one transaction with resumable record, §3.4 resumable ledger and one broker command, §3.5 two proofs. Home and issuer release together. | 10 of 10 saved in one request. Median under 8 s. A killed request resumes with the same code. |
| W3 | §3.1 per-block trust record carried as evidence; vault and broker verify it. `TrustDecisions` polling removed. | Median under 4 s, 95th percentile under 8 s. Revocation of the issuer grant refuses issuance within 90 s. |

## 7. Negative tests (each wave keeps all of them)

A second code for the same challenge is refused. A replayed proof is refused. A different digest under a used ledger key is refused. A trust record with a bad signature, a non-final block or past `freshUntil` is `indeterminate`. A revoked slot reads revoked within 60 seconds. An enrollment past the list length is refused. A token outside `nbf`/`exp` plus skew is refused.

## 8. Reference: smart-agent patterns

smart-agent has no federation issuer or status-list publisher. The pattern ported is its idempotent operation record keyed by operation id with write-ahead of the signed artifact. The per-block signed record and the list/revision split have no analog there and are new here.

## 9. Not in this spec

Other credential types, the naming flow, BBS or predicate suites, moving custody off the pilot VMs, and an attested channel between the two VMs (the review's alternative to token reuse) are separate work.
