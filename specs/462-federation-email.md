# Spec 462 B2 · Independent mailbox challenges

The federation email service accepts a holder request through its authenticated door. Home can request a connection. Only the independent email service can observe a successful challenge. A local link or successful login supplies no portable evidence.

This component handles short-lived challenges. The service supplies five dependencies.

1. Authenticate fresh holder proofs and resolve the current immutable connection request in the private vault. Check the holder binding, signed operation, challenge, approved estate origin, Connect audience, mailbox version and request expiry. Use a separate, unlinkable request and pairwise holder reference for each audience. Check withdrawal again on resume.
2. Derive opaque rate limit buckets under the service's private policy, including destination, holder and source. Never trust a caller-supplied bucket or store a public email hash. Put every bucket for the service in the same transaction domain.
3. Deliver only the fixed verification template to the mailbox referenced by that authorized private record. Do not expose an arbitrary mail, HTML, sender or recipient API. Never put a code or private record into logs, URLs or the agent conversation.
4. Keep challenge digests, attempt counters and short retry state in temporary transactional SQLite storage. Expire them on a schedule and on access. Fail closed on loss. The authoritative verification act and signed receipt belong to the issuer vault. Archive no mailbox, guess, challenge digest or signing key in that public evidence.
5. Under an independently checked service wire, atomically record the observation and outbox in the vault once per operation ID. Issue a short-lived Connect receipt via external purpose-scoped custody and offer the EmailVerified predicate to the holder independently. Return only private delivery references. Recheck the live issuer mandate before any write. A retry resumes the same operation after an ambiguous response. A consumer validates holder, audience, purpose, nonce, time and one-use consumption before linking.

The door never accepts an estate's assertion that a code succeeded. It gives a uniform response to send requests. One successful attempt consumes the challenge. A separate authenticated resume cannot create fresh evidence. After a timeout that exceeds the retry window, consult the issuer vault for the prior delivery. Do not issue twice. A verification establishes mailbox access at the time observed. It confers no recovery, spending, execution or login authority.

No public route or provider is enabled by this change. Provision the service agent with an authenticated door, vault, capability playbook, harness, accredited issuer grant and key bindings before enabling live traffic. This does not change estate sign-in or badge-free test sponsorship.
