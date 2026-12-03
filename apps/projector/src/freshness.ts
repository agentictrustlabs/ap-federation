// WHEN A ROW IS GOING TO STOP BEING PROVABLE — said before it happens, for every row a verifier reads.
//
// A verifier accepts a presentation only while the row's anchor is younger than its window (the doors' 24h
// `MAX_AGE_SECONDS`). On 2026-12-03 an ISSUER's row (`imbnet-membership-issuer`, a file-ledger issuer the scheduled job
// does not touch) aged past that window and the door refused with CREDENTIAL_STATUS_NOT_LIVE; the estates' rows beside it
// were fine, and `/status` listed only estates, so nothing said anything until a gate was refused. This is the judgement
// `/health` and `gate:freshness` both make, pure so a test can say it.
export type Refresher = 'the scheduled projector' | 'an operator (file ledger — nothing schedules it)' | 'an operator (no vault credentials or anchoring wire on this deployment)';

export interface RowAge { kind: 'estate' | 'issuer'; id: string; anchoredAt: number | null; sequence: number; refreshedBy: Refresher }
export interface RowJudgement extends RowAge { ageSeconds: number | null; staleInSeconds: number | null; healthy: boolean; why: string }

/** Healthy = anchored, and more than `marginSeconds` left before a verifier with `windowSeconds` refuses it. Never anchored is unhealthy. */
export function judgeFreshness(rows: RowAge[], o: { now: number; windowSeconds: number; marginSeconds: number }): RowJudgement[] {
  return rows.map((r) => {
    if (r.anchoredAt === null) return { ...r, ageSeconds: null, staleInSeconds: null, healthy: false, why: `${r.kind} ${r.id} has never been anchored` };
    const ageSeconds = o.now - r.anchoredAt;
    const staleInSeconds = o.windowSeconds - ageSeconds;
    const healthy = staleInSeconds > o.marginSeconds;
    return { ...r, ageSeconds, staleInSeconds, healthy, why: healthy ? 'fresh' : `${r.kind} ${r.id}: anchored ${(ageSeconds / 3600).toFixed(1)}h ago, ${staleInSeconds > 0 ? `${(staleInSeconds / 3600).toFixed(1)}h before a verifier refuses it` : 'a verifier already refuses it'}; refreshed by ${r.refreshedBy}` };
  });
}
