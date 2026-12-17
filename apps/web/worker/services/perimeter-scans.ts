import { schema, type Database } from '@exdomainvault/database';
import { and, eq, inArray, isNull, or } from 'drizzle-orm';
import { writeAudit } from './audit.ts';
import type { Actor } from './domains.ts';

const { scanJobs, scanJobTargets } = schema;

/**
 * Stops unfinished jobs of one perimeter target (target disabled, approval withdrawn). Must run in
 * the same transaction as the change. Queued jobs are cancelled at once (their unfinished targets
 * skipped); claimed/running jobs are flagged so the worker stops at its next heartbeat. Returns the
 * number of jobs affected.
 */
export async function stopActivePerimeterJobs(
  tx: Database,
  targetId: string,
  reason: string,
  actor: Actor | null,
  now: Date,
): Promise<number> {
  const forTarget = eq(scanJobs.perimeterTargetId, targetId);
  const cancelled = await tx
    .update(scanJobs)
    .set({ status: 'cancelled', completedAt: now, cancelRequestedAt: now, errorCode: reason })
    .where(and(forTarget, eq(scanJobs.status, 'queued')))
    .returning({ id: scanJobs.id, profile: scanJobs.profile });
  if (cancelled.length > 0) {
    await tx
      .update(scanJobTargets)
      .set({ status: 'skipped', errorCode: reason, completedAt: now })
      .where(
        and(
          inArray(
            scanJobTargets.scanJobId,
            cancelled.map((j) => j.id),
          ),
          or(eq(scanJobTargets.status, 'pending'), eq(scanJobTargets.status, 'running')),
        ),
      );
  }
  const flagged = await tx
    .update(scanJobs)
    .set({ cancelRequestedAt: now })
    .where(
      and(
        forTarget,
        inArray(scanJobs.status, ['claimed', 'running']),
        isNull(scanJobs.cancelRequestedAt),
      ),
    )
    .returning({ id: scanJobs.id, profile: scanJobs.profile });
  const audit = (action: string, j: { id: string; profile: string }) =>
    writeAudit(tx, {
      actorType: actor ? 'user' : 'system',
      actorUserId: actor?.userId,
      action,
      resourceType: 'scan_job',
      resourceId: j.id,
      requestId: actor?.requestId,
      metadata: { reason, profile: j.profile, perimeterTargetId: targetId },
    });
  for (const j of cancelled) await audit('scan.cancelled', j);
  for (const j of flagged) await audit('scan.cancel_requested', j);
  return cancelled.length + flagged.length;
}
