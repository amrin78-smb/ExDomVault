import { schema, type Database } from '@exdomainvault/database';
import { type PerimeterScanMode, type PerimeterScopeSnapshot } from '@exdomainvault/shared';
import {
  canonicalCidr,
  canonicalIp,
  formatIp,
  isProhibitedAddress,
  parseCidr,
} from '@exdomainvault/shared/net';
import { and, asc, eq, gt, inArray, isNotNull, isNull, max, or } from 'drizzle-orm';
import { firstRow } from '../lib/db.ts';
import { ApiError } from '../lib/errors.ts';
import { errorFields, type Logger } from '../lib/logger.ts';
import { writeAudit } from './audit.ts';
import { isUniqueViolation, type Actor } from './domains.ts';
import { activeNetworkCidrs } from './networks.ts';
import { coveringNetwork } from './perimeter.ts';
import { getProfile, type ScanPolicy } from './scans.ts';

const { perimeterTargets, portSweepObservations, scanJobs, scanJobTargets } = schema;

/** User-requested perimeter scans: behind domain scans (100) and alongside passive monitoring. */
export const PERIMETER_MANUAL_PRIORITY = 200;
/** Scheduled perimeter scans: behind scheduled active domain scans (220), ahead of discovery (250). */
export const PERIMETER_SCHEDULE_PRIORITY = 230;
/** Perimeter targets scheduled per cron run. */
export const PERIMETER_SCHEDULE_BATCH = 30;
/** A target gets at most one quick job, and one full-sweep share, within this window. */
const PERIMETER_INTERVAL_HOURS = 23;
/**
 * Controller Ruling 19: an address whose latest successful sweep is older than this (or that was
 * never swept, once the target is this old) missed its weekday share and is carried forward.
 */
const PERIMETER_CARRY_FORWARD_DAYS = 8;

const PROFILE_OF: Record<PerimeterScanMode, string> = {
  quick: 'perimeter_quick',
  full: 'perimeter_full',
};

/**
 * Every address of a perimeter target, in order (a /24 gives 256, network and broadcast included;
 * a single address gives 1). Refuses anything wider than a target may be (IPv4 /24, IPv6 /128).
 */
export function perimeterAddresses(cidr: string): string[] {
  const c = parseCidr(cidr);
  if (!c || (c.version === 4 && c.prefix < 24) || (c.version === 6 && c.prefix !== 128)) {
    throw new Error(`Not a perimeter target range: ${cidr}`);
  }
  const size = c.version === 4 ? 2 ** (32 - c.prefix) : 1;
  return Array.from({ length: size }, (_, i) =>
    formatIp({ version: c.version, value: c.network + BigInt(i) }),
  );
}

/** FNV-1a (32-bit) over the UTF-8 bytes of `text`. */
export function fnv1a32(text: string): number {
  let hash = 0x811c9dc5;
  for (const byte of new TextEncoder().encode(text)) {
    hash ^= byte;
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash >>> 0;
}

/**
 * The UTC weekday (0 = Sunday) on which an address gets its weekly full sweep: a stable hash, so
 * each address of a range is swept exactly once per 7 days and a range's sweep is spread over the week.
 */
export function fullSweepWeekday(ip: string): number {
  return fnv1a32(canonicalIp(ip) ?? ip) % 7;
}

/**
 * Queues a perimeter scan of one target (POST /perimeter/targets/:id/scans, or the scheduler with
 * `actor` null). Fails closed: the kill switch, a disabled target, or a target no active approved
 * network covers right now is refused. One `scan_job_targets` row per address (hostname = ip);
 * `opts.addresses` narrows the job to some of the target's addresses (the weekly sweep share).
 * The one-active-job-per-(target, profile) index turns a concurrent duplicate into 409.
 */
export async function createPerimeterScan(
  db: Database,
  targetId: string,
  input: { mode: PerimeterScanMode; reason?: string | null },
  actor: Actor | null,
  now: Date,
  policy: ScanPolicy,
  opts: { addresses?: readonly string[]; trigger?: 'manual' | 'schedule' } = {},
): Promise<string> {
  if (!policy.activeScanningEnabled) {
    throw new ApiError(
      409,
      'conflict',
      'Active scanning is disabled on this server. Perimeter scans are not available.',
    );
  }
  const profile = await getProfile(db, PROFILE_OF[input.mode], { includePerimeter: true });
  if (!profile.config.active) {
    throw new ApiError(409, 'conflict', 'The perimeter scan profile is misconfigured.');
  }
  const trigger = opts.trigger ?? (actor ? 'manual' : 'schedule');
  try {
    return await db.transaction(async (tx) => {
      const t = tx as unknown as Database;
      const [target] = await tx
        .select()
        .from(perimeterTargets)
        .where(eq(perimeterTargets.id, targetId))
        .for('update');
      if (!target) throw new ApiError(404, 'not_found', 'The requested resource was not found.');
      if (!target.enabled) {
        throw new ApiError(409, 'conflict', 'The target is disabled; enable it to scan it.');
      }
      const cidr = canonicalCidr(target.cidr) ?? target.cidr;
      const cover = await coveringNetwork(t, cidr, now);
      if (!cover) {
        throw new ApiError(
          409,
          'not_covered',
          'The target is not inside an active approved network, so it cannot be scanned.',
        );
      }
      const all = perimeterAddresses(cidr);
      const wanted = opts.addresses
        ? new Set(opts.addresses.map((a) => canonicalIp(a) ?? a))
        : null;
      // Defensive: targets are validated public at creation; never queue a prohibited address.
      const addresses = all.filter(
        (a) => (wanted === null || wanted.has(a)) && !isProhibitedAddress(a),
      );
      if (addresses.length === 0) {
        throw new ApiError(409, 'conflict', 'There are no addresses to scan for this target.');
      }
      const networks = await activeNetworkCidrs(t, now);
      const snapshot: PerimeterScopeSnapshot = {
        version: 1,
        kind: 'perimeter',
        createdAt: now.toISOString(),
        requestedBy: actor?.userId ?? null,
        trigger,
        perimeter: { targetId: target.id, groupId: target.groupId, cidr, label: target.label },
        profile: { key: profile.key, version: profile.version, config: profile.config },
        addresses,
        approvedNetworks: networks,
      };
      const job = firstRow(
        await tx
          .insert(scanJobs)
          .values({
            jobType: 'perimeter',
            profile: profile.key,
            domainId: null,
            perimeterTargetId: target.id,
            requestedBy: actor?.userId ?? null,
            priority:
              trigger === 'schedule' ? PERIMETER_SCHEDULE_PRIORITY : PERIMETER_MANUAL_PRIORITY,
            reason:
              input.reason ?? (trigger === 'schedule' ? `Scheduled ${profile.key} scan` : null),
            scopeSnapshot: snapshot,
            createdAt: now,
            scheduledAt: now,
          })
          .returning({ id: scanJobs.id }),
      );
      await tx.insert(scanJobTargets).values(
        addresses.map((ip) => ({
          scanJobId: job.id,
          assetId: null,
          targetHostname: ip,
          targetIp: ip,
        })),
      );
      await writeAudit(t, {
        actorType: actor ? 'user' : 'system',
        actorUserId: actor?.userId,
        action: 'scan.requested',
        resourceType: 'scan_job',
        resourceId: job.id,
        requestId: actor?.requestId,
        metadata: {
          perimeterTargetId: target.id,
          cidr,
          jobType: 'perimeter',
          profile: profile.key,
          mode: input.mode,
          trigger,
          addresses: addresses.length,
          networkId: cover.id,
          reason: input.reason ?? null,
        },
      });
      return job.id;
    });
  } catch (err) {
    if (isUniqueViolation(err)) {
      throw new ApiError(
        409,
        'conflict',
        `A ${profile.name} scan is already queued or running for this target.`,
      );
    }
    throw err;
  }
}

/**
 * Cron step `perimeter_jobs_scheduled`. For each enabled target an active approved network covers:
 * a quick job unless one was created in the last 23 hours, and the full-sweep share of today's UTC
 * weekday (addresses whose `fullSweepWeekday` is today) unless a full job was created in the last
 * 23 hours. Every address therefore gets one full sweep per 7 days. A share that is skipped (a
 * full job still active or created in the window) is logged, and carried forward: the scheduled
 * full job also includes every address whose latest successful sweep is older than 8 days (or that
 * was never swept, once the target is older than 8 days). Nothing runs with the kill switch off. At most `PERIMETER_SCHEDULE_BATCH` targets per run; each job is created (and
 * re-checked under the target lock) by `createPerimeterScan`, so a duplicate becomes a skip.
 */
export async function schedulePerimeterScans(
  db: Database,
  now: Date,
  policy: ScanPolicy,
  logger?: Logger,
): Promise<number> {
  if (!policy.activeScanningEnabled) return 0;
  const targets = await db
    .select({
      id: perimeterTargets.id,
      cidr: perimeterTargets.cidr,
      createdAt: perimeterTargets.createdAt,
    })
    .from(perimeterTargets)
    .where(eq(perimeterTargets.enabled, true))
    .orderBy(asc(perimeterTargets.createdAt), asc(perimeterTargets.id));
  if (targets.length === 0) return 0;

  const since = new Date(now.getTime() - PERIMETER_INTERVAL_HOURS * 3600 * 1000);
  const recent = await db
    .select({ targetId: scanJobs.perimeterTargetId, profile: scanJobs.profile })
    .from(scanJobs)
    .where(
      and(
        isNotNull(scanJobs.perimeterTargetId),
        inArray(scanJobs.profile, Object.values(PROFILE_OF)),
        or(
          inArray(scanJobs.status, ['queued', 'claimed', 'running']),
          gt(scanJobs.createdAt, since),
        ),
      ),
    );
  const busy = new Set(recent.map((r) => `${r.targetId}:${r.profile}`));
  const weekday = now.getUTCDay();

  type Work = { targetId: string; mode: PerimeterScanMode; addresses?: string[] };
  const work: Work[] = [];
  let considered = 0;
  for (const target of targets) {
    if (considered >= PERIMETER_SCHEDULE_BATCH) break;
    const cidr = canonicalCidr(target.cidr) ?? target.cidr;
    const items: Work[] = [];
    if (!busy.has(`${target.id}:${PROFILE_OF.quick}`))
      items.push({ targetId: target.id, mode: 'quick' });
    const all = perimeterAddresses(cidr);
    const share = all.filter((ip) => fullSweepWeekday(ip) === weekday);
    const fullBusy = busy.has(`${target.id}:${PROFILE_OF.full}`);
    if (fullBusy && share.length > 0) {
      logger?.info('perimeter_full_share_skipped', {
        targetId: target.id,
        weekday,
        addresses: share.length,
        reason: 'full_job_active_or_recent',
      });
    }
    // Coverage is re-checked under the target lock; this pre-check keeps uncovered targets out of the batch.
    if (items.length === 0 && fullBusy) continue;
    if (!(await coveringNetwork(db, cidr, now))) continue;
    if (!fullBusy) {
      const today = new Set(share);
      // Overdue addresses outside today's share, oldest first; capped to one weekday share per job
      // (Ruling 21) so healthy shares are not delayed and a never-completing address is not
      // re-queued back to back.
      const overdue = (await overdueAddresses(db, target, all, now)).filter((ip) => !today.has(ip));
      const cap = Math.max(1, Math.ceil(all.length / 7));
      const carried = new Set(overdue.slice(0, cap));
      const addresses = all.filter((ip) => today.has(ip) || carried.has(ip));
      if (overdue.length > 0) {
        logger?.info('perimeter_full_share_carried_forward', {
          targetId: target.id,
          addresses: carried.size,
          carried: carried.size,
          deferred: overdue.length - carried.size,
          cap,
        });
      }
      if (addresses.length > 0) items.push({ targetId: target.id, mode: 'full', addresses });
    }
    if (items.length === 0) continue;
    considered += 1;
    work.push(...items);
  }

  let created = 0;
  for (const w of work) {
    try {
      await createPerimeterScan(db, w.targetId, { mode: w.mode }, null, now, policy, {
        trigger: 'schedule',
        ...(w.addresses ? { addresses: w.addresses } : {}),
      });
      created += 1;
    } catch (err) {
      if (err instanceof ApiError && (err.status === 409 || err.status === 404)) {
        logger?.info('perimeter_scan_skipped', {
          targetId: w.targetId,
          mode: w.mode,
          code: err.code,
        });
      } else {
        // Isolated: one target's failure never stops the rest.
        logger?.error('perimeter_scan_schedule_failed', {
          targetId: w.targetId,
          mode: w.mode,
          ...errorFields(err),
        });
      }
    }
  }
  return created;
}

/**
 * Addresses of a target that missed their weekly sweep (Ruling 19, 21), oldest first: the latest
 * sweep ATTEMPT (`port_sweep` with result `success` or `partial`) is older than
 * {@link PERIMETER_CARRY_FORWARD_DAYS} days, or there is none and the target itself is older than
 * that. Never-swept addresses come first, then the oldest attempt; ties keep address order.
 * (Addresses in an active full job never get here: an active full job makes the target's full
 * share busy.)
 */
async function overdueAddresses(
  db: Database,
  target: { id: string; createdAt: Date },
  all: readonly string[],
  now: Date,
): Promise<string[]> {
  const cutoff = new Date(now.getTime() - PERIMETER_CARRY_FORWARD_DAYS * 86_400_000);
  const sw = portSweepObservations;
  const rows = await db
    .select({ ip: sw.ipAddress, last: max(sw.observedAt) })
    .from(sw)
    .innerJoin(scanJobs, eq(scanJobs.id, sw.scanJobId))
    .where(
      and(
        eq(scanJobs.perimeterTargetId, target.id),
        inArray(sw.resultStatus, ['success', 'partial']),
      ),
    )
    .groupBy(sw.ipAddress);
  const last = new Map(rows.map((r) => [canonicalIp(r.ip) ?? r.ip, r.last]));
  const targetOld = target.createdAt < cutoff;
  const out: { ip: string; at: number }[] = [];
  for (const ip of all) {
    const seen = last.get(ip);
    if (seen ? seen < cutoff : targetOld) out.push({ ip, at: seen ? seen.getTime() : -1 });
  }
  // Array.prototype.sort is stable, so equal ages keep address order.
  return out.sort((a, b) => a.at - b.at).map((o) => o.ip);
}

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
