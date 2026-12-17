import { schema, type Database } from '@exdomainvault/database';
import {
  EXPECTED_PORT_MAX_MONTHS,
  PERIMETER_MAX_PREFIX_V4,
  SEVERITIES,
  type CreateExpectedPortRequest,
  type CreatePerimeterGroupRequest,
  type CreatePerimeterTargetRequest,
  type PerimeterGroup,
  type PerimeterPort,
  type PerimeterSweep,
  type PerimeterTarget,
  type PerimeterTargetDetail,
  type Severity,
  type UpdatePerimeterTargetRequest,
} from '@exdomainvault/shared';
import {
  canonicalCidr,
  canonicalIp,
  cidrContains,
  cidrsOverlap,
  parseCidr,
  parseIp,
  prohibitedReason,
} from '@exdomainvault/shared/net';
import { and, asc, count, desc, eq, gt, inArray, isNull, ne, sql } from 'drizzle-orm';
import { firstRow, rowsOf } from '../lib/db.ts';
import { ApiError } from '../lib/errors.ts';
import { writeAudit } from './audit.ts';
import { isUniqueViolation, type Actor } from './domains.ts';
import { stopActivePerimeterJobs } from './perimeter-scans.ts';
import { baseJobQuery, targetCounts, toJobDto } from './scans.ts';

const {
  approvedNetworks,
  findings,
  findingStatusHistory,
  perimeterExpectedPorts,
  perimeterGroups,
  perimeterTargets,
  scanJobs,
} = schema;

/** Advisory-lock key serialising perimeter target creation/enabling (overlap check). */
export const PERIMETER_TARGET_LOCK_KEY = 0x45_44_56_50; // "EDVP"

const SUPERSEDED_RULES = ['EXP-001', 'EXP-002'];

const notFound = () => new ApiError(404, 'not_found', 'The requested resource was not found.');
const invalid = (path: string, message: string) =>
  new ApiError(400, 'validation_failed', 'The request is invalid.', [{ path, message }]);
const iso = (d: Date | null) => (d ? d.toISOString() : null);
const asTx = (tx: unknown) => tx as Database;

// --- Addresses and coverage -----------------------------------------------------------------------

/**
 * Canonical form of a requested perimeter target: public unicast only; IPv4 at most a /24 (prefix
 * >= 24), IPv6 exactly one address (/128).
 */
export function validatePerimeterCidr(input: string): string {
  const parsed = parseCidr(input.trim());
  if (!parsed) {
    throw invalid('cidr', 'Enter an IPv4 range in CIDR notation, or a single address.');
  }
  const reason = prohibitedReason(parsed);
  if (reason) throw invalid('cidr', `The target includes non-public address space (${reason}).`);
  const canonical = canonicalCidr(input.trim()) as string;
  const slash = input.indexOf('/');
  const addr = slash === -1 ? null : parseIp(input.trim().slice(0, input.trim().indexOf('/')));
  if (addr && addr.value !== parsed.network) {
    throw invalid(
      'cidr',
      `The address has host bits set; did you mean ${canonical}? Enter the network address.`,
    );
  }
  if (parsed.version === 4 && parsed.prefix < PERIMETER_MAX_PREFIX_V4) {
    throw invalid('cidr', `IPv4 targets may be at most a /${PERIMETER_MAX_PREFIX_V4}.`);
  }
  if (parsed.version === 6 && parsed.prefix !== 128) {
    throw invalid('cidr', 'IPv6 targets must be a single address (/128).');
  }
  return canonical;
}

const addressCount = (cidr: string) => {
  const p = parseCidr(cidr);
  return p && p.version === 4 ? 2 ** (32 - p.prefix) : 1;
};

type NetworkRow = { id: string; cidr: string; expiresAt: Date };

/** Whether the network contains the entire target (its network address and a prefix no longer). */
function networkCovers(network: string, target: string): boolean {
  const n = parseCidr(network);
  const t = parseCidr(target);
  if (!n || !t || n.version !== t.version || n.prefix > t.prefix) return false;
  return cidrContains(network, target.split('/')[0] as string);
}

function bestCover(networks: NetworkRow[], cidr: string): NetworkRow | null {
  let best: NetworkRow | null = null;
  let bestPrefix = -1;
  for (const n of networks) {
    if (!networkCovers(n.cidr, cidr)) continue;
    const prefix = parseCidr(n.cidr)?.prefix ?? -1;
    if (prefix > bestPrefix) {
      best = n;
      bestPrefix = prefix;
    }
  }
  return best;
}

async function activeNetworkRows(db: Database, now: Date): Promise<NetworkRow[]> {
  return db
    .select({
      id: approvedNetworks.id,
      cidr: approvedNetworks.cidr,
      expiresAt: approvedNetworks.expiresAt,
    })
    .from(approvedNetworks)
    .where(and(isNull(approvedNetworks.revokedAt), gt(approvedNetworks.expiresAt, now)));
}

/** The active (not revoked, not expired) approved network that contains the whole target. */
export async function coveringNetwork(
  db: Database,
  cidr: string,
  now: Date,
): Promise<NetworkRow | null> {
  return bestCover(await activeNetworkRows(db, now), canonicalCidr(cidr) ?? cidr);
}

// --- Groups ---------------------------------------------------------------------------------------

type GroupRow = typeof perimeterGroups.$inferSelect;

const groupDto = (g: GroupRow, targetCount: number): PerimeterGroup => ({
  id: g.id,
  name: g.name,
  description: g.description,
  targetCount,
  createdAt: g.createdAt.toISOString(),
});

export async function listGroups(db: Database): Promise<PerimeterGroup[]> {
  const rows = await db
    .select({ g: perimeterGroups, n: count(perimeterTargets.id) })
    .from(perimeterGroups)
    .leftJoin(perimeterTargets, eq(perimeterTargets.groupId, perimeterGroups.id))
    .groupBy(perimeterGroups.id)
    .orderBy(asc(perimeterGroups.name));
  return rows.map((r) => groupDto(r.g, r.n));
}

async function getGroup(db: Database, id: string): Promise<PerimeterGroup> {
  const [g] = await db.select().from(perimeterGroups).where(eq(perimeterGroups.id, id));
  if (!g) throw notFound();
  const [n] = await db
    .select({ n: count() })
    .from(perimeterTargets)
    .where(eq(perimeterTargets.groupId, id));
  return groupDto(g, n?.n ?? 0);
}

const nameTaken = () =>
  new ApiError(409, 'conflict', 'A perimeter group with this name already exists.');

export async function createGroup(
  db: Database,
  input: CreatePerimeterGroupRequest,
  actor: Actor,
  now: Date,
): Promise<PerimeterGroup> {
  try {
    const id = await db.transaction(async (tx) => {
      const row = firstRow(
        await tx
          .insert(perimeterGroups)
          .values({
            name: input.name,
            description: input.description ?? null,
            createdBy: actor.userId,
            createdAt: now,
            updatedAt: now,
          })
          .returning(),
      );
      await writeAudit(asTx(tx), {
        actorType: 'user',
        actorUserId: actor.userId,
        action: 'perimeter.group_created',
        resourceType: 'perimeter_group',
        resourceId: row.id,
        requestId: actor.requestId,
        metadata: { name: input.name },
      });
      return row.id;
    });
    return await getGroup(db, id);
  } catch (err) {
    if (isUniqueViolation(err)) throw nameTaken();
    throw err;
  }
}

export async function updateGroup(
  db: Database,
  id: string,
  input: { name?: string; description?: string },
  actor: Actor,
  now: Date,
): Promise<PerimeterGroup> {
  try {
    await db.transaction(async (tx) => {
      const [existing] = await tx
        .select()
        .from(perimeterGroups)
        .where(eq(perimeterGroups.id, id))
        .for('update');
      if (!existing) throw notFound();
      await tx
        .update(perimeterGroups)
        .set({
          ...(input.name !== undefined ? { name: input.name } : {}),
          ...(input.description !== undefined ? { description: input.description } : {}),
          updatedAt: now,
        })
        .where(eq(perimeterGroups.id, id));
      await writeAudit(asTx(tx), {
        actorType: 'user',
        actorUserId: actor.userId,
        action: 'perimeter.group_updated',
        resourceType: 'perimeter_group',
        resourceId: id,
        requestId: actor.requestId,
        metadata: { name: input.name ?? existing.name, changed: Object.keys(input) },
      });
    });
  } catch (err) {
    if (isUniqueViolation(err)) throw nameTaken();
    throw err;
  }
  return getGroup(db, id);
}

export async function deleteGroup(db: Database, id: string, actor: Actor): Promise<void> {
  await db.transaction(async (tx) => {
    const [existing] = await tx
      .select()
      .from(perimeterGroups)
      .where(eq(perimeterGroups.id, id))
      .for('update');
    if (!existing) throw notFound();
    const [n] = await tx
      .select({ n: count() })
      .from(perimeterTargets)
      .where(eq(perimeterTargets.groupId, id));
    if ((n?.n ?? 0) > 0) {
      throw new ApiError(
        409,
        'conflict',
        'The group still has targets; move or remove them first.',
      );
    }
    await tx.delete(perimeterGroups).where(eq(perimeterGroups.id, id));
    await writeAudit(asTx(tx), {
      actorType: 'user',
      actorUserId: actor.userId,
      action: 'perimeter.group_deleted',
      resourceType: 'perimeter_group',
      resourceId: id,
      requestId: actor.requestId,
      metadata: { name: existing.name },
    });
  });
}

// --- Port helpers ---------------------------------------------------------------------------------

/** The `portComponent` form used by rules: `203.0.113.10:443`, `[2001:db8::1]:22`. */
export function portComponentOf(ip: string, port: number): string {
  const addr = canonicalIp(ip) ?? ip;
  return addr.includes(':') ? `[${addr}]:${port}` : `${addr}:${port}`;
}

function ipOfComponent(component: string): string | null {
  const m = /^\[(.+)\]:\d+$/.exec(component) ?? /^([^:]+):\d+$/.exec(component);
  return m ? (m[1] as string) : null;
}

const todayUtc = (now: Date) => now.toISOString().slice(0, 10);

/** Component keys of the target's expected ports whose review date has not lapsed. */
export async function activeExpectedPorts(
  db: Database,
  targetId: string,
  now: Date,
): Promise<string[]> {
  const rows = await rowsOf<{ ip: string; port: number }>(
    db,
    sql`select host(ip_address) as ip, port from perimeter_expected_ports
        where target_id = ${targetId} and revoked_at is null
          and (review_by is null or review_by >= ${todayUtc(now)}::date)`,
  );
  return rows.map((r) => portComponentOf(r.ip, r.port)).sort();
}

// --- Supersession ---------------------------------------------------------------------------------

/**
 * Resolves active domain-scoped EXP-001/EXP-002 findings on addresses inside `cidr`: the perimeter
 * target now monitors them, so the domain findings would otherwise stay open forever (domain jobs
 * skip port checks for perimeter addresses). Returns the number resolved.
 */
export async function supersedeDomainPortFindings(
  tx: Database,
  cidr: string,
  targetId: string,
  actor: Actor | null,
  now: Date,
): Promise<number> {
  const candidates = await tx
    .select({ id: findings.id, status: findings.status, component: findings.component })
    .from(findings)
    .where(
      and(
        sql`${findings.domainId} is not null`,
        inArray(findings.ruleId, SUPERSEDED_RULES),
        ne(findings.status, 'resolved'),
      ),
    );
  const hit = candidates.filter((f) => {
    const ip = ipOfComponent(f.component);
    return ip !== null && cidrContains(cidr, ip);
  });
  if (hit.length === 0) return 0;
  await tx
    .update(findings)
    .set({ status: 'resolved', resolvedAt: now, updatedAt: now })
    .where(
      inArray(
        findings.id,
        hit.map((f) => f.id),
      ),
    );
  await tx.insert(findingStatusHistory).values(
    hit.map((f) => ({
      findingId: f.id,
      fromStatus: f.status,
      toStatus: 'resolved' as const,
      changedBy: actor?.userId ?? null,
      reason: 'superseded_by_perimeter',
      note: `Now monitored by perimeter target ${targetId}`,
      createdAt: now,
    })),
  );
  await writeAudit(tx, {
    actorType: actor ? 'user' : 'system',
    actorUserId: actor?.userId,
    action: 'finding.superseded',
    resourceType: 'perimeter_target',
    resourceId: targetId,
    requestId: actor?.requestId,
    metadata: { count: hit.length, cidr, findingIds: hit.map((f) => f.id) },
  });
  return hit.length;
}

// --- Targets --------------------------------------------------------------------------------------

type TargetRow = typeof perimeterTargets.$inferSelect;

interface TargetStats {
  lastQuickScanAt: Date | null;
  lastFullSweepAt: Date | null;
  openPorts: number;
  unexpectedOpenPorts: number;
  highestSeverity: Severity | null;
}

const targetDto = (
  r: { t: TargetRow; groupName: string },
  coverage: NetworkRow | null,
  s: TargetStats,
): PerimeterTarget => ({
  id: r.t.id,
  groupId: r.t.groupId,
  groupName: r.groupName,
  cidr: canonicalCidr(r.t.cidr) ?? r.t.cidr,
  label: r.t.label,
  criticality: r.t.criticality,
  enabled: r.t.enabled,
  coverage: coverage
    ? {
        networkId: coverage.id,
        cidr: canonicalCidr(coverage.cidr) ?? coverage.cidr,
        expiresAt: coverage.expiresAt.toISOString(),
      }
    : null,
  addressCount: addressCount(r.t.cidr),
  lastQuickScanAt: iso(s.lastQuickScanAt),
  lastFullSweepAt: iso(s.lastFullSweepAt),
  openPorts: s.openPorts,
  unexpectedOpenPorts: s.unexpectedOpenPorts,
  highestSeverity: s.highestSeverity,
  createdAt: r.t.createdAt.toISOString(),
});

interface OpenPortRow {
  ip: string;
  port: number;
  service: string | null;
  product: string | null;
  version: string | null;
  first_seen: Date | string;
  last_seen: Date | string;
}

/** Latest successfully observed open ports for a target (one row per address and port). */
async function openPortRows(db: Database, targetId: string): Promise<OpenPortRow[]> {
  return rowsOf<OpenPortRow>(
    db,
    sql`select ip, port, service, product, version, first_seen, last_seen from (
          select distinct on (o.ip_address, o.port)
                 host(o.ip_address) as ip, o.port, o.state, o.service,
                 o.evidence->>'product' as product, o.evidence->>'version' as version,
                 o.observed_at as last_seen,
                 min(case when o.state = 'open' then o.observed_at end)
                   over (partition by o.ip_address, o.port) as first_seen
          from port_observations o
          join scan_jobs j on j.id = o.scan_job_id
          where j.perimeter_target_id = ${targetId}
            and o.result_status = 'success' and o.protocol = 'tcp'
          order by o.ip_address, o.port, o.observed_at desc
        ) latest where state = 'open' order by ip, port`,
  );
}

async function lastSucceeded(
  db: Database,
  targetId: string,
  profile: string,
): Promise<Date | null> {
  const [row] = await db
    .select({ at: sql<Date | null>`max(${scanJobs.completedAt})` })
    .from(scanJobs)
    .where(
      and(
        eq(scanJobs.perimeterTargetId, targetId),
        eq(scanJobs.profile, profile),
        eq(scanJobs.status, 'succeeded'),
      ),
    );
  return row?.at ? new Date(row.at) : null;
}

const maxSeverity = (items: Severity[]): Severity | null =>
  items.reduce<Severity | null>(
    (best, s) => (best === null || SEVERITIES.indexOf(s) > SEVERITIES.indexOf(best) ? s : best),
    null,
  );

async function activeFindings(db: Database, targetId: string) {
  return db
    .select({
      id: findings.id,
      ruleId: findings.ruleId,
      component: findings.component,
      severity: findings.severity,
    })
    .from(findings)
    .where(and(eq(findings.perimeterTargetId, targetId), ne(findings.status, 'resolved')));
}

async function statsFor(db: Database, targetId: string, now: Date): Promise<TargetStats> {
  const [quick, full, ports, expected, found] = await Promise.all([
    lastSucceeded(db, targetId, 'perimeter_quick'),
    lastSucceeded(db, targetId, 'perimeter_full'),
    openPortRows(db, targetId),
    activeExpectedPorts(db, targetId, now),
    activeFindings(db, targetId),
  ]);
  const expectedSet = new Set(expected);
  return {
    lastQuickScanAt: quick,
    lastFullSweepAt: full,
    openPorts: ports.length,
    unexpectedOpenPorts: ports.filter((p) => !expectedSet.has(portComponentOf(p.ip, p.port)))
      .length,
    highestSeverity: maxSeverity(found.map((f) => f.severity)),
  };
}

const targetSelect = () => ({ t: perimeterTargets, groupName: perimeterGroups.name }) as const;

export async function listTargets(db: Database, now: Date): Promise<PerimeterTarget[]> {
  const [rows, networks] = await Promise.all([
    db
      .select(targetSelect())
      .from(perimeterTargets)
      .innerJoin(perimeterGroups, eq(perimeterGroups.id, perimeterTargets.groupId))
      .orderBy(asc(perimeterGroups.name), asc(perimeterTargets.label), asc(perimeterTargets.id)),
    activeNetworkRows(db, now),
  ]);
  return Promise.all(
    rows.map(async (r) =>
      targetDto(
        r,
        bestCover(networks, canonicalCidr(r.t.cidr) ?? r.t.cidr),
        await statsFor(db, r.t.id, now),
      ),
    ),
  );
}

async function loadTarget(db: Database, id: string) {
  const [row] = await db
    .select(targetSelect())
    .from(perimeterTargets)
    .innerJoin(perimeterGroups, eq(perimeterGroups.id, perimeterTargets.groupId))
    .where(eq(perimeterTargets.id, id));
  if (!row) throw notFound();
  return row;
}

export async function getTargetDetail(
  db: Database,
  id: string,
  now: Date,
): Promise<PerimeterTargetDetail> {
  const row = await loadTarget(db, id);
  const cidr = canonicalCidr(row.t.cidr) ?? row.t.cidr;
  const [cover, stats, openRows, expectedRows, found, sweepRows, jobRows] = await Promise.all([
    coveringNetwork(db, cidr, now),
    statsFor(db, id, now),
    openPortRows(db, id),
    db
      .select()
      .from(perimeterExpectedPorts)
      .where(
        and(eq(perimeterExpectedPorts.targetId, id), isNull(perimeterExpectedPorts.revokedAt)),
      ),
    activeFindings(db, id),
    rowsOf<{
      ip: string;
      observed_at: Date | string;
      open: number;
      closed: number;
      filtered: number;
      syn: boolean;
    }>(
      db,
      sql`select distinct on (s.ip_address) host(s.ip_address) as ip, s.observed_at,
                 s.open, s.closed, s.filtered, s.syn_proxy_suspected as syn
          from port_sweep_observations s
          join scan_jobs j on j.id = s.scan_job_id
          where j.perimeter_target_id = ${id}
          order by s.ip_address, s.observed_at desc`,
    ),
    baseJobQuery(db)
      .where(eq(scanJobs.perimeterTargetId, id))
      .orderBy(desc(scanJobs.createdAt), desc(scanJobs.id))
      .limit(10),
  ]);

  const today = todayUtc(now);
  const expectedByComponent = new Map(
    expectedRows
      .filter((e) => e.reviewBy === null || e.reviewBy >= today)
      .map((e) => [portComponentOf(e.ipAddress, e.port), e] as const),
  );
  const ports: PerimeterPort[] = openRows.map((p) => {
    const component = portComponentOf(p.ip, p.port);
    const e = expectedByComponent.get(component);
    return {
      ip: p.ip,
      port: p.port,
      protocol: 'tcp',
      service: p.service,
      product: p.product,
      version: p.version,
      firstSeenAt: new Date(p.first_seen).toISOString(),
      lastSeenAt: new Date(p.last_seen).toISOString(),
      expected: e ? { id: e.id, note: e.note ?? '', reviewBy: e.reviewBy ?? '' } : null,
      findingIds: found.filter((f) => f.component === component).map((f) => f.id),
    };
  });
  const sweeps: PerimeterSweep[] = sweepRows.map((s) => ({
    ip: s.ip,
    observedAt: new Date(s.observed_at).toISOString(),
    open: s.open,
    closed: s.closed,
    filtered: s.filtered,
    synProxySuspected: s.syn,
  }));
  const counts = await targetCounts(
    db,
    jobRows.map((r) => r.job.id),
  );
  return {
    target: targetDto(row, cover, stats),
    ports,
    sweeps,
    recentScans: jobRows.map((r) => toJobDto(r, counts.get(r.job.id))),
  };
}

async function assertNoOverlap(tx: Database, cidr: string, exceptId?: string) {
  const rows = await tx
    .select({ id: perimeterTargets.id, cidr: perimeterTargets.cidr })
    .from(perimeterTargets)
    .where(
      and(
        isNull(perimeterTargets.disabledAt),
        exceptId ? ne(perimeterTargets.id, exceptId) : undefined,
      ),
    );
  const clash = rows.find((r) => cidrsOverlap(canonicalCidr(r.cidr) ?? r.cidr, cidr));
  if (clash) {
    throw new ApiError(
      409,
      'conflict',
      `The target overlaps the existing target ${canonicalCidr(clash.cidr) ?? clash.cidr}.`,
    );
  }
}

async function assertCovered(tx: Database, cidr: string, now: Date): Promise<NetworkRow> {
  const cover = await coveringNetwork(tx, cidr, now);
  if (!cover) {
    throw new ApiError(
      409,
      'not_covered',
      'The target is not inside an active approved network. Approve a covering network first.',
    );
  }
  return cover;
}

async function assertGroup(tx: Database, groupId: string) {
  const [g] = await tx
    .select({ id: perimeterGroups.id })
    .from(perimeterGroups)
    .where(eq(perimeterGroups.id, groupId));
  if (!g) throw invalid('groupId', 'The group does not exist.');
}

export async function createTarget(
  db: Database,
  input: CreatePerimeterTargetRequest,
  actor: Actor,
  now: Date,
): Promise<PerimeterTarget> {
  const cidr = validatePerimeterCidr(input.cidr);
  let id: string;
  try {
    id = await db.transaction(async (tx) => {
      const t = asTx(tx);
      await tx.execute(sql`SELECT pg_advisory_xact_lock(${PERIMETER_TARGET_LOCK_KEY})`);
      await assertGroup(t, input.groupId);
      const cover = await assertCovered(t, cidr, now);
      await assertNoOverlap(t, cidr);
      const row = firstRow(
        await tx
          .insert(perimeterTargets)
          .values({
            groupId: input.groupId,
            cidr,
            label: input.label,
            criticality: input.criticality,
            createdBy: actor.userId,
            createdAt: now,
            updatedAt: now,
          })
          .returning(),
      );
      await writeAudit(t, {
        actorType: 'user',
        actorUserId: actor.userId,
        action: 'perimeter.target_created',
        resourceType: 'perimeter_target',
        resourceId: row.id,
        requestId: actor.requestId,
        metadata: {
          cidr,
          label: input.label,
          groupId: input.groupId,
          criticality: input.criticality,
          networkId: cover.id,
        },
      });
      await supersedeDomainPortFindings(t, cidr, row.id, actor, now);
      return row.id;
    });
  } catch (err) {
    if (isUniqueViolation(err)) {
      throw new ApiError(409, 'conflict', 'This target is already monitored.');
    }
    throw err;
  }
  return await loadTargetDto(db, id, now);
}

async function loadTargetDto(db: Database, id: string, now: Date): Promise<PerimeterTarget> {
  const row = await loadTarget(db, id);
  const cidr = canonicalCidr(row.t.cidr) ?? row.t.cidr;
  return targetDto(row, await coveringNetwork(db, cidr, now), await statsFor(db, id, now));
}

export async function updateTarget(
  db: Database,
  id: string,
  input: UpdatePerimeterTargetRequest,
  actor: Actor,
  now: Date,
): Promise<PerimeterTarget> {
  try {
    await db.transaction(async (tx) => {
      const t = asTx(tx);
      await tx.execute(sql`SELECT pg_advisory_xact_lock(${PERIMETER_TARGET_LOCK_KEY})`);
      const [existing] = await tx
        .select()
        .from(perimeterTargets)
        .where(eq(perimeterTargets.id, id))
        .for('update');
      if (!existing) throw notFound();
      const cidr = canonicalCidr(existing.cidr) ?? existing.cidr;
      if (input.groupId !== undefined) await assertGroup(t, input.groupId);

      const enabling = input.enabled === true && !existing.enabled;
      const disabling = input.enabled === false && existing.enabled;
      if (enabling) {
        await assertCovered(t, cidr, now);
        await assertNoOverlap(t, cidr, id);
      }
      await tx
        .update(perimeterTargets)
        .set({
          ...(input.label !== undefined ? { label: input.label } : {}),
          ...(input.criticality !== undefined ? { criticality: input.criticality } : {}),
          ...(input.groupId !== undefined ? { groupId: input.groupId } : {}),
          ...(enabling ? { enabled: true, disabledAt: null } : {}),
          ...(disabling ? { enabled: false, disabledAt: now } : {}),
          updatedAt: now,
        })
        .where(eq(perimeterTargets.id, id));
      await writeAudit(t, {
        actorType: 'user',
        actorUserId: actor.userId,
        action: disabling ? 'perimeter.target_disabled' : 'perimeter.target_updated',
        resourceType: 'perimeter_target',
        resourceId: id,
        requestId: actor.requestId,
        metadata: { cidr, changed: Object.keys(input), enabling },
      });
      if (enabling) await supersedeDomainPortFindings(t, cidr, id, actor, now);
      if (disabling) await stopActivePerimeterJobs(t, id, 'target_disabled', actor, now);
    });
  } catch (err) {
    if (isUniqueViolation(err)) {
      throw new ApiError(409, 'conflict', 'This target is already monitored.');
    }
    throw err;
  }
  return await loadTargetDto(db, id, now);
}

// --- Expected ports -------------------------------------------------------------------------------

export interface ExpectedPortDto {
  id: string;
  targetId: string;
  ip: string;
  port: number;
  note: string;
  reviewBy: string;
}

function reviewDeadline(reviewBy: string, now: Date): Date {
  const deadline = new Date(`${reviewBy}T23:59:59.999Z`);
  const max = new Date(now);
  max.setUTCMonth(max.getUTCMonth() + EXPECTED_PORT_MAX_MONTHS);
  if (Number.isNaN(deadline.getTime()) || deadline <= now) {
    throw invalid('reviewBy', 'The review date must be in the future.');
  }
  if (deadline > max) {
    throw invalid('reviewBy', `The review date must be within ${EXPECTED_PORT_MAX_MONTHS} months.`);
  }
  return deadline;
}

export async function addExpectedPort(
  db: Database,
  targetId: string,
  input: CreateExpectedPortRequest,
  actor: Actor,
  now: Date,
): Promise<ExpectedPortDto> {
  reviewDeadline(input.reviewBy, now);
  const ip = canonicalIp(input.ip);
  if (!ip) throw invalid('ip', 'Enter a valid IP address.');
  try {
    return await db.transaction(async (tx) => {
      const [target] = await tx
        .select()
        .from(perimeterTargets)
        .where(eq(perimeterTargets.id, targetId))
        .for('update');
      if (!target) throw notFound();
      if (!cidrContains(canonicalCidr(target.cidr) ?? target.cidr, ip)) {
        throw invalid('ip', 'The address is not inside this target.');
      }
      const row = firstRow(
        await tx
          .insert(perimeterExpectedPorts)
          .values({
            targetId,
            ipAddress: ip,
            port: input.port,
            note: input.note,
            reviewBy: input.reviewBy,
            createdBy: actor.userId,
            createdAt: now,
          })
          .returning(),
      );
      await writeAudit(asTx(tx), {
        actorType: 'user',
        actorUserId: actor.userId,
        action: 'perimeter.expected_port_added',
        resourceType: 'perimeter_expected_port',
        resourceId: row.id,
        requestId: actor.requestId,
        metadata: { targetId, ip, port: input.port, note: input.note, reviewBy: input.reviewBy },
      });
      return {
        id: row.id,
        targetId,
        ip,
        port: input.port,
        note: input.note,
        reviewBy: input.reviewBy,
      };
    });
  } catch (err) {
    if (isUniqueViolation(err)) {
      throw new ApiError(409, 'conflict', 'This port is already marked as expected.');
    }
    throw err;
  }
}

export async function revokeExpectedPort(
  db: Database,
  id: string,
  reason: string,
  actor: Actor,
  now: Date,
): Promise<void> {
  await db.transaction(async (tx) => {
    const [row] = await tx
      .select()
      .from(perimeterExpectedPorts)
      .where(eq(perimeterExpectedPorts.id, id))
      .for('update');
    if (!row) throw notFound();
    if (row.revokedAt !== null) {
      throw new ApiError(409, 'conflict', 'This expected port has already been revoked.');
    }
    await tx
      .update(perimeterExpectedPorts)
      .set({ revokedAt: now, revokedBy: actor.userId, revokeReason: reason })
      .where(eq(perimeterExpectedPorts.id, id));
    await writeAudit(asTx(tx), {
      actorType: 'user',
      actorUserId: actor.userId,
      action: 'perimeter.expected_port_revoked',
      resourceType: 'perimeter_expected_port',
      resourceId: id,
      requestId: actor.requestId,
      metadata: { targetId: row.targetId, port: row.port, reason },
    });
  });
}
