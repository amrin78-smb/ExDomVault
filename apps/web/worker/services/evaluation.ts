import { schema, type Database } from '@exdomainvault/database';
import {
  DEFAULT_ADMINISTRATIVE_SERVICES,
  RULES,
  evaluate,
  extractSoftware,
  type DnsRecordSetObservation,
  type EvaluationInput,
  type EvaluationResult,
  type FindingUpsert,
  type ObservationSet,
  type Rule,
} from '@exdomainvault/rules';
import {
  DNS_RECORD_TYPES,
  isPerimeterSnapshot,
  scopeSnapshotSchema,
  type DnsRecordType,
} from '@exdomainvault/shared';
import { canonicalIp } from '@exdomainvault/shared/net';
import {
  and,
  asc,
  desc,
  eq,
  gt,
  gte,
  inArray,
  isNull,
  lt,
  ne,
  notInArray,
  or,
  sql,
  type SQL,
} from 'drizzle-orm';
import { errorFields, type Logger } from '../lib/logger.ts';
import { lookalikeContext, loadLookalikeObservations } from './lookalikes.ts';
import { activeExpectedPorts } from './perimeter.ts';
import { domainAuthorisedForActive, type ScanJobRow } from './scans.ts';
import { refreshDueDates } from './sla.ts';
import { loadSoftwareIntel, upsertSoftwareInventory } from './software.ts';

const {
  advisories,
  assets,
  discoveryObservations,
  dnsObservations,
  domains,
  findingStatusHistory,
  findings,
  httpObservations,
  perimeterTargets,
  portObservations,
  portSweepObservations,
  registrationObservations,
  scanJobs,
  scanJobTargets,
  tlsObservations,
} = schema;

/**
 * Rules evaluation (design §8, Milestone 7). Turns one SUCCEEDED job's observations into findings:
 *
 *  - only `succeeded` jobs are evaluated, each exactly once (`rules_evaluated_at` is claimed
 *    atomically in the same transaction that persists the result, so a failure rolls the claim back
 *    and the job is retried by maintenance);
 *  - a domain's jobs are evaluated in completion order: a job waits ("deferred") while an earlier
 *    succeeded job of the same domain is still unevaluated, and evaluations of one domain are
 *    serialised by an advisory lock;
 *  - upserts create, refresh or reopen (recurrence) the finding with that fingerprint; resolutions
 *    resolve an active finding only when the rule checked the component with successful evidence
 *    (the pure evaluator guarantees this). Failed/cancelled jobs never resolve anything.
 */

export type EvaluationStatus = 'evaluated' | 'not_eligible' | 'deferred' | 'skipped';

export interface EvaluationSummary {
  status: EvaluationStatus;
  jobId: string;
  created: number;
  refreshed: number;
  reopened: number;
  resolved: number;
  skippedRules: number;
  ruleErrors: number;
  /** Software inventory rows upserted from this job's sightings. */
  software: number;
}

/** Per-kind cap on observations loaded for one evaluation (current and previous each). */
const MAX_OBSERVATIONS_PER_KIND = 5000;

class Deferred extends Error {}

const summary = (jobId: string, status: EvaluationStatus): EvaluationSummary => ({
  status,
  jobId,
  created: 0,
  refreshed: 0,
  reopened: 0,
  resolved: 0,
  skippedRules: 0,
  ruleErrors: 0,
  software: 0,
});

/**
 * Evaluates one job. Safe to call repeatedly and concurrently: only the first call for a succeeded
 * job does anything (`not_eligible` otherwise).
 */
export async function evaluateJob(
  db: Database,
  jobId: string,
  now: Date,
  rules: readonly Rule[] = RULES,
  logger?: Logger,
): Promise<EvaluationSummary> {
  try {
    const result = await db.transaction(async (tx) =>
      evaluateInTx(tx as unknown as Database, jobId, now, rules, logger),
    );
    if (result.status === 'evaluated') {
      logger?.info('rules_evaluated', { ...result });
    }
    return result;
  } catch (err) {
    if (err instanceof Deferred) return summary(jobId, 'deferred');
    throw err;
  }
}

async function evaluateInTx(
  tx: Database,
  jobId: string,
  now: Date,
  rules: readonly Rule[],
  logger: Logger | undefined,
): Promise<EvaluationSummary> {
  const [job] = await tx
    .update(scanJobs)
    .set({ rulesEvaluatedAt: now })
    .where(
      and(
        eq(scanJobs.id, jobId),
        eq(scanJobs.status, 'succeeded'),
        isNull(scanJobs.rulesEvaluatedAt),
      ),
    )
    .returning();
  if (!job) return summary(jobId, 'not_eligible');
  if (job.perimeterTargetId) {
    return evaluatePerimeterInTx(tx, job, job.perimeterTargetId, now, rules, logger);
  }
  const domainId = job.domainId;
  if (!domainId) return summary(jobId, 'skipped'); // domain deleted: nothing to attach findings to

  // One evaluation per domain at a time (fingerprint upserts must not race).
  await tx.execute(sql`select pg_advisory_xact_lock(hashtext(${`findings:${domainId}`}))`);

  // Evidence time: first/last seen, resolved_at and system history entries use the job's completion
  // time (not the evaluation time), so a backlog evaluated in one run keeps its true order.
  const seenAt = job.completedAt ?? now;
  const [earlierPending] = await tx
    .select({ id: scanJobs.id })
    .from(scanJobs)
    .where(
      and(
        eq(scanJobs.domainId, domainId),
        eq(scanJobs.status, 'succeeded'),
        isNull(scanJobs.rulesEvaluatedAt),
        ne(scanJobs.id, job.id),
        earlierThan(job, seenAt),
      ),
    )
    .limit(1);
  if (earlierPending) throw new Deferred(); // rolls back the claim; maintenance goes oldest first

  const [domain] = await tx.select().from(domains).where(eq(domains.id, domainId));
  if (!domain) return summary(jobId, 'skipped');
  const snapshot = scopeSnapshotSchema.safeParse(job.scopeSnapshot);
  if (!snapshot.success) {
    logger?.warn('rules_evaluation_skipped', { jobId, reason: 'invalid_snapshot' });
    return summary(jobId, 'skipped');
  }
  if (isPerimeterSnapshot(snapshot.data)) {
    // Cannot happen (perimeter jobs carry `perimeter_target_id`); never interpret it as a domain's.
    logger?.warn('rules_evaluation_skipped', { jobId, reason: 'perimeter_snapshot' });
    return summary(jobId, 'skipped');
  }

  const domainAssets = await tx
    .select({
      id: assets.id,
      hostname: assets.hostname,
      status: assets.verificationStatus,
      monitoringEnabled: assets.monitoringEnabled,
    })
    .from(assets)
    .where(eq(assets.domainId, domainId))
    .orderBy(asc(assets.hostname));

  const current = await currentObservations(tx, job.id);
  // Exposed software (Milestone 11): what hosts reported about themselves in this job, and the
  // feed intelligence for just those products (undefined if no feed ever synced: rules skip).
  const sightings = extractSoftware(current);
  const softwareIntel = await loadSoftwareIntel(
    tx,
    sightings.map((s) => s.product),
  );

  const input: EvaluationInput = {
    context: {
      now: seenAt.toISOString(),
      domain: {
        id: domain.id,
        fqdn: domain.fqdn,
        criticality: domain.criticality,
        verified: domainAuthorisedForActive(domain, seenAt),
      },
      scanJobId: job.id,
      checks: snapshot.data.profile.config.checks,
      assets: domainAssets.map((a) => ({
        hostname: a.hostname,
        assetId: a.id,
        status: a.status,
        monitoringEnabled: a.monitoringEnabled,
      })),
      administrativeServices: DEFAULT_ADMINISTRATIVE_SERVICES,
      ...(softwareIntel ? { softwareIntel } : {}),
      // Brand jobs (Milestone 15): candidate list + completeness for LOOK-001.
      ...(await lookalikeContext(tx, job.id, snapshot.data)),
    },
    current,
    previous: await previousObservations(tx, job, domainId, seenAt),
  };

  const result = evaluate(input, rules);
  for (const e of result.errors) {
    logger?.error('rule_failed', { jobId, ruleId: e.ruleId, error: e.message });
  }

  const out = summary(jobId, 'evaluated');
  out.skippedRules = result.skipped.length;
  out.ruleErrors = result.errors.length;

  const assetOf = new Map(domainAssets.map((a) => [a.hostname, a.id]));

  // Inventory follows the evidence, not the findings: updated for every evaluated job.
  out.software = await upsertSoftwareInventory(tx, {
    domainId,
    jobId: job.id,
    sightings,
    current,
    assetOf,
    seenAt,
    now,
  });
  Object.assign(
    out,
    await persistOutcome(tx, {
      subject: { domainId },
      jobId: job.id,
      result,
      rules,
      assetOf,
      seenAt,
      now,
    }),
  );
  return out;
}

/**
 * Perimeter jobs (approved IP ranges): same guarantees as domain jobs (completion order per target,
 * one evaluation per target at a time, failed jobs never evaluated). The rules see the target as
 * the "domain" (`fqdn` = its CIDR, verified: the approved network was checked at claim) and use the
 * IP as the finding hostname. No software inventory: inventory is per domain asset.
 */
async function evaluatePerimeterInTx(
  tx: Database,
  job: ScanJobRow,
  targetId: string,
  now: Date,
  rules: readonly Rule[],
  logger: Logger | undefined,
): Promise<EvaluationSummary> {
  const jobId = job.id;
  await tx.execute(
    sql`select pg_advisory_xact_lock(hashtext(${`findings:perimeter:${targetId}`}))`,
  );
  const seenAt = job.completedAt ?? now;
  const [earlierPending] = await tx
    .select({ id: scanJobs.id })
    .from(scanJobs)
    .where(
      and(
        eq(scanJobs.perimeterTargetId, targetId),
        eq(scanJobs.status, 'succeeded'),
        isNull(scanJobs.rulesEvaluatedAt),
        ne(scanJobs.id, job.id),
        earlierThan(job, seenAt),
      ),
    )
    .limit(1);
  if (earlierPending) throw new Deferred();

  const [target] = await tx
    .select()
    .from(perimeterTargets)
    .where(eq(perimeterTargets.id, targetId));
  if (!target) return summary(jobId, 'skipped');
  const snapshot = scopeSnapshotSchema.safeParse(job.scopeSnapshot);
  if (!snapshot.success || !isPerimeterSnapshot(snapshot.data)) {
    logger?.warn('rules_evaluation_skipped', { jobId, reason: 'invalid_snapshot' });
    return summary(jobId, 'skipped');
  }

  // Addresses this job actually scanned to completion (PERIM-002 resolves only for these).
  const scanned = await tx
    .select({ ip: scanJobTargets.targetIp })
    .from(scanJobTargets)
    .where(and(eq(scanJobTargets.scanJobId, job.id), eq(scanJobTargets.status, 'succeeded')))
    .orderBy(asc(scanJobTargets.targetIp));
  const addresses = scanned.map((r) => ipText(r.ip)).filter((ip) => ip !== '');

  const current = await currentObservations(tx, job.id);
  const sightings = extractSoftware(current);
  const softwareIntel = await loadSoftwareIntel(
    tx,
    sightings.map((s) => s.product),
  );

  const input: EvaluationInput = {
    context: {
      now: seenAt.toISOString(),
      domain: {
        id: target.id,
        fqdn: target.cidr,
        criticality: target.criticality,
        verified: true,
      },
      perimeter: {
        targetId: target.id,
        label: target.label,
        addresses,
        expectedPorts: await activeExpectedPorts(tx, target.id, seenAt),
      },
      scanJobId: job.id,
      checks: snapshot.data.profile.config.checks,
      assets: [],
      administrativeServices: DEFAULT_ADMINISTRATIVE_SERVICES,
      ...(softwareIntel ? { softwareIntel } : {}),
    },
    current,
    previous: await previousPerimeterObservations(tx, job, targetId, seenAt),
  };

  const result = evaluate(input, rules);
  for (const e of result.errors) {
    logger?.error('rule_failed', { jobId, ruleId: e.ruleId, error: e.message });
  }
  const out = summary(jobId, 'evaluated');
  out.skippedRules = result.skipped.length;
  out.ruleErrors = result.errors.length;
  Object.assign(
    out,
    await persistOutcome(tx, {
      subject: { perimeterTargetId: targetId },
      jobId: job.id,
      result,
      rules,
      assetOf: new Map(),
      seenAt,
      now,
    }),
  );
  return out;
}

type PersistCounts = Pick<EvaluationSummary, 'created' | 'refreshed' | 'reopened' | 'resolved'>;

/**
 * Persists one evaluation result: upserts create, refresh or reopen (recurrence) the finding with
 * that fingerprint, resolutions resolve active findings, advisories and SLA due dates follow. New
 * findings belong to `subject` (a domain or a perimeter target).
 */
async function persistOutcome(
  tx: Database,
  args: {
    subject: { domainId: string } | { perimeterTargetId: string };
    jobId: string;
    result: EvaluationResult;
    rules: readonly Rule[];
    assetOf: ReadonlyMap<string, string>;
    seenAt: Date;
    now: Date;
  },
): Promise<PersistCounts> {
  const { subject, jobId, result, rules, assetOf, seenAt, now } = args;
  const out: PersistCounts = { created: 0, refreshed: 0, reopened: 0, resolved: 0 };
  const categoryOf = new Map(rules.map((r) => [r.id, r.category]));
  const fingerprints = [
    ...result.upserts.map((u) => u.fingerprint),
    ...result.resolutions.map((r) => r.fingerprint),
  ];
  // Locked (in id order, like user bulk changes) so a concurrent user status change either
  // commits first, and is seen here, or waits for this evaluation: history `from_status` is never
  // stale and an acceptance cannot be written onto a finding this job is resolving.
  const existing =
    fingerprints.length > 0
      ? (
          await tx
            .select()
            .from(findings)
            .where(inArray(findings.fingerprint, [...new Set(fingerprints)]))
            .orderBy(asc(findings.id))
            .for('update')
        ).sort(latestFirst)
      : [];
  const activeByFp = new Map<string, (typeof existing)[number]>();
  const resolvedByFp = new Map<string, (typeof existing)[number]>();
  for (const f of existing) {
    if (f.status !== 'resolved') activeByFp.set(f.fingerprint, f);
    else if (!resolvedByFp.has(f.fingerprint)) resolvedByFp.set(f.fingerprint, f); // latest first
  }

  // SLA (Milestone 14): findings created, reopened or whose severity changed get a fresh due date.
  const slaChanged: string[] = [];
  for (const u of result.upserts) {
    const category = categoryOf.get(u.ruleId);
    if (!category) continue; // cannot happen: upserts come from `rules`
    const fields = {
      ruleVersion: u.ruleVersion,
      title: u.title,
      description: u.description,
      severity: u.severity,
      confidence: u.confidence,
      riskScore: u.riskScore,
      riskInputs: { ...u.riskInputs },
      evidence: u.evidence,
      category,
      updatedAt: now,
    };
    const assetId = assetOf.get(u.hostname) ?? null;
    const active = activeByFp.get(u.fingerprint);
    if (active) {
      // Triage state (acknowledged, remediation in progress, accepted risk) is kept: only the
      // evidence and the rule's current output are refreshed. Never move backwards in time.
      if (seenAt < active.lastSeenAt) continue;
      await tx
        .update(findings)
        .set({ ...fields, lastSeenAt: seenAt, assetId: assetId ?? active.assetId })
        .where(eq(findings.id, active.id));
      if (u.severity !== active.severity) slaChanged.push(active.id);
      await upsertAdvisory(tx, active.id, u, now);
      out.refreshed++;
      continue;
    }
    const resolved = resolvedByFp.get(u.fingerprint);
    if (resolved) {
      if (seenAt < (resolved.resolvedAt ?? resolved.lastSeenAt)) continue;
      await tx
        .update(findings)
        .set({
          ...fields,
          status: 'open',
          resolvedAt: null,
          lastSeenAt: seenAt,
          recurrenceCount: resolved.recurrenceCount + 1,
          // A recurrence needs a fresh decision: no acceptance carries over.
          acceptedRiskReason: null,
          acceptedRiskApprovedBy: null,
          acceptedRiskReviewAt: null,
          assetId: assetId ?? resolved.assetId,
        })
        .where(eq(findings.id, resolved.id));
      await tx.insert(findingStatusHistory).values({
        findingId: resolved.id,
        fromStatus: 'resolved',
        toStatus: 'open',
        reason: 'recurrence',
        scanJobId: jobId,
        createdAt: seenAt,
      });
      await upsertAdvisory(tx, resolved.id, u, now);
      slaChanged.push(resolved.id);
      out.reopened++;
      continue;
    }
    const [row] = await tx
      .insert(findings)
      .values({
        ...fields,
        ...subject,
        assetId,
        hostname: u.hostname,
        component: u.component,
        ruleId: u.ruleId,
        fingerprint: u.fingerprint,
        status: 'open',
        firstSeenAt: seenAt,
        lastSeenAt: seenAt,
        createdAt: now,
      })
      .returning({ id: findings.id });
    if (!row) throw new Error('finding insert returned no row');
    await tx.insert(findingStatusHistory).values({
      findingId: row.id,
      fromStatus: null,
      toStatus: 'open',
      reason: 'detected',
      scanJobId: jobId,
      createdAt: seenAt,
    });
    await upsertAdvisory(tx, row.id, u, now);
    slaChanged.push(row.id);
    out.created++;
  }
  await refreshDueDates(tx, slaChanged);

  for (const r of result.resolutions) {
    const active = activeByFp.get(r.fingerprint);
    // Evidence older than the finding's latest sighting cannot resolve it.
    if (!active || active.lastSeenAt > seenAt) continue;
    // Accepted risk is resolved too: the accepted condition is no longer present. Should it
    // recur, it reopens as `open` and needs a fresh decision.
    await tx
      .update(findings)
      .set({
        status: 'resolved',
        resolvedAt: seenAt,
        acceptedRiskReason: null,
        acceptedRiskApprovedBy: null,
        acceptedRiskReviewAt: null,
        updatedAt: now,
      })
      .where(and(eq(findings.id, active.id), ne(findings.status, 'resolved')));
    await tx.insert(findingStatusHistory).values({
      findingId: active.id,
      fromStatus: active.status,
      toStatus: 'resolved',
      reason: 'condition_absent',
      scanJobId: jobId,
      createdAt: seenAt,
    });
    out.resolved++;
  }
  return out;
}

/** Latest resolution first, then most recently updated (picks the finding a recurrence reopens). */
function latestFirst(
  a: { resolvedAt: Date | null; updatedAt: Date },
  b: { resolvedAt: Date | null; updatedAt: Date },
): number {
  // ORDER BY resolved_at DESC puts NULLs first in PostgreSQL; keep that order.
  const ra = a.resolvedAt?.getTime() ?? Infinity;
  const rb = b.resolvedAt?.getTime() ?? Infinity;
  if (ra !== rb) return rb - ra;
  return b.updatedAt.getTime() - a.updatedAt.getTime();
}

async function upsertAdvisory(tx: Database, findingId: string, u: FindingUpsert, now: Date) {
  const values = {
    title: u.advisory.title,
    summary: u.advisory.summary,
    businessImpact: u.advisory.businessImpact,
    recommendedActions: u.advisory.recommendedActions,
    referenceLinks: u.advisory.references,
    updatedAt: now,
  };
  await tx
    .insert(advisories)
    .values({ findingId, ...values, createdAt: now })
    .onConflictDoUpdate({ target: advisories.findingId, set: values });
}

/** Jobs that completed before `job` (ties broken by id, so the order is total). */
function earlierThan(job: ScanJobRow, completedAt: Date): SQL {
  return or(
    lt(scanJobs.completedAt, completedAt),
    and(eq(scanJobs.completedAt, completedAt), lt(scanJobs.id, job.id)),
  ) as SQL;
}

// --- Observation loading ------------------------------------------------------------------------

const RECORD_TYPES: ReadonlySet<string> = new Set(DNS_RECORD_TYPES);
const ipText = (v: string | null) => (v === null ? '' : (canonicalIp(v) ?? v));
const isoOrNull = (d: Date | null) => (d ? d.toISOString() : null);

type DnsRow = typeof dnsObservations.$inferSelect;
type RegRow = typeof registrationObservations.$inferSelect;
type TlsRow = typeof tlsObservations.$inferSelect;
type HttpRow = typeof httpObservations.$inferSelect;
type PortRow = typeof portObservations.$inferSelect;
type DiscoveryRow = typeof discoveryObservations.$inferSelect;
type SweepRow = typeof portSweepObservations.$inferSelect;

const base = (r: {
  resultStatus: DnsRow['resultStatus'];
  observedAt: Date;
  scanJobId: string;
  evidence: Record<string, unknown>;
}) => ({
  resultStatus: r.resultStatus,
  observedAt: r.observedAt.toISOString(),
  scanJobId: r.scanJobId,
  evidence: r.evidence,
});

function toSet(rows: {
  dns: DnsRow[];
  registration: RegRow[];
  tls: TlsRow[];
  http: HttpRow[];
  ports: PortRow[];
  discovery: DiscoveryRow[];
  sweeps?: SweepRow[];
}): ObservationSet {
  return {
    dns: rows.dns
      .filter((r) => RECORD_TYPES.has(r.recordType))
      .map((r): DnsRecordSetObservation => ({
        ...base(r),
        hostname: r.hostname,
        recordType: r.recordType as DnsRecordType,
        ttl: r.ttl,
        values: [...r.recordValues].sort(),
      })),
    registration: rows.registration.map((r) => ({
      ...base(r),
      registrar: r.registrar,
      registeredAt: isoOrNull(r.registeredAt),
      expiresAt: isoOrNull(r.expiresAt),
      nameservers: [...r.nameservers],
      dataStatus: r.dataStatus === 'unknown' ? 'unavailable' : r.dataStatus,
    })),
    tls: rows.tls.map((r) => ({
      ...base(r),
      hostname: r.hostname,
      ipAddress: ipText(r.ipAddress),
      port: r.port,
      protocolVersion: r.protocolVersion,
      notBefore: isoOrNull(r.notBefore),
      notAfter: isoOrNull(r.notAfter),
      issuer: r.issuer,
      subject: r.subject,
      subjectAltNames: [...r.subjectAltNames],
      fingerprintSha256: r.fingerprintSha256,
      hostnameMatches: r.hostnameMatches,
    })),
    http: rows.http.map((r) => ({
      ...base(r),
      url: r.url,
      ipAddress: ipText(r.ipAddress),
      statusCode: r.statusCode,
      finalUrl: r.finalUrl,
      redirectCount: r.redirectCount,
      hstsEnabled: r.hstsEnabled,
    })),
    ports: rows.ports
      .filter((r) => r.state === 'open' || r.state === 'closed' || r.state === 'filtered')
      .map((r) => ({
        ...base(r),
        ipAddress: ipText(r.ipAddress),
        port: r.port,
        protocol: 'tcp' as const,
        state: r.state as 'open' | 'closed' | 'filtered',
        service: r.service,
      })),
    discovery: rows.discovery.map((r) => ({
      ...base(r),
      hostname: r.hostname,
      source: r.source,
    })),
    portSweeps: (rows.sweeps ?? []).map((r) => ({
      ...base(r),
      ipAddress: ipText(r.ipAddress),
      portFrom: r.portFrom,
      portTo: r.portTo,
      open: r.open,
      closed: r.closed,
      filtered: r.filtered,
      synProxySuspected: r.synProxySuspected,
    })),
    // Loaded separately for the current job only (LOOK-001 needs no previous state).
    lookalike: [],
  };
}

/** Every observation of this job (any result status: rules need failures to avoid resolving). */
async function currentObservations(tx: Database, jobId: string): Promise<ObservationSet> {
  const cap = MAX_OBSERVATIONS_PER_KIND;
  const [dns, registration, tls, http, ports, discovery, sweeps] = await Promise.all([
    tx
      .select()
      .from(dnsObservations)
      .where(eq(dnsObservations.scanJobId, jobId))
      .orderBy(
        asc(dnsObservations.hostname),
        asc(dnsObservations.recordType),
        asc(dnsObservations.observedAt),
        asc(dnsObservations.resultId),
      )
      .limit(cap),
    tx
      .select()
      .from(registrationObservations)
      .where(eq(registrationObservations.scanJobId, jobId))
      .orderBy(asc(registrationObservations.observedAt), asc(registrationObservations.resultId))
      .limit(cap),
    tx
      .select()
      .from(tlsObservations)
      .where(eq(tlsObservations.scanJobId, jobId))
      .orderBy(
        asc(tlsObservations.hostname),
        asc(tlsObservations.ipAddress),
        asc(tlsObservations.port),
        asc(tlsObservations.resultId),
      )
      .limit(cap),
    tx
      .select()
      .from(httpObservations)
      .where(eq(httpObservations.scanJobId, jobId))
      .orderBy(asc(httpObservations.url), asc(httpObservations.resultId))
      .limit(cap),
    tx
      .select()
      .from(portObservations)
      .where(eq(portObservations.scanJobId, jobId))
      .orderBy(
        asc(portObservations.ipAddress),
        asc(portObservations.port),
        asc(portObservations.resultId),
      )
      .limit(cap),
    tx
      .select()
      .from(discoveryObservations)
      .where(eq(discoveryObservations.scanJobId, jobId))
      .orderBy(asc(discoveryObservations.hostname), asc(discoveryObservations.resultId))
      .limit(cap),
    tx
      .select()
      .from(portSweepObservations)
      .where(eq(portSweepObservations.scanJobId, jobId))
      .orderBy(asc(portSweepObservations.ipAddress), asc(portSweepObservations.resultId))
      .limit(cap),
  ]);
  return {
    ...toSet({ dns, registration, tls, http, ports, discovery, sweeps }),
    lookalike: await loadLookalikeObservations(tx, jobId, cap),
  };
}

/**
 * The last known-good state before this job, for change detection: the latest SUCCESSFUL
 * observation per key from earlier succeeded jobs of the same domain. Discovery: the successful
 * hostnames of the most recent earlier job that produced any.
 */
async function previousObservations(
  tx: Database,
  job: ScanJobRow,
  domainId: string,
  completedAt: Date,
): Promise<ObservationSet> {
  const cap = MAX_OBSERVATIONS_PER_KIND;
  const earlier = and(
    eq(scanJobs.domainId, domainId),
    eq(scanJobs.status, 'succeeded'),
    earlierThan(job, completedAt),
  );

  const d = dnsObservations;
  const dns = (
    await tx
      .selectDistinctOn([d.hostname, d.recordType], { o: d })
      .from(d)
      .innerJoin(scanJobs, eq(scanJobs.id, d.scanJobId))
      .where(and(earlier, eq(d.resultStatus, 'success')))
      .orderBy(asc(d.hostname), asc(d.recordType), desc(d.observedAt), desc(d.id))
      .limit(cap)
  ).map((r) => r.o);

  const g = registrationObservations;
  const registration = (
    await tx
      .select({ o: g })
      .from(g)
      .innerJoin(scanJobs, eq(scanJobs.id, g.scanJobId))
      .where(and(earlier, eq(g.domainId, domainId), eq(g.resultStatus, 'success')))
      .orderBy(desc(g.observedAt), desc(g.id))
      .limit(1)
  ).map((r) => r.o);

  const t = tlsObservations;
  const tls = (
    await tx
      .selectDistinctOn([t.hostname, t.ipAddress, t.port], { o: t })
      .from(t)
      .innerJoin(scanJobs, eq(scanJobs.id, t.scanJobId))
      .where(and(earlier, eq(t.resultStatus, 'success')))
      .orderBy(asc(t.hostname), asc(t.ipAddress), asc(t.port), desc(t.observedAt), desc(t.id))
      .limit(cap)
  ).map((r) => r.o);

  const h = httpObservations;
  const http = (
    await tx
      .selectDistinctOn([h.url], { o: h })
      .from(h)
      .innerJoin(scanJobs, eq(scanJobs.id, h.scanJobId))
      .where(and(earlier, eq(h.resultStatus, 'success')))
      .orderBy(asc(h.url), desc(h.observedAt), desc(h.id))
      .limit(cap)
  ).map((r) => r.o);

  const p = portObservations;
  const ports = (
    await tx
      .selectDistinctOn([p.ipAddress, p.port], { o: p })
      .from(p)
      .innerJoin(scanJobs, eq(scanJobs.id, p.scanJobId))
      .where(and(earlier, eq(p.resultStatus, 'success')))
      .orderBy(asc(p.ipAddress), asc(p.port), desc(p.observedAt), desc(p.id))
      .limit(cap)
  ).map((r) => r.o);

  const x = discoveryObservations;
  const [lastDiscovery] = await tx
    .select({ jobId: x.scanJobId })
    .from(x)
    .innerJoin(scanJobs, eq(scanJobs.id, x.scanJobId))
    .where(and(earlier, eq(x.domainId, domainId), eq(x.resultStatus, 'success')))
    .orderBy(desc(scanJobs.completedAt), desc(scanJobs.id))
    .limit(1);
  const discovery = lastDiscovery
    ? await tx
        .select()
        .from(x)
        .where(and(eq(x.scanJobId, lastDiscovery.jobId), eq(x.resultStatus, 'success')))
        .orderBy(asc(x.hostname), asc(x.resultId))
        .limit(cap)
    : [];

  return toSet({ dns, registration, tls, http, ports, discovery });
}

/** Earlier full sweeps per address replayed to find the latest trusted one. */
const SWEEP_HISTORY = 10;

/** Jobs that completed at or after `(completedAt, jobId)` (the same total order as `earlierThan`). */
function atOrAfter(completedAt: Date, jobId: string): SQL {
  return or(
    gt(scanJobs.completedAt, completedAt),
    and(eq(scanJobs.completedAt, completedAt), gte(scanJobs.id, jobId)),
  ) as SQL;
}

interface PastSweep {
  row: SweepRow;
  ip: string;
  jobId: string;
  completedAt: Date;
}

/**
 * The latest TRUSTED earlier full sweep of each address. Replays each address's recent sweeps oldest
 * first with the reliability rule of `unreliableAddresses` (baseline = the open ports of the
 * previous trusted sweep): a SYN-proxy sweep, or one in which none of the baseline's open ports
 * answered and no port answered closed, looked blocked and is no baseline. When the history is
 * truncated, the oldest sweeps in the window are judged without a baseline (trusted only if some
 * port answered).
 */
async function trustedSweeps(
  tx: Database,
  earlier: SQL | undefined,
): Promise<{ trusted: Map<string, PastSweep>; synProxyLatest: SweepRow[] }> {
  const cap = MAX_OBSERVATIONS_PER_KIND;
  const sw = portSweepObservations;
  const rows = await tx
    .select({ o: sw, completedAt: scanJobs.completedAt })
    .from(sw)
    .innerJoin(scanJobs, eq(scanJobs.id, sw.scanJobId))
    .where(and(earlier, eq(sw.resultStatus, 'success')))
    .orderBy(desc(scanJobs.completedAt), desc(scanJobs.id), desc(sw.observedAt), desc(sw.id))
    .limit(cap);
  const capped = rows.length === cap;
  const byIp = new Map<string, PastSweep[]>(); // newest first
  const truncated = new Set<string>();
  for (const r of rows) {
    if (!r.completedAt) continue;
    const ip = ipText(r.o.ipAddress);
    let list = byIp.get(ip);
    if (!list) byIp.set(ip, (list = []));
    if (list.length >= SWEEP_HISTORY) {
      truncated.add(ip);
      continue;
    }
    list.push({ row: r.o, ip, jobId: r.o.scanJobId, completedAt: r.completedAt });
  }
  if (byIp.size === 0) return { trusted: new Map(), synProxyLatest: [] };
  // The latest sweep of an address suspected a SYN proxy: a quick scan after it is not trusted
  // either (the rules see it in `previous.portSweeps`; it is never a baseline).
  const synProxyLatest = [...byIp.values()]
    .map((list) => list[0]!.row)
    .filter((row) => row.synProxySuspected);

  // Open ports each sweep job found per address (sweeps upload only their open ports). A `partial`
  // open port counts: stage 1 proved it open, only service identification failed.
  const p = portObservations;
  const jobIds = [...new Set([...byIp.values()].flat().map((s) => s.jobId))];
  const opened = await tx
    .select({ jobId: p.scanJobId, ip: p.ipAddress, port: p.port })
    .from(p)
    .where(
      and(
        inArray(p.scanJobId, jobIds),
        inArray(p.ipAddress, [...byIp.keys()]),
        inArray(p.resultStatus, ['success', 'partial']),
        eq(p.state, 'open'),
      ),
    )
    .orderBy(asc(p.scanJobId), asc(p.ipAddress), asc(p.port))
    .limit(cap);
  const openOf = new Map<string, Set<number>>();
  for (const o of opened) {
    const key = `${o.jobId}|${ipText(o.ip)}`;
    let set = openOf.get(key);
    if (!set) openOf.set(key, (set = new Set()));
    set.add(o.port);
  }

  const out = new Map<string, PastSweep>();
  for (const [ip, newestFirst] of byIp) {
    let baseline: Set<number> | null = capped || truncated.has(ip) ? null : new Set();
    let trusted: PastSweep | undefined;
    for (const s of [...newestFirst].reverse()) {
      const open = openOf.get(`${s.jobId}|${ip}`) ?? new Set<number>();
      const { row } = s;
      let ok: boolean;
      if (row.synProxySuspected) ok = false;
      else if (baseline === null) ok = row.open + row.closed > 0;
      else {
        const before = [...baseline].filter((port) => port >= row.portFrom && port <= row.portTo);
        ok = before.length === 0 || before.some((port) => open.has(port)) || row.closed > 0;
      }
      if (ok) {
        trusted = s;
        baseline = open;
      }
    }
    if (trusted) out.set(ip, trusted);
  }
  return { trusted: out, synProxyLatest };
}

/**
 * The last known-good state of a perimeter target before this job (Controller Ruling 5). Sweeps
 * upload only OPEN ports, so "latest observation per ip+port" would keep a port that has since
 * closed "previously open" forever. Per address:
 *
 *  - port sweeps: the latest trusted earlier sweep (`trustedSweeps`; a blocked sweep is no
 *    baseline, so it neither erases the open ports nor makes every port look new later), plus the
 *    latest sweep when it suspected a SYN proxy (never a baseline; a quick scan after it is
 *    untrusted);
 *  - ports: the latest observation per ip+port among jobs completed at or after that sweep's job
 *    (the sweep's own open ports, and quick scans after it); without a trusted sweep, the latest per
 *    ip+port. A job whose observations of an address are ALL filtered (a quick scan the firewall
 *    blocked) says nothing about which ports are open and is ignored;
 *  - TLS: latest per ip+port; HTTP: latest per URL. Only successful observations of succeeded jobs.
 */
async function previousPerimeterObservations(
  tx: Database,
  job: ScanJobRow,
  targetId: string,
  completedAt: Date,
): Promise<ObservationSet> {
  const cap = MAX_OBSERVATIONS_PER_KIND;
  const earlier = and(
    eq(scanJobs.perimeterTargetId, targetId),
    eq(scanJobs.status, 'succeeded'),
    earlierThan(job, completedAt),
  );

  const { trusted, synProxyLatest } = await trustedSweeps(tx, earlier);

  const p = portObservations;
  const sinceTrusted =
    trusted.size === 0
      ? undefined
      : or(
          notInArray(p.ipAddress, [...trusted.keys()]),
          ...[...trusted.values()].map((s) =>
            and(eq(p.ipAddress, s.ip), atOrAfter(s.completedAt, s.jobId)),
          ),
        );
  const answered = sql`exists (
    select 1 from port_observations p2
    where p2.scan_job_id = ${p.scanJobId} and p2.ip_address = ${p.ipAddress}
      and ((p2.result_status = 'success' and p2.state <> 'filtered')
        or (p2.result_status = 'partial' and p2.state = 'open'))
  )`;
  // Successful observations, plus `partial` OPEN ports (state proven by stage 1; only the service
  // identification failed): otherwise a still-open port would look absent from its trusted sweep.
  const usable = or(
    eq(p.resultStatus, 'success'),
    and(eq(p.resultStatus, 'partial'), eq(p.state, 'open')),
  );
  const ports = (
    await tx
      .selectDistinctOn([p.ipAddress, p.port], { o: p })
      .from(p)
      .innerJoin(scanJobs, eq(scanJobs.id, p.scanJobId))
      .where(and(earlier, usable, sinceTrusted, answered))
      .orderBy(asc(p.ipAddress), asc(p.port), desc(p.observedAt), desc(p.id))
      .limit(cap)
  ).map((r) => r.o);

  const t = tlsObservations;
  const tls = (
    await tx
      .selectDistinctOn([t.ipAddress, t.port], { o: t })
      .from(t)
      .innerJoin(scanJobs, eq(scanJobs.id, t.scanJobId))
      .where(and(earlier, eq(t.resultStatus, 'success')))
      .orderBy(asc(t.ipAddress), asc(t.port), desc(t.observedAt), desc(t.id))
      .limit(cap)
  ).map((r) => r.o);

  const h = httpObservations;
  const http = (
    await tx
      .selectDistinctOn([h.url], { o: h })
      .from(h)
      .innerJoin(scanJobs, eq(scanJobs.id, h.scanJobId))
      .where(and(earlier, eq(h.resultStatus, 'success')))
      .orderBy(asc(h.url), desc(h.observedAt), desc(h.id))
      .limit(cap)
  ).map((r) => r.o);

  return toSet({
    dns: [],
    registration: [],
    tls,
    http,
    ports,
    discovery: [],
    sweeps: [...[...trusted.values()].map((s) => s.row), ...synProxyLatest],
  });
}

// --- Backlog ------------------------------------------------------------------------------------

/** Succeeded jobs evaluated per maintenance run (oldest first). */
export const EVALUATION_BATCH = 25;

/**
 * Evaluates the oldest unevaluated succeeded jobs (maintenance step `evaluate_pending_jobs`).
 * A job that fails to evaluate stays pending and is retried on the next run.
 */
export async function evaluatePendingJobs(
  db: Database,
  now: Date,
  opts: { limit?: number; rules?: readonly Rule[]; logger?: Logger } = {},
): Promise<number> {
  const pending = await db
    .select({ id: scanJobs.id })
    .from(scanJobs)
    .where(and(eq(scanJobs.status, 'succeeded'), isNull(scanJobs.rulesEvaluatedAt)))
    .orderBy(asc(scanJobs.completedAt), asc(scanJobs.id))
    .limit(opts.limit ?? EVALUATION_BATCH);
  let evaluated = 0;
  for (const { id } of pending) {
    try {
      const r = await evaluateJob(db, id, now, opts.rules ?? RULES, opts.logger);
      if (r.status === 'evaluated' || r.status === 'skipped') evaluated++;
    } catch (err) {
      opts.logger?.error('rules_evaluation_failed', {
        jobId: id,
        ...errorFields(err),
      });
    }
  }
  return evaluated;
}
