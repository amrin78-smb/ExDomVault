import { schema, type Database } from '@exdomainvault/database';
import type { Rule } from '@exdomainvault/rules';
import {
  RULE_CATEGORIES,
  SEVERITIES,
  type AdvisoryDto,
  type AdvisoryListResponse,
  type CurrentUser,
  type Finding,
  type FindingComment,
  type FindingDetailResponse,
  type FindingListQuery,
  type FindingListResponse,
  type FindingSummaryResponse,
  type RiskInputsDto,
  type RuleCatalogueEntry,
  type SubjectRef,
  isOverdue,
} from '@exdomainvault/shared';
import {
  and,
  asc,
  count,
  desc,
  eq,
  ilike,
  inArray,
  isNotNull,
  isNull,
  lt,
  ne,
  not,
  or,
  sql,
  type SQL,
} from 'drizzle-orm';
import { alias } from 'drizzle-orm/pg-core';
import { ApiError } from '../lib/errors.ts';
import { overdueAt } from './sla.ts';

const {
  advisories,
  assets,
  domains,
  findingComments,
  findingStatusHistory,
  findings,
  perimeterGroups,
  perimeterTargets,
  users,
} = schema;

export type FindingRow = typeof findings.$inferSelect;
type AdvisoryRow = typeof advisories.$inferSelect;

/**
 * Read model for findings and advisories. Visibility is enforced here, server-side: asset owners
 * see only findings on assets they own (domain-level findings, which have no asset, are not
 * visible to them); every other role with `findings:read` sees everything.
 */
export function visibleTo(db: Database, user: Pick<CurrentUser, 'id' | 'role'>): SQL | undefined {
  if (user.role !== 'asset_owner') return undefined;
  return inArray(
    findings.assetId,
    db.select({ id: assets.id }).from(assets).where(eq(assets.ownerUserId, user.id)),
  );
}

const iso = (d: Date | null) => (d ? d.toISOString() : null);

type UserRef = { id: string; email: string; displayName: string | null };

/** The subject (domain or perimeter target) columns selected by every findings read model. */
export const subjectColumns = {
  domainFqdn: domains.fqdn,
  targetLabel: perimeterTargets.label,
  groupName: perimeterGroups.name,
};

/** Subject of a finding: exactly one of `domain` / `perimeter` is set (check findings_one_subject). */
export function subjectOf(
  f: { domainId: string | null; perimeterTargetId: string | null },
  s: { domainFqdn: string | null; targetLabel: string | null; groupName: string | null },
): SubjectRef {
  if (f.domainId) return { domain: { id: f.domainId, fqdn: s.domainFqdn ?? '' }, perimeter: null };
  return {
    domain: null,
    perimeter: {
      targetId: f.perimeterTargetId ?? '',
      label: s.targetLabel ?? '',
      groupName: s.groupName ?? null,
    },
  };
}

/** SQL (raw queries over `findings f`): joins that make `subjectOfRaw` columns available. */
export const SUBJECT_JOINS_SQL = sql`left join domains d on d.id = f.domain_id
            left join perimeter_targets pt on pt.id = f.perimeter_target_id
            left join perimeter_groups pg on pg.id = pt.group_id`;
/** SQL (raw queries): the columns `subjectOfRaw` reads (needs SUBJECT_JOINS_SQL). */
export const SUBJECT_COLUMNS_SQL = sql`f.domain_id, d.fqdn, f.perimeter_target_id,
                   pt.label as target_label, pg.name as group_name`;

export interface RawSubjectRow {
  domain_id: string | null;
  fqdn: string | null;
  perimeter_target_id: string | null;
  target_label: string | null;
  group_name: string | null;
}

/** Subject of a finding from a raw-SQL row (see SUBJECT_COLUMNS_SQL). */
export function subjectOfRaw(r: RawSubjectRow): SubjectRef {
  return subjectOf(
    { domainId: r.domain_id, perimeterTargetId: r.perimeter_target_id },
    { domainFqdn: r.fqdn, targetLabel: r.target_label, groupName: r.group_name },
  );
}

/** Related rows a finding DTO needs besides the finding itself. */
export interface FindingRefs {
  subject: SubjectRef;
  assignee: UserRef | null;
  approver: UserRef | null;
}

/** Whether the rule's findings may be resolved by hand (unknown rules: no). */
export function isManualResolution(rules: readonly Rule[], ruleId: string): boolean {
  return rules.find((r) => r.id === ruleId)?.manualResolution === true;
}

export function toFindingDto(
  row: FindingRow,
  refs: FindingRefs,
  rules: readonly Rule[],
  now: Date = new Date(),
): Finding {
  const accepted =
    row.status === 'accepted_risk' && row.acceptedRiskReason && row.acceptedRiskReviewAt
      ? {
          reason: row.acceptedRiskReason,
          approvedBy: refs.approver,
          reviewAt: row.acceptedRiskReviewAt.toISOString(),
        }
      : null;
  return {
    id: row.id,
    ruleId: row.ruleId,
    ruleVersion: row.ruleVersion,
    category: row.category as Finding['category'],
    ...refs.subject,
    hostname: row.hostname,
    component: row.component,
    assetId: row.assetId,
    title: row.title,
    description: row.description,
    severity: row.severity,
    confidence: row.confidence,
    riskScore: row.riskScore,
    riskInputs: row.riskInputs as unknown as RiskInputsDto,
    status: row.status,
    evidence: row.evidence,
    firstSeenAt: row.firstSeenAt.toISOString(),
    lastSeenAt: row.lastSeenAt.toISOString(),
    resolvedAt: iso(row.resolvedAt),
    dueAt: iso(row.dueAt),
    overdue: isOverdue(row, now),
    recurrenceCount: row.recurrenceCount,
    assignee: refs.assignee,
    acceptedRisk: accepted,
    manualResolution: isManualResolution(rules, row.ruleId),
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
  };
}

const assigneeUser = alias(users, 'assignee_user');
const approverUser = alias(users, 'approver_user');

/** Findings joined with everything their DTO shows (domain, assignee, risk approver). */
function findingQuery(db: Database) {
  return db
    .select({
      f: findings,
      ...subjectColumns,
      assignee: {
        id: assigneeUser.id,
        email: assigneeUser.email,
        displayName: assigneeUser.displayName,
      },
      approver: {
        id: approverUser.id,
        email: approverUser.email,
        displayName: approverUser.displayName,
      },
    })
    .from(findings)
    .leftJoin(domains, eq(domains.id, findings.domainId))
    .leftJoin(perimeterTargets, eq(perimeterTargets.id, findings.perimeterTargetId))
    .leftJoin(perimeterGroups, eq(perimeterGroups.id, perimeterTargets.groupId))
    .leftJoin(assigneeUser, eq(assigneeUser.id, findings.assignedTo))
    .leftJoin(approverUser, eq(approverUser.id, findings.acceptedRiskApprovedBy));
}

type FindingJoinRow = Awaited<ReturnType<ReturnType<typeof findingQuery>['where']>>[number];

function joinRowToDto(r: FindingJoinRow, rules: readonly Rule[], now?: Date): Finding {
  return toFindingDto(
    r.f,
    {
      subject: subjectOf(r.f, r),
      assignee: r.assignee?.id ? r.assignee : null,
      approver: r.approver?.id ? r.approver : null,
    },
    rules,
    now,
  );
}

/** One finding as its DTO (no visibility check: callers have done it). */
export async function loadFinding(
  db: Database,
  id: string,
  rules: readonly Rule[],
): Promise<Finding> {
  const [row] = await findingQuery(db).where(eq(findings.id, id)).limit(1);
  if (!row) throw new ApiError(404, 'not_found', 'The requested resource was not found.');
  return joinRowToDto(row, rules);
}

function toAdvisoryDto(row: AdvisoryRow): AdvisoryDto {
  return {
    id: row.id,
    findingId: row.findingId,
    title: row.title,
    summary: row.summary,
    businessImpact: row.businessImpact,
    recommendedActions: row.recommendedActions,
    references: row.referenceLinks,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
  };
}

const escapeLike = (s: string) => s.replace(/[\\%_]/g, (m) => `\\${m}`);

function assigneeFilter(
  assignee: FindingListQuery['assignee'],
  user: Pick<CurrentUser, 'id'>,
): SQL | undefined {
  if (assignee === undefined) return undefined;
  if (assignee === 'unassigned') return isNull(findings.assignedTo);
  return eq(findings.assignedTo, assignee === 'me' ? user.id : assignee.toLowerCase());
}

function statusFilter(status: FindingListQuery['status']): SQL | undefined {
  if (status === 'all') return undefined;
  if (status === 'active') return ne(findings.status, 'resolved');
  return eq(findings.status, status);
}

export function orderFor(sort: FindingListQuery['sort']): SQL[] {
  switch (sort) {
    case 'riskScore':
      return [asc(findings.riskScore), desc(findings.lastSeenAt), asc(findings.id)];
    case '-lastSeenAt':
      return [desc(findings.lastSeenAt), desc(findings.riskScore), asc(findings.id)];
    case '-firstSeenAt':
      return [desc(findings.firstSeenAt), desc(findings.riskScore), asc(findings.id)];
    case '-severity':
      // The severity enum is declared in ascending order, so DESC puts critical first.
      return [desc(findings.severity), desc(findings.riskScore), asc(findings.id)];
    case 'dueAt':
      return [sql`${findings.dueAt} asc nulls last`, desc(findings.riskScore), asc(findings.id)];
    case '-riskScore':
    default:
      return [desc(findings.riskScore), desc(findings.lastSeenAt), asc(findings.id)];
  }
}

/** The WHERE clause of GET /findings (visibility included); shared with the CSV report. */
export function findingFilters(
  db: Database,
  user: Pick<CurrentUser, 'id' | 'role'>,
  q: Omit<FindingListQuery, 'page' | 'pageSize' | 'sort'>,
  now: Date = new Date(),
): SQL | undefined {
  const filters: (SQL | undefined)[] = [
    visibleTo(db, user),
    statusFilter(q.status),
    q.severity ? eq(findings.severity, q.severity) : undefined,
    q.category ? eq(findings.category, q.category) : undefined,
    q.domainId ? eq(findings.domainId, q.domainId.toLowerCase()) : undefined,
    q.perimeterTargetId
      ? eq(findings.perimeterTargetId, q.perimeterTargetId.toLowerCase())
      : undefined,
    q.subject === 'domain' ? isNotNull(findings.domainId) : undefined,
    q.subject === 'perimeter' ? isNotNull(findings.perimeterTargetId) : undefined,
    q.ruleId ? eq(findings.ruleId, q.ruleId.toUpperCase()) : undefined,
    assigneeFilter(q.assignee, user),
    q.overdue === 'true' ? overdueAt(now) : q.overdue === 'false' ? not(overdueAt(now)) : undefined,
    q.dueBefore ? lt(findings.dueAt, new Date(q.dueBefore)) : undefined,
  ];
  if (q.q) {
    const term = `%${escapeLike(q.q.toLowerCase())}%`;
    filters.push(or(ilike(findings.title, term), ilike(findings.hostname, term)));
  }
  return and(...filters);
}

export async function listFindings(
  db: Database,
  user: Pick<CurrentUser, 'id' | 'role'>,
  q: FindingListQuery,
  rules: readonly Rule[],
  now: Date = new Date(),
): Promise<FindingListResponse> {
  const where = findingFilters(db, user, q, now);
  const [rows, [totalRow]] = await Promise.all([
    findingQuery(db)
      .where(where)
      .orderBy(...orderFor(q.sort))
      .limit(q.pageSize)
      .offset((q.page - 1) * q.pageSize),
    db.select({ total: count() }).from(findings).where(where),
  ]);
  return {
    items: rows.map((r) => joinRowToDto(r, rules, now)),
    page: q.page,
    pageSize: q.pageSize,
    total: totalRow?.total ?? 0,
  };
}

export async function findingSummary(
  db: Database,
  user: Pick<CurrentUser, 'id' | 'role'>,
  domainId: string | undefined,
): Promise<FindingSummaryResponse> {
  const where = and(
    visibleTo(db, user),
    ne(findings.status, 'resolved'),
    domainId ? eq(findings.domainId, domainId.toLowerCase()) : undefined,
  );
  const rows = await db
    .select({ severity: findings.severity, category: findings.category, n: count() })
    .from(findings)
    .where(where)
    .groupBy(findings.severity, findings.category);
  const bySeverity = Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<
    (typeof SEVERITIES)[number],
    number
  >;
  const byCategory = Object.fromEntries(RULE_CATEGORIES.map((c) => [c, 0])) as Record<
    (typeof RULE_CATEGORIES)[number],
    number
  >;
  let total = 0;
  for (const r of rows) {
    bySeverity[r.severity] += r.n;
    if (r.category in byCategory) byCategory[r.category as keyof typeof byCategory] += r.n;
    total += r.n;
  }
  return { bySeverity, byCategory, total };
}

export async function getFindingDetail(
  db: Database,
  user: Pick<CurrentUser, 'id' | 'role'>,
  id: string,
  rules: readonly Rule[],
  now: Date = new Date(),
): Promise<FindingDetailResponse> {
  const [row] = await findingQuery(db)
    .where(and(eq(findings.id, id), visibleTo(db, user)))
    .limit(1);
  // Not visible and not existing are indistinguishable.
  if (!row) throw new ApiError(404, 'not_found', 'The requested resource was not found.');

  const [advisory] = await db.select().from(advisories).where(eq(advisories.findingId, id));
  const history = await db
    .select({ h: findingStatusHistory, email: users.email })
    .from(findingStatusHistory)
    .leftJoin(users, eq(users.id, findingStatusHistory.changedBy))
    .where(eq(findingStatusHistory.findingId, id))
    .orderBy(asc(findingStatusHistory.createdAt), asc(findingStatusHistory.id));
  const comments = await db
    .select({
      c: findingComments,
      author: { id: users.id, email: users.email, displayName: users.displayName },
    })
    .from(findingComments)
    .leftJoin(users, eq(users.id, findingComments.authorUserId))
    .where(eq(findingComments.findingId, id))
    .orderBy(asc(findingComments.createdAt), asc(findingComments.id));
  const rule = rules.find((r) => r.id === row.f.ruleId);

  return {
    finding: joinRowToDto(row, rules, now),
    advisory: advisory ? toAdvisoryDto(advisory) : null,
    history: history.map(({ h, email }) => ({
      id: h.id,
      fromStatus: h.fromStatus,
      toStatus: h.toStatus,
      changedBy: h.changedBy && email ? { id: h.changedBy, email } : null,
      reason: h.reason,
      note: h.note,
      scanJobId: h.scanJobId,
      createdAt: h.createdAt.toISOString(),
    })),
    comments: comments.map(({ c, author }) => toCommentDto(c, author?.id ? author : null)),
    rule: rule
      ? {
          id: rule.id,
          version: rule.version,
          detection: rule.detection,
          resolution: rule.resolution,
          evidenceRequirements: rule.evidenceRequirements,
        }
      : null,
  };
}

export function toCommentDto(
  c: typeof findingComments.$inferSelect,
  author: UserRef | null,
): FindingComment {
  return { id: c.id, author, body: c.body, createdAt: c.createdAt.toISOString() };
}

/** The WHERE clause of GET /advisories, visibility included (shared with the CSV export). */
export function advisoryListWhere(
  db: Database,
  user: Pick<CurrentUser, 'id' | 'role'>,
  status: 'active' | 'all',
): SQL | undefined {
  return and(
    visibleTo(db, user),
    status === 'active' ? ne(findings.status, 'resolved') : undefined,
  );
}

/** The ORDER BY of GET /advisories: highest risk first. */
export const ADVISORY_ORDER = [
  desc(findings.riskScore),
  desc(findings.lastSeenAt),
  asc(advisories.id),
];

export async function listAdvisories(
  db: Database,
  user: Pick<CurrentUser, 'id' | 'role'>,
  q: { page: number; pageSize: number; status: 'active' | 'all' },
): Promise<AdvisoryListResponse> {
  const where = advisoryListWhere(db, user, q.status);
  const [rows, [totalRow]] = await Promise.all([
    db
      .select({ a: advisories, f: findings, ...subjectColumns })
      .from(advisories)
      .innerJoin(findings, eq(findings.id, advisories.findingId))
      .leftJoin(domains, eq(domains.id, findings.domainId))
      .leftJoin(perimeterTargets, eq(perimeterTargets.id, findings.perimeterTargetId))
      .leftJoin(perimeterGroups, eq(perimeterGroups.id, perimeterTargets.groupId))
      .where(where)
      .orderBy(...ADVISORY_ORDER)
      .limit(q.pageSize)
      .offset((q.page - 1) * q.pageSize),
    db
      .select({ total: count() })
      .from(advisories)
      .innerJoin(findings, eq(findings.id, advisories.findingId))
      .where(where),
  ]);
  return {
    items: rows.map(({ a, f, ...s }) => ({
      ...toAdvisoryDto(a),
      finding: {
        id: f.id,
        ruleId: f.ruleId,
        title: f.title,
        severity: f.severity,
        status: f.status,
        ...subjectOf(f, s),
        hostname: f.hostname,
        riskScore: f.riskScore,
      },
    })),
    page: q.page,
    pageSize: q.pageSize,
    total: totalRow?.total ?? 0,
  };
}

export function ruleCatalogue(rules: readonly Rule[]): RuleCatalogueEntry[] {
  return rules.map((r) => ({
    id: r.id,
    version: r.version,
    category: r.category,
    title: r.title,
    defaultSeverity: r.defaultSeverity,
    defaultConfidence: r.defaultConfidence,
    requires: [...r.requires],
    detection: r.detection,
    resolution: r.resolution,
    evidenceRequirements: r.evidenceRequirements,
  }));
}
