// @vitest-environment node
import { schema } from '@exdomainvault/database';
import { createTestDatabase, type TestDatabase } from '@exdomainvault/database/testing';
import {
  advisoryListResponseSchema,
  dashboardResponseSchema,
  findingDetailResponseSchema,
  findingListResponseSchema,
  findingReassessResponseSchema,
  findingUpdateResponseSchema,
  reportSummaryResponseSchema,
  searchResponseSchema,
  type Role,
} from '@exdomainvault/shared';
import { eq } from 'drizzle-orm';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { buildMonthlyReport } from '../services/monthly-reports.ts';
import { computeDomainScores } from '../services/security-score.ts';
import { ensureUser, harness, userCall } from '../testing/harness.ts';

/*
 * Findings about a perimeter target (an IP) appear in every findings read model next to domain
 * findings, with `perimeter` set and `domain` null. Synthetic data only (8.8.8.0/24 is the public
 * test range other suites use for approved networks).
 */

let t: TestDatabase;
let clock: Date;
const h = harness(
  () => t,
  () => clock,
);
const ACTIVE_ON = { ACTIVE_SCANNING_ENABLED: 'true' };

beforeAll(async () => {
  t = await createTestDatabase();
}, 30_000);
afterAll(async () => {
  await t?.close();
});

beforeEach(async () => {
  vi.spyOn(console, 'log').mockImplementation(() => {});
  vi.spyOn(console, 'warn').mockImplementation(() => {});
  clock = new Date('2026-12-17T10:00:00.000Z');
  await t.db.delete(schema.findings);
  await t.db.delete(schema.scanJobs);
  await t.db.delete(schema.perimeterTargets);
  await t.db.delete(schema.perimeterGroups);
  await t.db.delete(schema.assets);
  await t.db.delete(schema.domains);
  await t.db.delete(schema.approvedNetworks);
  await t.db.delete(schema.auditLogs);
});
afterEach(() => vi.restoreAllMocks());

const call = (role: Role, method: string, path: string, body?: unknown, env = {}) =>
  userCall(h, t, role, method, path, body, env);
const get = async (role: Role, path: string) => {
  const res = await call(role, 'GET', path);
  expect(res.status, await res.clone().text()).toBe(200);
  return res;
};

const seen = new Date('2026-11-10T00:00:00.000Z');
let fp = 0;
const base = (title: string, over: Partial<typeof schema.findings.$inferInsert>) =>
  ({
    hostname: 'x',
    component: 'c',
    category: 'exposure',
    ruleId: 'TST-1',
    ruleVersion: 1,
    fingerprint: `rm-fp-${fp++}`,
    title,
    description: 'Synthetic.',
    severity: 'high',
    confidence: 'high',
    riskScore: 70,
    riskInputs: {
      model: 'v1',
      severity: 'high',
      severityWeight: 75,
      exposure: 'network_service',
      exposureFactor: 1,
      criticality: 'high',
      criticalityFactor: 1,
    },
    evidence: {},
    firstSeenAt: seen,
    lastSeenAt: seen,
    ...over,
  }) satisfies typeof schema.findings.$inferInsert;

async function seed(component = '8.8.8.8:3389') {
  const [d] = await t.db.insert(schema.domains).values({ fqdn: 'a.example' }).returning();
  const [g] = await t.db.insert(schema.perimeterGroups).values({ name: 'HQ' }).returning();
  const [target] = await t.db
    .insert(schema.perimeterTargets)
    .values({ groupId: g!.id, cidr: '8.8.8.8/32', label: 'Edge firewall', criticality: 'high' })
    .returning();
  const rows = await t.db
    .insert(schema.findings)
    .values([
      base('Domain finding', { domainId: d!.id, hostname: 'a.example', riskScore: 50 }),
      base('RDP exposed on perimeter', {
        perimeterTargetId: target!.id,
        hostname: '8.8.8.8',
        component,
        ruleId: 'EXP-001',
        riskScore: 90,
      }),
    ])
    .returning();
  await t.db.insert(schema.findingStatusHistory).values(
    rows.map((r) => ({
      findingId: r.id,
      fromStatus: null,
      toStatus: 'open' as const,
      reason: 'detected',
      createdAt: seen,
    })),
  );
  const perimeterFinding = rows.find((r) => r.perimeterTargetId)!;
  return { domainId: d!.id, targetId: target!.id, perimeterFinding, domainFinding: rows[0]! };
}

describe('findings with a perimeter subject', () => {
  it('lists both with the right subject; counts equal items; filters work', async () => {
    const s = await seed();
    const res = await get('analyst', '/findings');
    const list = findingListResponseSchema.parse(await res.json());
    expect(list.total).toBe(2);
    expect(list.items).toHaveLength(2);
    const p = list.items.find((i) => i.perimeter)!;
    expect(p.domain).toBeNull();
    expect(p.perimeter).toEqual({ targetId: s.targetId, label: 'Edge firewall', groupName: 'HQ' });
    const d = list.items.find((i) => i.domain)!;
    expect(d.perimeter).toBeNull();
    expect(d.domain).toEqual({ id: s.domainId, fqdn: 'a.example' });

    const only = findingListResponseSchema.parse(
      await (await get('analyst', '/findings?subject=perimeter')).json(),
    );
    expect(only.total).toBe(1);
    expect(only.items[0]!.perimeter).not.toBeNull();
    const dom = findingListResponseSchema.parse(
      await (await get('analyst', '/findings?subject=domain')).json(),
    );
    expect([dom.total, dom.items.length]).toEqual([1, 1]);
    const byTarget = findingListResponseSchema.parse(
      await (await get('analyst', `/findings?perimeterTargetId=${s.targetId}`)).json(),
    );
    expect(byTarget.total).toBe(1);

    const sum = (await (await get('analyst', '/findings/summary')).json()) as { total: number };
    expect(sum.total).toBe(2);
  });

  it('shows detail, advisories, and hides perimeter findings from asset owners', async () => {
    const s = await seed();
    const detail = findingDetailResponseSchema.parse(
      await (await get('viewer', `/findings/${s.perimeterFinding.id}`)).json(),
    );
    expect(detail.finding.perimeter?.targetId).toBe(s.targetId);
    expect(detail.finding.domain).toBeNull();

    await t.db.insert(schema.advisories).values({
      findingId: s.perimeterFinding.id,
      title: 'Restrict RDP',
      summary: 's',
      businessImpact: 'b',
      recommendedActions: ['a'],
      referenceLinks: [],
    });
    const adv = advisoryListResponseSchema.parse(await (await get('viewer', '/advisories')).json());
    expect(adv.total).toBe(1);
    expect(adv.items[0]!.finding.perimeter?.label).toBe('Edge firewall');
    expect(adv.items[0]!.finding.domain).toBeNull();

    const owner = findingListResponseSchema.parse(
      await (await get('asset_owner', '/findings')).json(),
    );
    expect(owner.total).toBe(0);
  });

  it('PATCH status on a perimeter finding returns 200 with perimeter set', async () => {
    const s = await seed();
    const res = await call('analyst', 'PATCH', `/findings/${s.perimeterFinding.id}`, {
      status: 'acknowledged',
      expectedStatus: 'open',
    });
    expect(res.status, await res.clone().text()).toBe(200);
    const body = findingUpdateResponseSchema.parse(await res.json()).finding;
    expect(body.perimeter?.targetId).toBe(s.targetId);
    expect(body.domain).toBeNull();
  });
});

describe('dashboard, search, reports, exports', () => {
  it('dashboard remediation queue has both subjects', async () => {
    const s = await seed();
    const dash = dashboardResponseSchema.parse(await (await get('viewer', '/dashboard')).json());
    expect(dash.topRemediation).toHaveLength(2);
    const p = dash.topRemediation.find((r) => r.perimeter)!;
    expect(p.perimeter?.targetId).toBe(s.targetId);
    expect(p.domain).toBeNull();
    expect(dash.topRemediation.find((r) => r.domain)!.perimeter).toBeNull();
  });

  it('search by IP finds the perimeter finding', async () => {
    const s = await seed();
    const res = searchResponseSchema.parse(await (await get('viewer', '/search?q=8.8.8.8')).json());
    expect(res.findings.map((f) => f.id)).toEqual([s.perimeterFinding.id]);
    expect(res.findings[0]!.perimeter?.groupName).toBe('HQ');
    const byTitle = searchResponseSchema.parse(
      await (await get('viewer', '/search?q=Domain%20finding')).json(),
    );
    expect(byTitle.findings[0]!.domain?.fqdn).toBe('a.example');
  });

  it('report summary lists the target and accepted risks keep their subject', async () => {
    const s = await seed();
    await t.db
      .update(schema.findings)
      .set({
        status: 'accepted_risk',
        acceptedRiskReason: 'r',
        acceptedRiskApprovedBy: await ensureUser(t, 'admin'),
        acceptedRiskReviewAt: new Date('2026-12-20T00:00:00Z'),
      })
      .where(eq(schema.findings.id, s.perimeterFinding.id));
    const sum = reportSummaryResponseSchema.parse(
      await (await get('analyst', '/reports/summary')).json(),
    );
    expect(sum.findings.open).toBe(2);
    expect(sum.topDomains.map((d) => d.domain.fqdn)).toEqual(['a.example']);
    expect(sum.topPerimeterTargets).toEqual([
      expect.objectContaining({
        target: { targetId: s.targetId, label: 'Edge firewall' },
        openFindings: 1,
        riskTotal: 90,
      }),
    ]);
    expect(sum.acceptedRisksDue).toHaveLength(1);
    expect(sum.acceptedRisksDue[0]!.perimeter?.targetId).toBe(s.targetId);
  });

  it('monthly report lists the perimeter finding and target', async () => {
    const s = await seed();
    const r = await buildMonthlyReport(t.db, '2026-11', clock);
    expect(r.topFindings).toHaveLength(2);
    expect(r.topFindings.find((f) => f.perimeter)?.perimeter?.targetId).toBe(s.targetId);
    expect(r.topPerimeterTargets).toEqual([
      expect.objectContaining({ target: { targetId: s.targetId, label: 'Edge firewall' } }),
    ]);
    expect(r.topDomains.map((d) => d.domain.fqdn)).toEqual(['a.example']);
  });

  it('findings CSV has subject_type and perimeter_target columns', async () => {
    await seed();
    const text = await (await get('analyst', '/reports/findings.csv')).text();
    const lines = text
      .replace(new RegExp(`^${String.fromCharCode(0xfeff)}`), '')
      .trim()
      .split('\r\n');
    const header = lines[0]!.split(',');
    const col = (line: string, name: string) => line.split(',')[header.indexOf(name)];
    expect(lines).toHaveLength(3);
    const p = lines.find((l) => l.includes('RDP exposed'))!;
    expect(col(p, 'subject_type')).toBe('perimeter');
    expect(col(p, 'perimeter_target')).toBe('Edge firewall');
    expect(col(p, 'domain')).toBe('');
    const d = lines.find((l) => l.includes('Domain finding'))!;
    expect(col(d, 'subject_type')).toBe('domain');
    expect(col(d, 'domain')).toBe('a.example');
  });

  it('advisories CSV export includes the perimeter finding', async () => {
    const s = await seed();
    await t.db.insert(schema.advisories).values({
      findingId: s.perimeterFinding.id,
      title: 'Restrict RDP',
      summary: 's',
      businessImpact: 'b',
      recommendedActions: ['a'],
      referenceLinks: [],
    });
    const res = await call('analyst', 'GET', '/exports/advisories.csv');
    expect(res.status, await res.clone().text()).toBe(200);
    expect(await res.text()).toContain('Restrict RDP');
  });

  it('security score ignores perimeter findings', async () => {
    const s = await seed();
    const scores = await computeDomainScores(t.db, clock, [s.domainId]);
    const withPerimeter = scores.get(s.domainId);
    await t.db.delete(schema.findings).where(eq(schema.findings.id, s.perimeterFinding.id));
    const without = (await computeDomainScores(t.db, clock, [s.domainId])).get(s.domainId);
    expect(withPerimeter).toEqual(without);
    expect((await computeDomainScores(t.db, clock)).size).toBeLessThanOrEqual(1);
  });
});

describe('POST /findings/:id/reassess on a perimeter finding', () => {
  async function approve() {
    await t.db.insert(schema.approvedNetworks).values({
      cidr: '8.8.8.0/24',
      label: 'Office',
      reason: 'test',
      createdAt: clock,
      expiresAt: new Date('2027-06-01T00:00:00Z'),
    });
  }

  it('queues a quick perimeter scan for a curated port, limited to the finding IP, and reuses it', async () => {
    const s = await seed('8.8.8.8:3389');
    await approve();
    const res = await call(
      'analyst',
      'POST',
      `/findings/${s.perimeterFinding.id}/reassess`,
      undefined,
      ACTIVE_ON,
    );
    expect(res.status, await res.clone().text()).toBe(201);
    const first = findingReassessResponseSchema.parse(await res.json());
    expect(first).toMatchObject({ profile: 'perimeter_quick', created: true });
    const [job] = await t.db.select().from(schema.scanJobs);
    expect(job).toMatchObject({ jobType: 'perimeter', perimeterTargetId: s.targetId });
    const targets = await t.db.select().from(schema.scanJobTargets);
    expect(targets.map((x) => x.targetIp)).toEqual(['8.8.8.8']);

    const again = await call(
      'analyst',
      'POST',
      `/findings/${s.perimeterFinding.id}/reassess`,
      undefined,
      ACTIVE_ON,
    );
    expect(again.status).toBe(200);
    expect(findingReassessResponseSchema.parse(await again.json())).toEqual({
      scanJobId: first.scanJobId,
      profile: 'perimeter_quick',
      created: false,
    });
  });

  it('uses a full sweep for a port outside the quick list', async () => {
    const s = await seed('8.8.8.8:54321');
    await approve();
    const res = await call(
      'analyst',
      'POST',
      `/findings/${s.perimeterFinding.id}/reassess`,
      undefined,
      ACTIVE_ON,
    );
    expect(res.status, await res.clone().text()).toBe(201);
    expect(findingReassessResponseSchema.parse(await res.json()).profile).toBe('perimeter_full');
  });

  it('is refused while active scanning is off', async () => {
    const s = await seed();
    await approve();
    const res = await call('analyst', 'POST', `/findings/${s.perimeterFinding.id}/reassess`);
    expect(res.status).toBe(409);
    expect(await t.db.select().from(schema.scanJobs)).toHaveLength(0);
  });
});
