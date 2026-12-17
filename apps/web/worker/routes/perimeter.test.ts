// @vitest-environment node
import { schema } from '@exdomainvault/database';
import { createTestDatabase, type TestDatabase } from '@exdomainvault/database/testing';
import {
  errorResponseSchema,
  perimeterTargetDetailSchema,
  perimeterTargetSchema,
  type Role,
} from '@exdomainvault/shared';
import { eq } from 'drizzle-orm';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { ensureUser, harness, userCall } from '../testing/harness.ts';

let t: TestDatabase;
let clock: Date;
const h = harness(
  () => t,
  () => clock,
);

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
  await t.db.delete(schema.domains);
  await t.db.delete(schema.approvedNetworks);
  await t.db.delete(schema.auditLogs);
});
afterEach(() => vi.restoreAllMocks());

const call = (role: Role, method: string, path: string, body?: unknown) =>
  userCall(h, t, role, method, path, body);

async function expectError(res: Response, status: number, code: string) {
  expect(res.status).toBe(status);
  const body = errorResponseSchema.parse(await res.json());
  expect(body.error.code).toBe(code);
  return body.error;
}

async function approve(cidr = '8.8.8.0/24') {
  const [row] = await t.db
    .insert(schema.approvedNetworks)
    .values({
      cidr,
      label: 'Office',
      reason: 'test',
      createdAt: clock,
      expiresAt: new Date('2027-06-01T00:00:00Z'),
    })
    .returning();
  return row!;
}

async function makeGroup() {
  const res = await call('admin', 'POST', '/perimeter/groups', { name: 'HQ' });
  expect(res.status).toBe(201);
  return ((await res.json()) as { id: string }).id;
}

async function makeTarget(groupId: string, cidr = '8.8.8.10') {
  const res = await call('admin', 'POST', '/perimeter/targets', {
    groupId,
    cidr,
    label: 'Gateway',
    criticality: 'high',
  });
  return res;
}

const actions = async () => (await t.db.select().from(schema.auditLogs)).map((a) => a.action);

describe('groups', () => {
  it('creates, lists, renames and deletes a group; refuses delete with targets', async () => {
    const id = await makeGroup();
    const list = (await (await call('viewer', 'GET', '/perimeter/groups')).json()) as {
      items: { id: string; targetCount: number }[];
    };
    expect(list.items).toHaveLength(1);
    expect(list.items[0]!.targetCount).toBe(0);
    const patched = await call('admin', 'PATCH', `/perimeter/groups/${id}`, {
      name: 'Head office',
    });
    expect(patched.status).toBe(200);
    await approve();
    expect((await makeTarget(id)).status).toBe(201);
    await expectError(await call('admin', 'DELETE', `/perimeter/groups/${id}`), 409, 'conflict');
    await t.db.delete(schema.perimeterTargets);
    expect((await call('admin', 'DELETE', `/perimeter/groups/${id}`)).status).toBe(204);
    expect(await actions()).toEqual(
      expect.arrayContaining([
        'perimeter.group_created',
        'perimeter.group_updated',
        'perimeter.group_deleted',
      ]),
    );
  });

  it('analyst cannot manage groups', async () => {
    await expectError(
      await call('analyst', 'POST', '/perimeter/groups', { name: 'X' }),
      403,
      'forbidden',
    );
  });
});

describe('targets', () => {
  it('admin creates a covered target (201) and audits it', async () => {
    await approve();
    const g = await makeGroup();
    const res = await makeTarget(g);
    expect(res.status).toBe(201);
    const target = perimeterTargetSchema.parse(await res.json());
    expect(target.cidr).toBe('8.8.8.10/32');
    expect(target.coverage?.cidr).toBe('8.8.8.0/24');
    expect(target.addressCount).toBe(1);
    expect(await actions()).toContain('perimeter.target_created');
  });

  it('refuses uncovered, private, too-broad and overlapping targets', async () => {
    await approve();
    const g = await makeGroup();
    const e = await expectError(await makeTarget(g, '9.9.9.5'), 409, 'not_covered');
    expect(e.code).toBe('not_covered');
    await expectError(await makeTarget(g, '10.0.0.0/24'), 400, 'validation_failed');
    await expectError(await makeTarget(g, '8.8.8.0/23'), 400, 'validation_failed');
    await expectError(await makeTarget(g, '2606:4700::/64'), 400, 'validation_failed');
    expect((await makeTarget(g, '8.8.8.0/25')).status).toBe(201);
    await expectError(await makeTarget(g, '8.8.8.10'), 409, 'conflict');
  });

  it('rejects a CIDR with host bits set instead of widening it', async () => {
    await approve();
    const g = await makeGroup();
    const err = await expectError(await makeTarget(g, '8.8.8.5/24'), 400, 'validation_failed');
    expect(JSON.stringify(err.details)).toContain('8.8.8.0/24');
    expect((await makeTarget(g, '8.8.8.0/24')).status).toBe(201);
  });

  it('permissions: analyst cannot create, viewer and asset_owner can read', async () => {
    await approve();
    const g = await makeGroup();
    const res = await call('analyst', 'POST', '/perimeter/targets', {
      groupId: g,
      cidr: '8.8.8.10',
      label: 'x',
      criticality: 'low',
    });
    await expectError(res, 403, 'forbidden');
    expect((await makeTarget(g)).status).toBe(201);
    expect((await call('viewer', 'GET', '/perimeter/targets')).status).toBe(200);
    expect((await call('asset_owner', 'GET', '/perimeter/targets')).status).toBe(200);
  });

  it('shows coverage null once the approved network is revoked', async () => {
    const net = await approve();
    const g = await makeGroup();
    const target = perimeterTargetSchema.parse(await (await makeTarget(g)).json());
    await t.db
      .update(schema.approvedNetworks)
      .set({ revokedAt: clock, revokeReason: 'test' })
      .where(eq(schema.approvedNetworks.id, net.id));
    const detail = perimeterTargetDetailSchema.parse(
      await (await call('viewer', 'GET', `/perimeter/targets/${target.id}`)).json(),
    );
    expect(detail.target.coverage).toBeNull();
    expect(detail.ports).toEqual([]);
    expect(detail.target.lastFullSweepAt).toBeNull();
    expect(detail.target.openPorts).toBe(0);
  });

  it('disabling stops queued jobs and re-enabling re-checks coverage', async () => {
    const net = await approve();
    const g = await makeGroup();
    const target = perimeterTargetSchema.parse(await (await makeTarget(g)).json());
    const [job] = await t.db
      .insert(schema.scanJobs)
      .values({
        jobType: 'perimeter',
        profile: 'perimeter_quick',
        perimeterTargetId: target.id,
        status: 'queued',
        scopeSnapshot: { version: 1, kind: 'perimeter' },
      })
      .returning();
    const off = await call('admin', 'PATCH', `/perimeter/targets/${target.id}`, { enabled: false });
    expect(off.status).toBe(200);
    const [after] = await t.db
      .select()
      .from(schema.scanJobs)
      .where(eq(schema.scanJobs.id, job!.id));
    expect(after!.status).toBe('cancelled');
    expect(await actions()).toContain('perimeter.target_disabled');
    await t.db
      .update(schema.approvedNetworks)
      .set({ revokedAt: clock, revokeReason: 'test' })
      .where(eq(schema.approvedNetworks.id, net.id));
    await expectError(
      await call('admin', 'PATCH', `/perimeter/targets/${target.id}`, { enabled: true }),
      409,
      'not_covered',
    );
  });
});

describe('supersede', () => {
  async function domainFinding(component: string) {
    const [d] = await t.db
      .insert(schema.domains)
      .values({ fqdn: `example-${component.length}.test`, rootDomain: 'example.test' } as never)
      .onConflictDoNothing()
      .returning();
    const domainId = d?.id ?? (await t.db.select().from(schema.domains))[0]!.id;
    const [f] = await t.db
      .insert(schema.findings)
      .values({
        domainId,
        hostname: 'host.example.test',
        component,
        category: 'exposure',
        ruleId: 'EXP-002',
        ruleVersion: 1,
        fingerprint: `EXP-002|${domainId}|${component}`,
        title: 'Synthetic',
        description: 'Synthetic',
        severity: 'high',
        confidence: 'high',
        riskScore: 50,
        riskInputs: {},
        evidence: {},
        firstSeenAt: clock,
        lastSeenAt: clock,
      })
      .returning();
    return f!.id;
  }

  it('creating a target resolves in-range domain EXP findings only', async () => {
    await approve();
    const inside = await domainFinding('8.8.8.10:3389');
    const outside = await domainFinding('9.9.9.5:3389');
    const g = await makeGroup();
    const target = perimeterTargetSchema.parse(await (await makeTarget(g)).json());

    const [a] = await t.db.select().from(schema.findings).where(eq(schema.findings.id, inside));
    const [b] = await t.db.select().from(schema.findings).where(eq(schema.findings.id, outside));
    expect(a!.status).toBe('resolved');
    expect(a!.resolvedAt).toEqual(clock);
    expect(b!.status).toBe('open');
    const history = await t.db
      .select()
      .from(schema.findingStatusHistory)
      .where(eq(schema.findingStatusHistory.findingId, inside));
    expect(history).toHaveLength(1);
    expect(history[0]!.reason).toBe('superseded_by_perimeter');
    expect(history[0]!.note).toBe(`Now monitored by perimeter target ${target.id}`);
    expect(await actions()).toContain('finding.superseded');
  });

  it('clears accepted-risk fields of a superseded finding (M2)', async () => {
    await approve();
    const id = await domainFinding('8.8.8.10:22');
    const approver = await ensureUser(t, 'admin');
    await t.db
      .update(schema.findings)
      .set({
        status: 'accepted_risk',
        acceptedRiskReason: 'Bastion',
        acceptedRiskApprovedBy: approver,
        acceptedRiskReviewAt: new Date('2027-03-01T00:00:00.000Z'),
      })
      .where(eq(schema.findings.id, id));
    const g = await makeGroup();
    await makeTarget(g);
    const [f] = await t.db.select().from(schema.findings).where(eq(schema.findings.id, id));
    expect(f).toMatchObject({
      status: 'resolved',
      acceptedRiskReason: null,
      acceptedRiskApprovedBy: null,
      acceptedRiskReviewAt: null,
    });
  });
});

describe('expected ports', () => {
  async function setup() {
    await approve();
    const g = await makeGroup();
    return perimeterTargetSchema.parse(await (await makeTarget(g, '8.8.8.0/28')).json());
  }
  const body = (over: Record<string, unknown> = {}) => ({
    ip: '8.8.8.10',
    port: 443,
    note: 'Public web server',
    reviewBy: '2027-03-01',
    ...over,
  });

  it('analyst adds, duplicate refused, then revoke allows re-adding', async () => {
    const target = await setup();
    const url = `/perimeter/targets/${target.id}/expected-ports`;
    const res = await call('analyst', 'POST', url, body());
    expect(res.status).toBe(201);
    const { id } = (await res.json()) as { id: string };
    await expectError(await call('analyst', 'POST', url, body()), 409, 'conflict');
    await expectError(await call('viewer', 'POST', url, body({ port: 80 })), 403, 'forbidden');
    const rev = await call('analyst', 'POST', `/perimeter/expected-ports/${id}/revoke`, {
      reason: 'No longer expected',
    });
    expect(rev.status).toBe(204);
    expect((await call('analyst', 'POST', url, body())).status).toBe(201);
    const a = await actions();
    expect(a).toContain('perimeter.expected_port_added');
    expect(a).toContain('perimeter.expected_port_revoked');
  });

  it('validates address within target and the review date', async () => {
    const target = await setup();
    const url = `/perimeter/targets/${target.id}/expected-ports`;
    await expectError(
      await call('admin', 'POST', url, body({ ip: '8.8.8.200' })),
      400,
      'validation_failed',
    );
    await expectError(
      await call('admin', 'POST', url, body({ reviewBy: '2028-03-01' })),
      400,
      'validation_failed',
    );
    await expectError(
      await call('admin', 'POST', url, body({ reviewBy: '2026-12-01' })),
      400,
      'validation_failed',
    );
  });

  it('detail shows an open port with its expected marking and the last full sweep', async () => {
    const target = await setup();
    const url = `/perimeter/targets/${target.id}/expected-ports`;
    await call('admin', 'POST', url, body());
    const done = new Date('2026-12-16T03:00:00.000Z');
    const [job] = await t.db
      .insert(schema.scanJobs)
      .values({
        jobType: 'perimeter',
        profile: 'perimeter_full',
        perimeterTargetId: target.id,
        status: 'succeeded',
        scopeSnapshot: { version: 1, kind: 'perimeter' },
        createdAt: done,
        completedAt: done,
      })
      .returning();
    await t.db.insert(schema.portObservations).values([
      {
        resultId: 'r1',
        scanJobId: job!.id,
        observedAt: done,
        checker: 'tcp_ports',
        checkerVersion: '1',
        resultStatus: 'success',
        ipAddress: '8.8.8.10',
        port: 443,
        state: 'open',
        service: 'https',
        evidence: { product: 'nginx', version: '1.25.3' },
      },
      {
        resultId: 'r2',
        scanJobId: job!.id,
        observedAt: done,
        checker: 'tcp_ports',
        checkerVersion: '1',
        resultStatus: 'success',
        ipAddress: '8.8.8.10',
        port: 3389,
        state: 'open',
        service: 'ms-wbt-server',
      },
    ]);
    // "Last full sweep" is the latest successful port_sweep summary.
    await t.db.insert(schema.portSweepObservations).values({
      resultId: 'r3',
      scanJobId: job!.id,
      observedAt: done,
      checker: 'tcp_ports',
      checkerVersion: '1',
      resultStatus: 'success',
      ipAddress: '8.8.8.10',
      portFrom: 1,
      portTo: 65535,
      open: 2,
      closed: 0,
      filtered: 65533,
    });
    const detail = perimeterTargetDetailSchema.parse(
      await (await call('viewer', 'GET', `/perimeter/targets/${target.id}`)).json(),
    );
    expect(detail.target.lastFullSweepAt).toBe(done.toISOString());
    expect(detail.target.openPorts).toBe(2);
    expect(detail.target.unexpectedOpenPorts).toBe(1);
    expect(detail.ports.map((p) => p.port)).toEqual([443, 3389]);
    expect(detail.ports[0]!.expected?.note).toBe('Public web server');
    expect(detail.ports[1]!.expected).toBeNull();
    expect(detail.ports[0]).toMatchObject({ product: 'nginx', version: '1.25.3' });
    expect(detail.ports[1]).toMatchObject({ product: null, version: null });
    expect(detail.recentScans).toHaveLength(1);
    expect(detail.recentScans[0]!.perimeterTarget?.id).toBe(target.id);
  });
});
