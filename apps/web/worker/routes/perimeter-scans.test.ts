// @vitest-environment node
import { schema } from '@exdomainvault/database';
import { createTestDatabase, type TestDatabase } from '@exdomainvault/database/testing';
import {
  claimResponseSchema,
  errorResponseSchema,
  isPerimeterSnapshot,
  workerCredentialCreatedResponseSchema,
  type ClaimedJob,
  type DomainScopeSnapshot,
  type Role,
} from '@exdomainvault/shared';
import { and, eq } from 'drizzle-orm';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  fullSweepWeekday,
  perimeterAddresses,
  schedulePerimeterScans,
} from '../services/perimeter-scans.ts';
import {
  ensureUser,
  generateWorkerKey,
  harness,
  userCall,
  workerCall,
  type TestWorkerKey,
} from '../testing/harness.ts';

/*
 * Addresses: the brief's examples use 203.0.113.0/24, a documentation range that the scope
 * validator (correctly) refuses everywhere; 8.8.8.0/24 is the public test range the rest of the
 * suite uses for approved networks.
 */

let t: TestDatabase;
let clock: Date;
const h = harness(
  () => t,
  () => clock,
);

const ACTIVE_ON = { ACTIVE_SCANNING_ENABLED: 'true' };
const POLICY_ON = { activeScanningEnabled: true };

beforeAll(async () => {
  t = await createTestDatabase();
}, 30_000);
afterAll(async () => {
  await t?.close();
});

beforeEach(async () => {
  vi.spyOn(console, 'log').mockImplementation(() => {});
  vi.spyOn(console, 'warn').mockImplementation(() => {});
  // A Thursday (getUTCDay() === 4).
  clock = new Date('2026-12-17T10:00:00.000Z');
  await t.db.delete(schema.findings);
  await t.db.delete(schema.scanJobs);
  await t.db.delete(schema.perimeterTargets);
  await t.db.delete(schema.perimeterGroups);
  await t.db.delete(schema.assets);
  await t.db.delete(schema.domains);
  await t.db.delete(schema.workerRegistry);
  await t.db.delete(schema.approvedNetworks);
  await t.db.delete(schema.auditLogs);
});
afterEach(() => vi.restoreAllMocks());

const call = (role: Role, method: string, path: string, body?: unknown) =>
  userCall(h, t, role, method, path, body, ACTIVE_ON);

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

let groupId: string | null = null;
async function makeTarget(cidr: string): Promise<string> {
  if (!groupId || (await t.db.select().from(schema.perimeterGroups)).length === 0) {
    const g = await call('admin', 'POST', '/perimeter/groups', { name: 'HQ' });
    expect(g.status).toBe(201);
    groupId = ((await g.json()) as { id: string }).id;
  }
  const res = await call('admin', 'POST', '/perimeter/targets', {
    groupId,
    cidr,
    label: `Range ${cidr}`,
    criticality: 'high',
  });
  expect(res.status).toBe(201);
  return ((await res.json()) as { id: string }).id;
}

let workerSeq = 0;
async function registerWorker() {
  const key = await generateWorkerKey();
  const reg = await call('admin', 'POST', '/workers', {
    name: `perim-${workerSeq++}`,
    publicKey: key.publicKey,
  });
  expect(reg.status).toBe(201);
  return { key, keyId: workerCredentialCreatedResponseSchema.parse(await reg.json()).credentialId };
}

type W = { key: TestWorkerKey; keyId: string };

async function claim(w: W): Promise<ClaimedJob | null> {
  const res = await workerCall(h, w.key, w.keyId, 'claim', {}, { now: clock, envExtra: ACTIVE_ON });
  expect(res.status).toBe(200);
  return claimResponseSchema.parse(await res.json()).job;
}

const requestScan = (targetId: string, mode: 'quick' | 'full', role: Role = 'analyst') =>
  call(role, 'POST', `/perimeter/targets/${targetId}/scans`, { mode });

const iso = () => clock.toISOString();
const base = (targetId: string) => ({
  targetId,
  observedAt: iso(),
  checkerVersion: '0.3.0',
  resultStatus: 'success',
  evidence: {},
});
const portObs = (targetId: string, ip: string, port = 443) => ({
  kind: 'port',
  ...base(targetId),
  ipAddress: ip,
  port,
  protocol: 'tcp',
  state: 'open',
  service: 'https',
});
const sweepObs = (targetId: string, ip: string) => ({
  kind: 'port_sweep',
  ...base(targetId),
  ipAddress: ip,
  protocol: 'tcp',
  portFrom: 1,
  portTo: 65535,
  open: 1,
  closed: 0,
  filtered: 65534,
  synProxySuspected: false,
});
const httpObs = (targetId: string, ip: string, url: string) => ({
  kind: 'http',
  ...base(targetId),
  url,
  ipAddress: ip,
  statusCode: 200,
  finalUrl: null,
  redirectCount: 0,
  hstsEnabled: null,
});
const tlsObs = (targetId: string, ip: string, port = 443) => ({
  kind: 'tls',
  ...base(targetId),
  hostname: ip,
  ipAddress: ip,
  port,
  protocolVersion: 'TLSv1.3',
  notBefore: null,
  notAfter: null,
  issuer: null,
  subject: null,
  subjectAltNames: [],
  fingerprintSha256: null,
  hostnameMatches: null,
});

const submit = (w: W, job: ClaimedJob, resultId: string, observations: unknown[]) =>
  workerCall(
    h,
    w.key,
    w.keyId,
    'results',
    {
      jobId: job.id,
      attempt: job.attempt,
      resultId: `result-${resultId}`.replace(/[^A-Za-z0-9_-]/g, '_'),
      targets: [],
      observations,
      complete: false,
    },
    { now: clock, envExtra: ACTIVE_ON },
  );

const actions = async () => (await t.db.select().from(schema.auditLogs)).map((a) => a.action);

describe('helpers', () => {
  it('enumerates every address of a target', () => {
    expect(perimeterAddresses('8.8.8.10/32')).toEqual(['8.8.8.10']);
    const range = perimeterAddresses('8.8.8.0/24');
    expect(range).toHaveLength(256);
    expect(range[0]).toBe('8.8.8.0');
    expect(range[255]).toBe('8.8.8.255');
    expect(perimeterAddresses('2606:4700::1111/128')).toEqual(['2606:4700::1111']);
    expect(() => perimeterAddresses('8.8.0.0/16')).toThrow();
  });

  it('assigns each address a stable weekday', () => {
    for (const ip of perimeterAddresses('8.8.8.0/25')) {
      const d = fullSweepWeekday(ip);
      expect(d).toBeGreaterThanOrEqual(0);
      expect(d).toBeLessThan(7);
      expect(fullSweepWeekday(ip)).toBe(d);
    }
    // FNV-1a 32-bit of "a" is 0xe40c292c.
    expect(fullSweepWeekday('a')).toBe(0xe40c292c % 7);
  });
});

describe('POST /perimeter/targets/:id/scans', () => {
  it('queues a full sweep with one target per address; a second request is 409', async () => {
    await approve();
    const id = await makeTarget('8.8.8.0/28');
    const res = await requestScan(id, 'full');
    expect(res.status).toBe(202);
    const { id: jobId } = (await res.json()) as { id: string };
    const [job] = await t.db.select().from(schema.scanJobs).where(eq(schema.scanJobs.id, jobId));
    expect(job).toMatchObject({
      jobType: 'perimeter',
      profile: 'perimeter_full',
      perimeterTargetId: id,
      domainId: null,
      priority: 200,
    });
    const snapshot = job!.scopeSnapshot as { kind: string; addresses: string[] };
    expect(snapshot.kind).toBe('perimeter');
    expect(snapshot.addresses).toHaveLength(16);
    const targets = await t.db
      .select()
      .from(schema.scanJobTargets)
      .where(eq(schema.scanJobTargets.scanJobId, jobId));
    expect(targets).toHaveLength(16);
    expect(targets.every((x) => x.targetHostname === x.targetIp && x.assetId === null)).toBe(true);
    expect(await actions()).toContain('scan.requested');

    await expectError(await requestScan(id, 'full'), 409, 'conflict');
    // A quick scan is a different profile: allowed alongside.
    expect((await requestScan(id, 'quick')).status).toBe(202);
  });

  it('refuses viewers, the kill switch, disabled and uncovered targets', async () => {
    const net = await approve();
    const id = await makeTarget('8.8.8.10');
    await expectError(await requestScan(id, 'quick', 'viewer'), 403, 'forbidden');
    await expectError(
      await userCall(h, t, 'analyst', 'POST', `/perimeter/targets/${id}/scans`, { mode: 'quick' }),
      409,
      'conflict',
    );
    await t.db
      .update(schema.approvedNetworks)
      .set({ revokedAt: clock, revokedBy: null, revokeReason: 'test' })
      .where(eq(schema.approvedNetworks.id, net.id));
    await expectError(await requestScan(id, 'quick'), 409, 'not_covered');
    await approve();
    await t.db
      .update(schema.perimeterTargets)
      .set({ enabled: false, disabledAt: clock })
      .where(eq(schema.perimeterTargets.id, id));
    await expectError(await requestScan(id, 'quick'), 409, 'conflict');
    await expectError(await requestScan(crypto.randomUUID(), 'quick'), 404, 'not_found');
  });
});

describe('claim and ingestion', () => {
  it('claims the perimeter snapshot; refuses after the network lapses', async () => {
    const net = await approve();
    const id = await makeTarget('8.8.8.0/28');
    expect((await requestScan(id, 'full')).status).toBe(202);
    const w = await registerWorker();
    const job = (await claim(w))!;
    expect(isPerimeterSnapshot(job.snapshot)).toBe(true);
    expect(job.snapshot.approvedNetworks).toEqual(['8.8.8.0/24']);
    expect(job.targets).toHaveLength(16);
    expect(job.targets.every((x) => x.hostname === x.ip)).toBe(true);

    // A second job, then the approval expires before it is claimed.
    expect((await requestScan(id, 'quick')).status).toBe(202);
    // Lapses: the approval's review date passes.
    clock = new Date(net.expiresAt.getTime() + 1000);
    expect(await claim(w)).toBeNull();
    const [quick] = await t.db
      .select()
      .from(schema.scanJobs)
      .where(eq(schema.scanJobs.profile, 'perimeter_quick'));
    expect(quick).toMatchObject({ status: 'cancelled', errorCode: 'network_not_approved' });
    const refused = await t.db
      .select()
      .from(schema.auditLogs)
      .where(eq(schema.auditLogs.action, 'scan.refused'));
    expect(refused.map((r) => r.resourceId)).toEqual([quick!.id]);

    // The held full job is told to stop at its next heartbeat, with no networks left.
    const hb = await workerCall(
      h,
      w.key,
      w.keyId,
      'heartbeat',
      { jobId: job.id, attempt: job.attempt },
      { now: clock, envExtra: ACTIVE_ON },
    );
    expect(await hb.json()).toMatchObject({ cancelRequested: true, approvedNetworks: [] });
  });

  it('refuses a job whose target was disabled', async () => {
    await approve();
    const id = await makeTarget('8.8.8.10');
    expect((await requestScan(id, 'quick')).status).toBe(202);
    await t.db
      .update(schema.perimeterTargets)
      .set({ enabled: false, disabledAt: clock })
      .where(eq(schema.perimeterTargets.id, id));
    const w = await registerWorker();
    expect(await claim(w)).toBeNull();
    const [job] = await t.db.select().from(schema.scanJobs);
    expect(job).toMatchObject({ status: 'cancelled', errorCode: 'perimeter_target_missing' });
  });

  it('stores in-scope port, port_sweep, http and tls evidence; rejects anything else', async () => {
    await approve();
    const id = await makeTarget('8.8.8.0/28');
    expect((await requestScan(id, 'full')).status).toBe(202);
    const w = await registerWorker();
    const job = (await claim(w))!;
    const tid = (ip: string) => job.targets.find((x) => x.ip === ip)!.id;
    const ip = '8.8.8.10';

    const ok = await submit(w, job, 'r-1', [
      portObs(tid(ip), ip, 8443),
      sweepObs(tid(ip), ip),
      httpObs(tid(ip), ip, 'https://8.8.8.10:8443/'),
      tlsObs(tid(ip), ip, 8443),
    ]);
    expect(ok.status).toBe(200);
    expect(await t.db.select().from(schema.portObservations)).toHaveLength(1);
    const [sweep] = await t.db.select().from(schema.portSweepObservations);
    expect(sweep).toMatchObject({
      ipAddress: ip,
      portFrom: 1,
      portTo: 65535,
      open: 1,
      assetId: null,
      scanJobId: job.id,
    });
    expect(await t.db.select().from(schema.httpObservations)).toHaveLength(1);
    const [tls] = await t.db.select().from(schema.tlsObservations);
    expect(tls).toMatchObject({ hostname: ip, ipAddress: ip, port: 8443 });

    const rejected: [string, unknown][] = [
      ['another IP of the range', portObs(tid(ip), '8.8.8.11')],
      ['an IP outside the range', portObs(tid(ip), '8.8.8.200')],
      ['a hostname URL', httpObs(tid(ip), ip, 'https://example.com/')],
      ['another IP in the URL', httpObs(tid(ip), ip, 'https://8.8.8.11:443/')],
      [
        'a final URL on another host',
        { ...httpObs(tid(ip), ip, 'https://8.8.8.10:8443/'), finalUrl: 'https://example.com/' },
      ],
      [
        'a final URL on another IP',
        { ...httpObs(tid(ip), ip, 'https://8.8.8.10:8443/'), finalUrl: 'https://8.8.8.11:8443/' },
      ],
      ['a non-canonical IP URL', httpObs(tid(ip), ip, 'https://008.8.8.10/')],
      ['a TLS hostname', { ...tlsObs(tid(ip), ip), hostname: 'example.com' }],
      ['a sweep of another IP', sweepObs(tid(ip), '8.8.8.11')],
      [
        'a dns observation',
        {
          kind: 'dns',
          ...base(tid(ip)),
          hostname: 'example.com',
          recordType: 'A',
          ttl: 60,
          values: [],
        },
      ],
    ];
    let n = 2;
    for (const [label, o] of rejected) {
      const res = await submit(w, job, `r-${n++}`, [o]);
      expect(res.status, label).toBe(400);
      const error = errorResponseSchema.parse(await res.json()).error;
      expect(error.code).toBe('validation_failed');
      expect(error.details?.[0]?.path, label).toMatch(/^observations\.0\./);
    }
    expect(await t.db.select().from(schema.portObservations)).toHaveLength(1);
  });

  it('quick scans accept only listed ports; IPv6 targets take bracketed URLs and IP hostnames', async () => {
    await approve('2606:4700::/32');
    const id = await makeTarget('2606:4700::1111');
    expect((await requestScan(id, 'quick')).status).toBe(202);
    const w = await registerWorker();
    const job = (await claim(w))!;
    const ip = '2606:4700::1111';
    const tid = job.targets[0]!.id;
    expect(job.targets[0]).toMatchObject({ hostname: ip, ip });

    const ok = await submit(w, job, 'v6-1', [
      portObs(tid, ip, 443),
      httpObs(tid, ip, 'https://[2606:4700::1111]:443/'),
      tlsObs(tid, ip, 443),
    ]);
    expect(ok.status).toBe(200);
    expect(await t.db.select().from(schema.tlsObservations)).toHaveLength(1);

    for (const [label, o] of [
      ['an unlisted port', portObs(tid, ip, 12345)],
      ['a sweep in a quick job', sweepObs(tid, ip)],
      ['an unbracketed v6 URL', httpObs(tid, ip, 'https://2606:4700::1111/')],
    ] as const) {
      const res = await submit(w, job, `v6-${label}`, [o]);
      expect(res.status, label).toBe(400);
      const error = errorResponseSchema.parse(await res.json()).error;
      expect(error.details?.[0]?.path, label).toMatch(/^observations\.0\./);
    }
  });
});

describe('schedulePerimeterScans', () => {
  it('queues a quick job and a weekday share of the full sweep per target, once a day', async () => {
    await approve();
    const id = await makeTarget('8.8.8.0/25');
    expect(await schedulePerimeterScans(t.db, clock, POLICY_ON)).toBe(2);
    const jobs = await t.db.select().from(schema.scanJobs);
    expect(jobs.map((j) => j.profile).sort()).toEqual(['perimeter_full', 'perimeter_quick']);
    expect(jobs.every((j) => j.priority === 230 && j.perimeterTargetId === id)).toBe(true);
    const full = jobs.find((j) => j.profile === 'perimeter_full')!;
    const addresses = (full.scopeSnapshot as { addresses: string[]; trigger: string }).addresses;
    expect((full.scopeSnapshot as { trigger: string }).trigger).toBe('schedule');
    expect(addresses.length).toBeGreaterThan(0);
    expect(addresses.every((a) => fullSweepWeekday(a) === clock.getUTCDay())).toBe(true);
    const quick = jobs.find((j) => j.profile === 'perimeter_quick')!;
    expect((quick.scopeSnapshot as { addresses: string[] }).addresses).toHaveLength(128);

    // Same day again (even once the jobs finished): nothing new.
    await t.db.update(schema.scanJobs).set({ status: 'succeeded', completedAt: clock });
    clock = new Date(clock.getTime() + 3600_000);
    expect(await schedulePerimeterScans(t.db, clock, POLICY_ON)).toBe(0);
  });

  it('sweeps every address of a /25 exactly once over 7 consecutive days', async () => {
    await approve();
    await makeTarget('8.8.8.0/25');
    const swept = new Map<string, number>();
    for (let day = 0; day < 7; day++) {
      await schedulePerimeterScans(t.db, clock, POLICY_ON);
      const full = await t.db
        .select()
        .from(schema.scanJobs)
        .where(
          and(eq(schema.scanJobs.profile, 'perimeter_full'), eq(schema.scanJobs.status, 'queued')),
        );
      for (const j of full) {
        for (const a of (j.scopeSnapshot as { addresses: string[] }).addresses) {
          swept.set(a, (swept.get(a) ?? 0) + 1);
        }
      }
      await t.db.update(schema.scanJobs).set({ status: 'succeeded', completedAt: clock });
      clock = new Date(clock.getTime() + 86_400_000);
    }
    expect(swept.size).toBe(128);
    expect([...swept.values()].every((n) => n === 1)).toBe(true);
    expect(new Set(swept.keys())).toEqual(new Set(perimeterAddresses('8.8.8.0/25')));
  });

  describe('carry-forward of missed weekday shares (Ruling 19)', () => {
    const DAY = 86_400_000;
    async function pastSweeps(
      targetId: string,
      sweeps: [ip: string, daysAgo: number, status?: 'success' | 'partial'][],
    ) {
      const [job] = await t.db
        .insert(schema.scanJobs)
        .values({
          jobType: 'perimeter',
          profile: 'perimeter_full',
          perimeterTargetId: targetId,
          status: 'succeeded',
          completedAt: new Date(clock.getTime() - DAY),
          createdAt: new Date(clock.getTime() - 30 * DAY),
          scopeSnapshot: { version: 1, kind: 'perimeter' },
        })
        .returning();
      let n = 0;
      for (const [ip, daysAgo, status] of sweeps) {
        await t.db.insert(schema.portSweepObservations).values({
          resultId: `carry-${n++}`,
          scanJobId: job!.id,
          observedAt: new Date(clock.getTime() - daysAgo * DAY),
          checker: 'port_sweep',
          checkerVersion: '0.3.0',
          resultStatus: status ?? 'success',
          ipAddress: ip,
          portFrom: 1,
          portTo: 65535,
          open: 0,
          closed: 1,
          filtered: 65534,
        });
      }
    }
    const fullAddresses = async () => {
      const [full] = await t.db
        .select()
        .from(schema.scanJobs)
        .where(
          and(eq(schema.scanJobs.profile, 'perimeter_full'), eq(schema.scanJobs.status, 'queued')),
        );
      return (full?.scopeSnapshot as { addresses: string[] } | undefined)?.addresses ?? [];
    };

    it("adds addresses not swept for over 8 days to today's share", async () => {
      await approve();
      const id = await makeTarget('8.8.8.0/29');
      await t.db
        .update(schema.perimeterTargets)
        .set({ createdAt: new Date(clock.getTime() - 20 * DAY) })
        .where(eq(schema.perimeterTargets.id, id));
      const all = perimeterAddresses('8.8.8.0/29');
      const today = all.filter((a) => fullSweepWeekday(a) === clock.getUTCDay());
      const others = all.filter((a) => fullSweepWeekday(a) !== clock.getUTCDay());
      expect(others.length).toBeGreaterThanOrEqual(3);
      const [stale, never, fresh, ...rest] = others;
      // stale: last swept 9 days ago; never: no sweep at all; fresh and the rest: 3 days ago.
      await pastSweeps(id, [
        [stale!, 9],
        [fresh!, 3],
        ...rest.map((ip): [string, number] => [ip, 3]),
        ...today.map((ip): [string, number] => [ip, 7]),
      ]);
      expect(await schedulePerimeterScans(t.db, clock, POLICY_ON)).toBe(2);
      expect(new Set(await fullAddresses())).toEqual(new Set([...today, stale!, never!]));
    });

    const oldTarget = async (cidr: string) => {
      const id = await makeTarget(cidr);
      await t.db
        .update(schema.perimeterTargets)
        .set({ createdAt: new Date(clock.getTime() - 20 * DAY) })
        .where(eq(schema.perimeterTargets.id, id));
      const all = perimeterAddresses(cidr);
      const isToday = (a: string) => fullSweepWeekday(a) === clock.getUTCDay();
      return { id, all, today: all.filter(isToday), others: all.filter((a) => !isToday(a)) };
    };

    it('an address with a recent partial sweep (latest attempt) is not carried forward (Ruling 21)', async () => {
      await approve();
      const { id, today, others } = await oldTarget('8.8.8.0/29');
      const [timedOut, ...rest] = others;
      await pastSweeps(id, [
        [timedOut!, 3, 'partial'],
        ...rest.map((ip): [string, number] => [ip, 3]),
        ...today.map((ip): [string, number] => [ip, 7]),
      ]);
      await schedulePerimeterScans(t.db, clock, POLICY_ON);
      expect(new Set(await fullAddresses())).toEqual(new Set(today));
    });

    it('an old partial attempt is overdue and carried', async () => {
      await approve();
      const { id, today, others } = await oldTarget('8.8.8.0/29');
      const [stale, ...rest] = others;
      await pastSweeps(id, [
        [stale!, 9, 'partial'],
        ...rest.map((ip): [string, number] => [ip, 3]),
        ...today.map((ip): [string, number] => [ip, 7]),
      ]);
      await schedulePerimeterScans(t.db, clock, POLICY_ON);
      expect(new Set(await fullAddresses())).toEqual(new Set([...today, stale!]));
    });

    it.each(['8.8.8.0/28', '8.8.8.0/25'])(
      'caps carried-forward addresses of an unswept old %s at ceil(n/7), in address order',
      async (cidr) => {
        await approve();
        const { all, today, others } = await oldTarget(cidr);
        const cap = Math.max(1, Math.ceil(all.length / 7));
        expect(others.length).toBeGreaterThan(cap);
        const logger = { info: vi.fn(), warn: vi.fn(), error: vi.fn() };
        await schedulePerimeterScans(t.db, clock, POLICY_ON, logger as never);
        const got = await fullAddresses();
        expect(new Set(got)).toEqual(new Set([...today, ...others.slice(0, cap)]));
        expect(logger.info).toHaveBeenCalledWith(
          'perimeter_full_share_carried_forward',
          expect.objectContaining({ carried: cap, deferred: others.length - cap }),
        );
      },
    );

    it('carries never-swept addresses first, then the oldest attempts', async () => {
      await approve();
      const { id, all, today, others } = await oldTarget('8.8.8.0/28');
      const cap = Math.ceil(all.length / 7);
      expect(cap).toBe(3);
      const [never1, old15, old9, old12, ...rest] = others;
      // never1 and the last "rest" address are never swept: they come first (address order).
      const neverLast = rest.pop()!;
      await pastSweeps(id, [
        [old15!, 15],
        [old9!, 9],
        [old12!, 12],
        ...rest.map((ip): [string, number] => [ip, 2]),
        ...today.map((ip): [string, number] => [ip, 7]),
      ]);
      await schedulePerimeterScans(t.db, clock, POLICY_ON);
      const expected = [never1!, neverLast]
        .sort((a, b) => all.indexOf(a) - all.indexOf(b))
        .concat(old15!);
      expect(new Set(await fullAddresses())).toEqual(new Set([...today, ...expected]));
    });

    it('a young target carries nothing forward; a skipped share is logged', async () => {
      await approve();
      const id = await makeTarget('8.8.8.0/29');
      const logger = { info: vi.fn(), warn: vi.fn(), error: vi.fn() };
      const today = perimeterAddresses('8.8.8.0/29').filter(
        (a) => fullSweepWeekday(a) === clock.getUTCDay(),
      );
      await schedulePerimeterScans(t.db, clock, POLICY_ON, logger as never);
      expect(new Set(await fullAddresses())).toEqual(new Set(today));
      // The full job is still queued: tomorrow's share is skipped and logged.
      clock = new Date(clock.getTime() + DAY);
      await schedulePerimeterScans(t.db, clock, POLICY_ON, logger as never);
      expect(logger.info).toHaveBeenCalledWith(
        'perimeter_full_share_skipped',
        expect.objectContaining({ targetId: id, reason: 'full_job_active_or_recent' }),
      );
    });
  });

  it('skips disabled and uncovered targets, and does nothing with the kill switch off', async () => {
    const net = await approve();
    const id = await makeTarget('8.8.8.10');
    expect(await schedulePerimeterScans(t.db, clock, { activeScanningEnabled: false })).toBe(0);
    await t.db
      .update(schema.perimeterTargets)
      .set({ enabled: false, disabledAt: clock })
      .where(eq(schema.perimeterTargets.id, id));
    expect(await schedulePerimeterScans(t.db, clock, POLICY_ON)).toBe(0);
    await t.db
      .update(schema.perimeterTargets)
      .set({ enabled: true, disabledAt: null })
      .where(eq(schema.perimeterTargets.id, id));
    await t.db
      .update(schema.approvedNetworks)
      .set({ revokedAt: clock, revokedBy: null, revokeReason: 'test' })
      .where(eq(schema.approvedNetworks.id, net.id));
    expect(await schedulePerimeterScans(t.db, clock, POLICY_ON)).toBe(0);
    expect(await t.db.select().from(schema.scanJobs)).toHaveLength(0);
  });
});

describe('domain exclusion', () => {
  async function verifiedDomain() {
    const [d] = await t.db
      .insert(schema.domains)
      .values({
        fqdn: 'example.com',
        verificationStatus: 'verified',
        verifiedAt: clock,
        verificationMethod: 'dns_txt',
      })
      .returning();
    await t.db.insert(schema.assets).values({
      domainId: d!.id,
      hostname: 'example.com',
      assetType: 'apex',
      discoverySource: 'manual',
      verificationStatus: 'approved',
      approvedAt: clock,
      approvedBy: await ensureUser(t, 'admin'),
    });
    return d!.id;
  }

  it('domain snapshots carry perimeter targets; their port evidence is dropped', async () => {
    await approve();
    await makeTarget('8.8.8.10');
    const domainId = await verifiedDomain();
    const res = await call('analyst', 'POST', `/domains/${domainId}/scans`, {
      profile: 'standard',
    });
    expect(res.status).toBe(202);
    const w = await registerWorker();
    const job = (await claim(w))!;
    expect(isPerimeterSnapshot(job.snapshot)).toBe(false);
    expect((job.snapshot as DomainScopeSnapshot).perimeterExcluded).toEqual(['8.8.8.10/32']);

    const tid = job.targets[0]!.id;
    const sub = await submit(w, job, 'd-1', [portObs(tid, '8.8.8.10'), portObs(tid, '8.8.8.8')]);
    expect(sub.status).toBe(200);
    const ports = await t.db.select().from(schema.portObservations);
    expect(ports.map((p) => p.ipAddress)).toEqual(['8.8.8.8']);
    const warned = vi
      .mocked(console.warn)
      .mock.calls.map((c) => String(c[0]))
      .filter((l) => l.includes('perimeter_excluded_observations_dropped'));
    expect(warned).toHaveLength(1);
  });

  it('an enabled but uncovered target is not excluded from domain port checks', async () => {
    // Only half of the target range is approved: perimeter jobs refuse it, so domains keep it.
    await approve('8.8.8.0/25');
    const [g] = await t.db.insert(schema.perimeterGroups).values({ name: 'Edge' }).returning();
    await t.db.insert(schema.perimeterTargets).values({
      groupId: g!.id,
      cidr: '8.8.8.0/24',
      label: 'Partly covered',
      criticality: 'high',
      createdAt: clock,
      updatedAt: clock,
    });
    const domainId = await verifiedDomain();
    const res = await call('analyst', 'POST', `/domains/${domainId}/scans`, {
      profile: 'standard',
    });
    expect(res.status).toBe(202);
    const w = await registerWorker();
    const job = (await claim(w))!;
    expect((job.snapshot as DomainScopeSnapshot).perimeterExcluded).toEqual([]);

    const tid = job.targets[0]!.id;
    const sub = await submit(w, job, 'd-2', [portObs(tid, '8.8.8.10')]);
    expect(sub.status).toBe(200);
    const ports = await t.db.select().from(schema.portObservations);
    expect(ports.map((p) => p.ipAddress)).toEqual(['8.8.8.10']);
  });
});
