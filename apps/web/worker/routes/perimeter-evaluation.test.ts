// @vitest-environment node
import { schema } from '@exdomainvault/database';
import { createTestDatabase, type TestDatabase } from '@exdomainvault/database/testing';
import {
  claimResponseSchema,
  perimeterTargetDetailSchema,
  perimeterTargetSchema,
  workerCredentialCreatedResponseSchema,
  type ClaimedJob,
  type Role,
} from '@exdomainvault/shared';
import { asc, eq } from 'drizzle-orm';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { evaluateJob } from '../services/evaluation.ts';
import { restrictToLoadedAddresses } from '../services/perimeter-baseline.ts';
import {
  generateWorkerKey,
  harness,
  userCall,
  workerCall,
  type TestWorkerKey,
} from '../testing/harness.ts';

/*
 * Perimeter evaluation end to end: worker results (signed) → job succeeds → evaluateJob. The brief's
 * 203.0.113.10 is a documentation address the scope validator refuses; 8.8.8.10 stands in for it.
 */

let t: TestDatabase;
let clock: Date;
const h = harness(
  () => t,
  () => clock,
);

const ACTIVE_ON = { ACTIVE_SCANNING_ENABLED: 'true' };
const IP = '8.8.8.10';
const QUICK_PORTS = [
  21, 22, 23, 80, 111, 135, 139, 443, 445, 541, 873, 1433, 1521, 2049, 2375, 2376, 3306, 3389, 4443,
  5432, 5601, 5900, 5985, 5986, 5984, 6379, 6443, 8080, 8443, 8888, 9200, 10250, 10443, 11211,
  15672, 27017,
];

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
  await t.db.delete(schema.perimeterExpectedPorts);
  await t.db.delete(schema.perimeterTargets);
  await t.db.delete(schema.perimeterGroups);
  await t.db.delete(schema.workerRegistry);
  await t.db.delete(schema.approvedNetworks);
  await t.db.insert(schema.approvedNetworks).values({
    cidr: '8.8.8.0/24',
    label: 'Office',
    reason: 'test',
    createdAt: clock,
    expiresAt: new Date('2027-06-01T00:00:00Z'),
  });
});
afterEach(() => vi.restoreAllMocks());

const call = (role: Role, method: string, path: string, body?: unknown) =>
  userCall(h, t, role, method, path, body, ACTIVE_ON);

async function makeTarget(cidr = `${IP}/32`): Promise<string> {
  const g = await call('admin', 'POST', '/perimeter/groups', { name: `G ${cidr}` });
  expect(g.status).toBe(201);
  const groupId = ((await g.json()) as { id: string }).id;
  const res = await call('admin', 'POST', '/perimeter/targets', {
    groupId,
    cidr,
    label: 'Edge firewall',
    criticality: 'high',
  });
  expect(res.status).toBe(201);
  return ((await res.json()) as { id: string }).id;
}

type W = { key: TestWorkerKey; keyId: string };
let workerSeq = 0;
async function registerWorker(): Promise<W> {
  const key = await generateWorkerKey();
  const reg = await call('admin', 'POST', '/workers', {
    name: `perim-eval-${workerSeq++}`,
    publicKey: key.publicKey,
  });
  expect(reg.status).toBe(201);
  return { key, keyId: workerCredentialCreatedResponseSchema.parse(await reg.json()).credentialId };
}

interface Open {
  port: number;
  service?: string;
  product?: string;
}

const obsBase = (targetId: string) => ({
  targetId,
  observedAt: clock.toISOString(),
  checkerVersion: '0.3.0',
  resultStatus: 'success',
});
const portObs = (
  targetId: string,
  o: Open,
  state: 'open' | 'filtered' | 'closed' = 'open',
  ip = IP,
) => ({
  kind: 'port',
  ...obsBase(targetId),
  evidence: {
    serviceMethod: 'probed',
    ...(o.product ? { product: o.product } : {}),
  },
  ipAddress: ip,
  port: o.port,
  protocol: 'tcp',
  state,
  service: state === 'open' ? (o.service ?? 'https') : null,
});
const sweepObs = (
  targetId: string,
  counts: { open: number; closed: number; synProxySuspected?: boolean },
  ip = IP,
) => ({
  kind: 'port_sweep',
  ...obsBase(targetId),
  evidence: {},
  ipAddress: ip,
  protocol: 'tcp',
  portFrom: 1,
  portTo: 65535,
  open: counts.open,
  closed: counts.closed,
  filtered: 65535 - counts.open - counts.closed,
  synProxySuspected: counts.synProxySuspected ?? false,
});

let seq = 0;
/** Requests a scan, has a worker claim it, submit the observations and complete it. */
async function runJob(
  targetId: string,
  mode: 'quick' | 'full',
  observations: (tid: (ip: string) => string) => unknown[],
): Promise<string> {
  const req = await call('analyst', 'POST', `/perimeter/targets/${targetId}/scans`, { mode });
  expect(req.status).toBe(202);
  const w = await registerWorker();
  const res = await workerCall(h, w.key, w.keyId, 'claim', {}, { now: clock, envExtra: ACTIVE_ON });
  const job: ClaimedJob = claimResponseSchema.parse(await res.json()).job!;
  const tid = (ip: string) => job.targets.find((x) => x.ip === ip)!.id;
  const sub = await workerCall(
    h,
    w.key,
    w.keyId,
    'results',
    {
      jobId: job.id,
      attempt: job.attempt,
      resultId: `perim-eval-${seq++}`,
      targets: job.targets.map((x) => ({ targetId: x.id, status: 'succeeded' })),
      observations: observations(tid),
      complete: true,
    },
    { now: clock, envExtra: ACTIVE_ON },
  );
  expect(sub.status).toBe(200);
  expect(await sub.json()).toMatchObject({ accepted: true, status: 'succeeded' });
  return job.id;
}

/** A full sweep of IP with these open ports and the given counts. */
const fullSweep = (targetId: string, open: Open[], closed = 0, extra: unknown[] = []) =>
  runJob(targetId, 'full', (tid) => [
    ...open.map((o) => portObs(tid(IP), o)),
    sweepObs(tid(IP), { open: open.length, closed }),
    ...extra,
  ]);

/** A quick scan in which every listed port of IP is filtered. */
const quickAllFiltered = (targetId: string) =>
  runJob(targetId, 'quick', (tid) =>
    QUICK_PORTS.map((port) => portObs(tid(IP), { port }, 'filtered')),
  );

const advance = (hours = 24) => {
  clock = new Date(clock.getTime() + hours * 3600_000);
};

const allFindings = () =>
  t.db
    .select()
    .from(schema.findings)
    .orderBy(asc(schema.findings.ruleId), asc(schema.findings.component));
const byKey = async () =>
  new Map((await allFindings()).map((f) => [`${f.ruleId} ${f.component}`, f]));
const historyOf = (findingId: string) =>
  t.db
    .select()
    .from(schema.findingStatusHistory)
    .where(eq(schema.findingStatusHistory.findingId, findingId))
    .orderBy(asc(schema.findingStatusHistory.createdAt));

const RDP = { port: 3389, service: 'ms-wbt-server' };
const RDP_ALT = { port: 33890, service: 'ms-wbt-server' };
const HTTPS = { port: 443, service: 'https' };

describe('perimeter evaluation', () => {
  it('raises, refreshes and resolves port findings across full sweeps', async () => {
    const targetId = await makeTarget();

    // Sweep #1: RDP open. EXP-002 on the target (not a domain), hostname = the IP; no baseline yet.
    const s1 = await fullSweep(targetId, [RDP]);
    const r1 = await evaluateJob(t.db, s1, clock);
    expect(r1).toMatchObject({ status: 'evaluated', created: 1, software: 0 });
    let f = await byKey();
    expect([...f.keys()]).toEqual([`EXP-002 ${IP}:3389`]);
    expect(f.get(`EXP-002 ${IP}:3389`)).toMatchObject({
      perimeterTargetId: targetId,
      domainId: null,
      assetId: null,
      hostname: IP,
      status: 'open',
      severity: 'high',
      fingerprint: `EXP-002|${targetId}|${IP}|${IP}:3389`,
    });
    // No software inventory rows for perimeter jobs.
    expect(await t.db.select().from(schema.softwareInventory)).toHaveLength(0);

    // 443 is marked expected before it opens.
    const mark = await call('admin', 'POST', `/perimeter/targets/${targetId}/expected-ports`, {
      ip: IP,
      port: 443,
      note: 'Public VPN portal',
      reviewBy: '2027-03-01',
    });
    expect(mark.status).toBe(201);

    // Sweep #2: 443 (expected) and RDP on 33890 appear. EXP-001 + EXP-002 (non-standard) for 33890.
    advance();
    const s2 = await fullSweep(targetId, [HTTPS, RDP, RDP_ALT]);
    const r2 = await evaluateJob(t.db, s2, clock);
    expect(r2).toMatchObject({ status: 'evaluated', created: 2, refreshed: 1, resolved: 0 });
    f = await byKey();
    expect([...f.keys()].sort()).toEqual(
      [`EXP-001 ${IP}:33890`, `EXP-002 ${IP}:33890`, `EXP-002 ${IP}:3389`].sort(),
    );
    expect(f.get(`EXP-002 ${IP}:33890`)!.title).toMatch(/non-standard port 33890/);
    expect([...f.keys()].some((k) => k.endsWith(':443'))).toBe(false);

    // Sweep #3: reliable (443 still open), RDP 3389 gone → resolved; 33890 refreshed.
    advance();
    const s3 = await fullSweep(targetId, [HTTPS, RDP_ALT]);
    const r3 = await evaluateJob(t.db, s3, clock);
    expect(r3).toMatchObject({ status: 'evaluated', resolved: 1, created: 0 });
    f = await byKey();
    const rdp = f.get(`EXP-002 ${IP}:3389`)!;
    expect(rdp).toMatchObject({ status: 'resolved', resolvedAt: clock });
    expect((await historyOf(rdp.id)).map((x) => [x.toStatus, x.reason, x.scanJobId])).toEqual([
      ['open', 'detected', s1],
      ['resolved', 'condition_absent', s3],
    ]);
    const s3Time = clock;
    // EXP-001 records the change: a port still open does not refresh it.
    const exp001Seen = f.get(`EXP-001 ${IP}:33890`)!.lastSeenAt;

    // Sweep #4: nothing answered (open 0, closed 0) → PERIM-002; nothing resolved.
    advance();
    const s4 = await fullSweep(targetId, []);
    const r4 = await evaluateJob(t.db, s4, clock);
    expect(r4).toMatchObject({ status: 'evaluated', created: 1, resolved: 0 });
    f = await byKey();
    expect(f.get(`PERIM-002 scan-reliability:${IP}`)).toMatchObject({
      status: 'open',
      hostname: IP,
      perimeterTargetId: targetId,
    });
    expect(f.get(`EXP-001 ${IP}:33890`)).toMatchObject({ status: 'open', lastSeenAt: exp001Seen });
    expect(f.get(`EXP-002 ${IP}:33890`)).toMatchObject({ status: 'open', lastSeenAt: s3Time });

    // Quick scan, every listed port filtered, though 443 was open in the last trusted sweep (the
    // blocked sweep #4 is no baseline): PERIM-002 again, nothing resolved.
    advance();
    const q = await quickAllFiltered(targetId);
    const rq = await evaluateJob(t.db, q, clock);
    expect(rq).toMatchObject({ status: 'evaluated', resolved: 0 });
    f = await byKey();
    expect(f.get(`PERIM-002 scan-reliability:${IP}`)).toMatchObject({
      status: 'open',
      lastSeenAt: clock,
    });
    expect(f.get(`EXP-002 ${IP}:33890`)!.status).toBe('open');
    expect(f.get(`EXP-001 ${IP}:33890`)!.status).toBe('open');
  });

  it('raises PERIM-001 for a FortiGate management page', async () => {
    const targetId = await makeTarget();
    const job = await runJob(targetId, 'full', (tid) => [
      portObs(tid(IP), { port: 10443 }),
      sweepObs(tid(IP), { open: 1, closed: 0 }),
      {
        kind: 'http',
        ...obsBase(tid(IP)),
        evidence: { title: 'FortiGate' },
        url: `https://${IP}:10443/`,
        ipAddress: IP,
        statusCode: 200,
        finalUrl: null,
        redirectCount: 0,
        hstsEnabled: null,
      },
    ]);
    expect(await evaluateJob(t.db, job, clock)).toMatchObject({ status: 'evaluated' });
    const perim = (await allFindings()).filter((x) => x.ruleId === 'PERIM-001');
    expect(perim).toHaveLength(1);
    expect(perim[0]).toMatchObject({
      severity: 'high',
      hostname: IP,
      component: `${IP}:10443`,
      perimeterTargetId: targetId,
      domainId: null,
    });
  });

  it('a port closed by a reliable sweep is no longer previously open (Ruling 5)', async () => {
    const targetId = await makeTarget();
    // Sweep #0: baseline, nothing open but the address answers (RSTs).
    const s0 = await fullSweep(targetId, [], 5);
    expect(await evaluateJob(t.db, s0, clock)).toMatchObject({ status: 'evaluated', created: 0 });

    // Sweep #1: RDP opens → EXP-001 (new against the sweep baseline) + EXP-002.
    advance();
    const s1 = await fullSweep(targetId, [RDP], 5);
    expect(await evaluateJob(t.db, s1, clock)).toMatchObject({ created: 2 });

    // Sweep #2: reliable (ports answer closed), RDP absent → both resolved.
    advance();
    const s2 = await fullSweep(targetId, [], 5);
    expect(await evaluateJob(t.db, s2, clock)).toMatchObject({ resolved: 2 });

    // Quick scan, all 36 ports filtered: 3389 is not previously open any more (its last open
    // sighting predates the reliable sweep #2), so the scan is not flagged unreliable.
    advance();
    const q = await quickAllFiltered(targetId);
    expect(await evaluateJob(t.db, q, clock)).toMatchObject({ status: 'evaluated', created: 0 });
    expect((await allFindings()).some((x) => x.ruleId === 'PERIM-002')).toBe(false);

    // Sweep #3: RDP is back → both findings reopen (recurrence).
    advance();
    const s3 = await fullSweep(targetId, [RDP], 5);
    expect(await evaluateJob(t.db, s3, clock)).toMatchObject({ reopened: 2, created: 0 });
    const f = await byKey();
    for (const rule of ['EXP-001', 'EXP-002']) {
      const row = f.get(`${rule} ${IP}:3389`)!;
      expect(row).toMatchObject({ status: 'open', recurrenceCount: 1 });
      expect((await historyOf(row.id)).map((x) => x.reason)).toEqual([
        'detected',
        'condition_absent',
        'recurrence',
      ]);
    }
  });

  it('a failed stage 2 (open ports uploaded partial) neither resolves nor flags the address (C1)', async () => {
    const targetId = await makeTarget();
    const HTTP_ALT = { port: 8080, service: 'http-proxy' };
    const s0 = await fullSweep(targetId, [], 5);
    expect(await evaluateJob(t.db, s0, clock)).toMatchObject({ created: 0 });

    // s1: RDP and 8080 open → EXP-001 ×2 + EXP-002 3389.
    advance();
    const s1 = await fullSweep(targetId, [RDP, HTTP_ALT]);
    expect(await evaluateJob(t.db, s1, clock)).toMatchObject({ created: 3 });
    const rdpSeen = (await byKey()).get(`EXP-001 ${IP}:3389`)!.lastSeenAt;

    // s2: stage 2 failed: RDP uploaded `partial` (state proven, service unknown); 8080 gone and
    // nothing answered closed. RDP is still open: only 8080 resolves, no PERIM-002.
    advance();
    const s2 = await runJob(targetId, 'full', (tid) => [
      { ...portObs(tid(IP), { port: 3389 }), resultStatus: 'partial', service: null },
      sweepObs(tid(IP), { open: 1, closed: 0 }),
    ]);
    expect(await evaluateJob(t.db, s2, clock)).toMatchObject({ resolved: 1, created: 0 });
    let f = await byKey();
    expect(f.has(`PERIM-002 scan-reliability:${IP}`)).toBe(false);
    expect(f.get(`EXP-002 ${IP}:3389`)!.status).toBe('open');
    expect(f.get(`EXP-001 ${IP}:3389`)!.status).toBe('open');
    expect(f.get(`EXP-001 ${IP}:8080`)!.status).toBe('resolved');

    // s3: s2 is the trusted baseline (its partial RDP counts as open): 8080 is new again
    // (recurrence), RDP is not "newly" open.
    advance();
    const s3 = await fullSweep(targetId, [RDP, HTTP_ALT]);
    expect(await evaluateJob(t.db, s3, clock)).toMatchObject({ reopened: 1, created: 0 });
    f = await byKey();
    expect(f.get(`EXP-001 ${IP}:8080`)).toMatchObject({ status: 'open', recurrenceCount: 1 });
    expect(f.get(`EXP-001 ${IP}:3389`)!.lastSeenAt).toEqual(rdpSeen);
  });

  it('a quick scan after a SYN-proxy sweep is not trusted: PERIM-002 stays, nothing raised (I1)', async () => {
    const targetId = await makeTarget();
    const s1 = await runJob(targetId, 'full', (tid) => [
      sweepObs(tid(IP), { open: 65535, closed: 0, synProxySuspected: true }),
    ]);
    expect(await evaluateJob(t.db, s1, clock)).toMatchObject({ created: 1 });

    advance();
    const q = await runJob(targetId, 'quick', (tid) =>
      QUICK_PORTS.map((port) =>
        port === 3389 ? portObs(tid(IP), RDP) : portObs(tid(IP), { port }, 'closed'),
      ),
    );
    expect(await evaluateJob(t.db, q, clock)).toMatchObject({ created: 0, resolved: 0 });
    const f = await byKey();
    expect([...f.keys()]).toEqual([`PERIM-002 scan-reliability:${IP}`]);
    expect(f.get(`PERIM-002 scan-reliability:${IP}`)).toMatchObject({
      status: 'open',
      lastSeenAt: clock,
    });
    expect(f.get(`PERIM-002 scan-reliability:${IP}`)!.evidence).toMatchObject({
      reason: 'previous_sweep_syn_proxy_suspected',
    });
  });

  it('a quick scan answering every listed port open is not trusted (I1)', async () => {
    const targetId = await makeTarget();
    const q = await runJob(targetId, 'quick', (tid) =>
      QUICK_PORTS.map((port) => portObs(tid(IP), { port, service: 'tcpwrapped' })),
    );
    expect(await evaluateJob(t.db, q, clock)).toMatchObject({ created: 1 });
    expect([...(await byKey()).keys()]).toEqual([`PERIM-002 scan-reliability:${IP}`]);
  });

  it('target read model: open ports follow the latest trusted sweep; timed-out sweeps are visible (I3)', async () => {
    const targetId = await makeTarget();
    const detail = async () =>
      perimeterTargetDetailSchema.parse(
        await (await call('viewer', 'GET', `/perimeter/targets/${targetId}`)).json(),
      );

    await fullSweep(targetId, [RDP, HTTPS], 5);
    const s1At = clock;
    let d = await detail();
    expect(d.ports.map((p) => p.port)).toEqual([443, 3389]);
    expect(d.target).toMatchObject({ openPorts: 2, lastFullSweepAt: s1At.toISOString() });
    expect(d.sweeps[0]).toMatchObject({ resultStatus: 'success', hostTimedOut: false });

    // A reliable sweep without RDP: RDP is no longer listed as open (nor counted as unexpected).
    advance();
    await fullSweep(targetId, [HTTPS], 5);
    const s2At = clock;
    d = await detail();
    expect(d.ports.map((p) => p.port)).toEqual([443]);
    expect(d.target).toMatchObject({ openPorts: 1, unexpectedOpenPorts: 1 });

    // A quick scan after it finds 443 closed: no open port left.
    advance();
    await runJob(targetId, 'quick', (tid) =>
      QUICK_PORTS.map((port) => portObs(tid(IP), { port }, 'closed')),
    );
    d = await detail();
    expect(d.ports).toEqual([]);
    expect(d.target.openPorts).toBe(0);

    // A sweep cut short by the host timeout: the job succeeds but the sweep is partial. It does not
    // count as the last full sweep and is shown as timed out.
    advance();
    await runJob(targetId, 'full', (tid) => [
      {
        ...sweepObs(tid(IP), { open: 0, closed: 0 }),
        resultStatus: 'partial',
        evidence: { method: 'nmap-sT', hostTimedOut: true },
      },
    ]);
    d = await detail();
    expect(d.target.lastFullSweepAt).toBe(s2At.toISOString());
    expect(d.sweeps).toHaveLength(1);
    expect(d.sweeps[0]).toMatchObject({ ip: IP, resultStatus: 'partial', hostTimedOut: true });
    const list = (await (await call('viewer', 'GET', '/perimeter/targets')).json()) as {
      items: unknown[];
    };
    expect(perimeterTargetSchema.parse(list.items[0])).toMatchObject({
      lastFullSweepAt: s2At.toISOString(),
      openPorts: 0,
    });
  });

  it('defers a job while an earlier job of the same target is unevaluated', async () => {
    const targetId = await makeTarget();
    const s1 = await fullSweep(targetId, [RDP]);
    advance();
    const s2 = await fullSweep(targetId, [RDP]);
    expect((await evaluateJob(t.db, s2, clock)).status).toBe('deferred');
    expect((await evaluateJob(t.db, s1, clock)).status).toBe('evaluated');
    expect((await evaluateJob(t.db, s2, clock)).status).toBe('evaluated');
  });
});

describe('observation caps (I4)', () => {
  const obs = (ip: string, port: number) =>
    ({
      ipAddress: ip,
      port,
      protocol: 'tcp',
      state: 'open',
      service: null,
      resultStatus: 'success',
      observedAt: '2026-12-17T00:00:00.000Z',
      scanJobId: 'j',
      evidence: {},
    }) as const;
  const sweep = (ip: string) =>
    ({
      ipAddress: ip,
      portFrom: 1,
      portTo: 65535,
      open: 0,
      closed: 1,
      filtered: 65534,
      synProxySuspected: false,
      resultStatus: 'success',
      observedAt: '2026-12-17T00:00:00.000Z',
      scanJobId: 'j',
      evidence: {},
    }) as const;
  const set = (ports: ReturnType<typeof obs>[], sweeps: ReturnType<typeof sweep>[] = []) => ({
    dns: [],
    registration: [],
    tls: [],
    http: [],
    ports: [...ports],
    portSweeps: [...sweeps],
    discovery: [],
    lookalike: [],
  });

  it('nothing capped: everything is kept', () => {
    const current = set([obs('8.8.8.1', 22)]);
    expect(restrictToLoadedAddresses(current, set([]), ['8.8.8.1'], 3)).toBeNull();
  });

  it('a capped (IP-ordered) list drops its last address and every address after it', () => {
    // cap 3: .2 may have more rows than the 2 loaded; .9 was not loaded at all; .1 and .5 (no port
    // rows, only a sweep) sort before the cut and are complete.
    const current = set(
      [obs('8.8.8.1', 22), obs('8.8.8.2', 22), obs('8.8.8.2', 80)],
      [sweep('8.8.8.1'), sweep('8.8.8.2'), sweep('8.8.8.9'), sweep('8.8.8.10')],
    );
    const r = restrictToLoadedAddresses(
      current,
      set([]),
      ['8.8.8.1', '8.8.8.2', '8.8.8.5', '8.8.8.9', '8.8.8.10'],
      3,
    )!;
    expect(r.addresses).toEqual(['8.8.8.1']);
    expect(r.dropped).toEqual(['8.8.8.2', '8.8.8.5', '8.8.8.9', '8.8.8.10']);
    expect(r.current.ports.map((p) => p.ipAddress)).toEqual(['8.8.8.1']);
    expect(r.current.portSweeps.map((p) => p.ipAddress)).toEqual(['8.8.8.1']);
  });

  it('a capped previous list limits the evaluated addresses too (inet order, not text order)', () => {
    const previous = set([obs('8.8.8.9', 22), obs('8.8.8.9', 80)]);
    const r = restrictToLoadedAddresses(
      set([], [sweep('8.8.8.5'), sweep('8.8.8.9'), sweep('8.8.8.10')]),
      previous,
      ['8.8.8.5', '8.8.8.9', '8.8.8.10'],
      2,
    )!;
    expect(r.addresses).toEqual(['8.8.8.5']);
  });
});
