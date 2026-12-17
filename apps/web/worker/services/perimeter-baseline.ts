import { schema, type Database } from '@exdomainvault/database';
import type { ObservationSet } from '@exdomainvault/rules';
import { canonicalIp, parseIp } from '@exdomainvault/shared/net';
import { and, asc, desc, eq, gt, gte, inArray, notInArray, or, sql, type SQL } from 'drizzle-orm';

/**
 * Which ports of a perimeter target are open "now", as far as trusted evidence goes. Shared by the
 * rules evaluation (the previous state before a job, Controller Ruling 5) and the target read model
 * (open ports on the target page), so both agree. Sweeps upload only OPEN ports, so "latest
 * observation per ip+port" would keep a port that has since closed open forever. Per address:
 *
 *  - the latest TRUSTED full sweep (`trustedSweeps`; a blocked sweep is no baseline);
 *  - ports: the latest observation per ip+port among jobs completed at or after that sweep's job
 *    (its own open ports and quick scans after it); without a trusted sweep, the latest per ip+port.
 *    A job whose observations of an address are ALL filtered (a quick scan the firewall blocked)
 *    says nothing about which ports are open and is ignored.
 *
 * `scope` restricts the jobs (joined as `scan_jobs`): the target, `succeeded`, and for evaluation
 * "earlier than this job".
 */

const { portObservations, portSweepObservations, scanJobs } = schema;

export type SweepRow = typeof portSweepObservations.$inferSelect;
export type PortRow = typeof portObservations.$inferSelect;

/** Earlier full sweeps per address replayed to find the latest trusted one. */
export const SWEEP_HISTORY = 10;
/** Sweep history window (10 weeks: every address is swept weekly). */
export const SWEEP_HISTORY_DAYS = 70;

const ipText = (v: string | null) => (v === null ? '' : (canonicalIp(v) ?? v));

/** Jobs that completed at or after `(completedAt, jobId)` (the same total order as `earlierThan`). */
function atOrAfter(completedAt: Date, jobId: string): SQL {
  return or(
    gt(scanJobs.completedAt, completedAt),
    and(eq(scanJobs.completedAt, completedAt), gte(scanJobs.id, jobId)),
  ) as SQL;
}

export interface PastSweep {
  row: SweepRow;
  ip: string;
  jobId: string;
  completedAt: Date;
}

/**
 * The latest TRUSTED full sweep of each address within `scope` and the history window. Replays each
 * address's recent sweeps oldest first with the reliability rule of `unreliableAddresses` (baseline =
 * the open ports of the previous trusted sweep): a SYN-proxy sweep, or one in which none of the
 * baseline's open ports answered and no port answered closed, looked blocked and is no baseline.
 * When the history is truncated, the oldest sweeps in the window are judged without a baseline
 * (trusted only if some port answered). `synProxyLatest`: the latest sweep of an address when it
 * suspected a SYN proxy (never a baseline; a quick scan after it is untrusted).
 */
export async function trustedSweeps(
  tx: Database,
  scope: SQL | undefined,
  opts: { cap: number; since: Date },
): Promise<{ trusted: Map<string, PastSweep>; synProxyLatest: SweepRow[] }> {
  const { cap } = opts;
  const sw = portSweepObservations;
  const rows = await tx
    .select({ o: sw, completedAt: scanJobs.completedAt })
    .from(sw)
    .innerJoin(scanJobs, eq(scanJobs.id, sw.scanJobId))
    .where(and(scope, gte(scanJobs.completedAt, opts.since), eq(sw.resultStatus, 'success')))
    .orderBy(desc(scanJobs.completedAt), desc(scanJobs.id), desc(sw.observedAt), desc(sw.id))
    .limit(cap);
  let capped = rows.length === cap;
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
  const synProxyLatest = [...byIp.values()].flatMap((list) =>
    list[0]?.row.synProxySuspected ? [list[0].row] : [],
  );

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
  // An incomplete open-port list is no baseline: judge every sweep without one.
  if (opened.length === cap) capped = true;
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
 * The latest usable observation per ip+port within `scope` (see the module comment): since each
 * address's trusted sweep, ignoring all-filtered jobs. Usable = `success`, or a `partial` OPEN port
 * (state proven by stage 1; only the service identification failed). Ordered by ip, port.
 * `since` bounds the observations by time (read model).
 */
export async function latestPerimeterPorts(
  tx: Database,
  scope: SQL | undefined,
  trusted: ReadonlyMap<string, PastSweep>,
  opts: { cap: number; since?: Date },
): Promise<PortRow[]> {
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
  const usable = or(
    eq(p.resultStatus, 'success'),
    and(eq(p.resultStatus, 'partial'), eq(p.state, 'open')),
  );
  return (
    await tx
      .selectDistinctOn([p.ipAddress, p.port], { o: p })
      .from(p)
      .innerJoin(scanJobs, eq(scanJobs.id, p.scanJobId))
      .where(
        and(
          scope,
          usable,
          sinceTrusted,
          answered,
          opts.since ? gte(p.observedAt, opts.since) : undefined,
        ),
      )
      .orderBy(asc(p.ipAddress), asc(p.port), desc(p.observedAt), desc(p.id))
      .limit(opts.cap)
  ).map((r) => r.o);
}

// --- Observation caps (I4) -------------------------------------------------------------------------

/**
 * Per-kind observation cap for perimeter evaluations: covers a /24 (256 addresses, `maxTargets`)
 * with a quick scan's 36 ports and more (a /24 quick job is 9,216 port observations).
 */
export const PERIMETER_MAX_OBSERVATIONS = 20_000;

/** inet sort key (IPv4 before IPv6, then by value), the order the port lists are loaded in. */
function ipKey(ip: string): [number, bigint] | null {
  const parsed = parseIp(ip);
  return parsed ? [parsed.version, parsed.value] : null;
}

function before(a: [number, bigint], b: [number, bigint]): boolean {
  return a[0] < b[0] || (a[0] === b[0] && a[1] < b[1]);
}

/**
 * Never evaluate a partially loaded address. Port observations (current and previous) are loaded in
 * IP order up to `cap`: when a list hit the cap, its last address may be incomplete and the
 * addresses after it were not loaded at all. Those addresses are dropped from the evaluation (from
 * `addresses`, so PERIM-002 is neither raised nor resolved for them, and from every current
 * observation kind, so nothing is raised, swept-absent or resolved). Returns null when no list was
 * capped.
 */
export function restrictToLoadedAddresses(
  current: ObservationSet,
  previous: ObservationSet,
  addresses: readonly string[],
  cap: number,
): { current: ObservationSet; addresses: string[]; dropped: string[] } | null {
  let cut: [number, bigint] | null = null;
  for (const list of [current.ports, previous.ports]) {
    const last = list.length >= cap ? list[list.length - 1] : undefined;
    const key = last ? ipKey(last.ipAddress) : null;
    if (key && (cut === null || before(key, cut))) cut = key;
  }
  if (cut === null) return null;
  const limit = cut;
  const keep = (ip: string) => {
    const key = ipKey(ip);
    return key !== null && before(key, limit);
  };
  return {
    addresses: addresses.filter(keep),
    dropped: addresses.filter((ip) => !keep(ip)),
    current: {
      ...current,
      ports: current.ports.filter((o) => keep(o.ipAddress)),
      portSweeps: current.portSweeps.filter((o) => keep(o.ipAddress)),
      http: current.http.filter((o) => keep(o.ipAddress)),
      tls: current.tls.filter((o) => keep(o.ipAddress)),
    },
  };
}
