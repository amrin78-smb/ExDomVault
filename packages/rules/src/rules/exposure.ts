import type {
  AdministrativeService,
  CheckedComponent,
  Confidence,
  EvaluationContext,
  EvaluationInput,
  PortObservation,
  PortSweepObservation,
  Rule,
  RuleOutcome,
} from '../types.ts';

/**
 * Exposure rules (EXP-001, EXP-002). An open port is an observation, not a vulnerability: EXP-001
 * signals a change, EXP-002 applies the explicit exposure policy (`context.administrativeServices`).
 *
 * - Component: `<ip>:<port>`, IPv6 in brackets (`[2001:db8::1]:22`) so the port is unambiguous.
 * - Hostname: the domain FQDN — port observations are per address and carry no hostname, and a
 *   hostname derived from other observations would make the fingerprint unstable. Perimeter jobs
 *   use the IP itself (`subjectHostname`); `domain.fqdn` holds the target CIDR there.
 * - Raised only from `success` port observations with state `open` (TCP connect scan).
 * - `checked` (resolvable) only for `success` observations with state `closed` or `filtered`: the
 *   address did not accept a connection in a successful scan. Ports not scanned in this job are
 *   neither raised nor resolved.
 * - Perimeter (v2): a full sweep uploads only its open ports plus one `port_sweep` summary per
 *   address, so a previously open port missing from a reliable sweep is also evidence of absence
 *   (`sweptAbsent`). Addresses whose scan looks blocked or distorted (`unreliableAddresses`) are
 *   neither raised nor resolved; PERIM-002 reports them.
 * - Both rules declare `requires: []`: a perimeter sweep with no open port has no successful `port`
 *   observation but still resolves. Only successful observations are ever used.
 */

const REFS = {
  cisControls: 'https://www.cisecurity.org/controls/cis-controls-list',
  nist80041: 'https://csrc.nist.gov/publications/detail/sp/800-41/rev-1/final',
  owaspAttackSurface:
    'https://cheatsheetseries.owasp.org/cheatsheets/Attack_Surface_Analysis_Cheat_Sheet.html',
  cisaKev: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
  cloudflareAccess: 'https://developers.cloudflare.com/cloudflare-one/applications/',
} as const;

/** Canonical address text: lowercase (the worker already sends Python's compressed form). */
function normalizeIp(ip: string): string {
  return ip.trim().toLowerCase();
}

/** `<ip>:<port>`, with IPv6 bracketed (exported for tests). */
export function portComponent(ip: string, port: number): string {
  const addr = normalizeIp(ip);
  return addr.includes(':') ? `[${addr}]:${port}` : `${addr}:${port}`;
}

function successful<T extends { resultStatus: string }>(items: readonly T[]): T[] {
  return items.filter((p) => p.resultStatus === 'success');
}

/** Finding hostname for an address: the IP for perimeter jobs, the domain FQDN otherwise. */
export function subjectHostname(context: EvaluationContext, ip: string): string {
  return context.perimeter ? normalizeIp(ip) : context.domain.fqdn;
}

type PortsByIp = Map<string, Set<number>>;

/**
 * Open ports per address. A `partial` open observation counts too: the connect scan proved the port
 * open and only a later step (service identification) failed — treating it as absent would let a
 * failed stage 2 resolve findings or flag the address as blocked.
 */
function openByIp(ports: readonly PortObservation[]): PortsByIp {
  const out: PortsByIp = new Map();
  for (const p of ports) {
    if (p.state !== 'open' || (p.resultStatus !== 'success' && p.resultStatus !== 'partial')) {
      continue;
    }
    const ip = normalizeIp(p.ipAddress);
    let set = out.get(ip);
    if (!set) out.set(ip, (set = new Set()));
    set.add(p.port);
  }
  return out;
}

function inRange(sweep: PortSweepObservation, port: number): boolean {
  return port >= sweep.portFrom && port <= sweep.portTo;
}

/** Why an address's scan is not trusted (PERIM-002 `evidence.reason`). */
export type UnreliableReason =
  | 'syn_proxy_suspected'
  | 'previously_open_ports_silent'
  | 'all_listed_ports_filtered'
  | 'listed_ports_all_open'
  | 'previous_sweep_syn_proxy_suspected';

/** A quick scan with at least this many listed ports can look "all open" (tarpit / SYN proxy). */
export const QUICK_ALL_OPEN_MIN_PORTS = 10;
/** Share of the listed ports open (none positively identified) that marks a quick scan unreliable. */
export const QUICK_ALL_OPEN_RATIO = 0.9;

/**
 * Addresses whose current scan may have been blocked or distorted by a firewall (IPS, DoS
 * protection, SYN proxy), with the reason. Their results are not trusted: they neither raise nor
 * resolve port findings, and PERIM-002 reports them.
 *
 * - With a successful sweep: SYN proxy suspected; or the address had open ports in the swept range
 *   before, none of them is open now and no port answered closed (RST). An address that never had
 *   an open port and shows nothing now is simply unused (a /25 with nothing behind most addresses).
 * - A `partial` (timed-out) sweep never resolves anything and is not a quick scan; it is
 *   unreliable only when it suspected a SYN proxy.
 * - Without any sweep (quick scan), any of:
 *   - the latest previous full sweep of the address suspected a SYN proxy (the loader passes such a
 *     sweep in `previous.portSweeps` only when it is the latest one);
 *   - at least {@link QUICK_ALL_OPEN_RATIO} of the listed ports (≥ {@link QUICK_ALL_OPEN_MIN_PORTS})
 *     answered open and none was positively identified (a tarpit answering every port);
 *   - every listed port is filtered and a port observed now was open in the previous scan.
 */
export function unreliableReasons(input: EvaluationInput): Map<string, UnreliableReason> {
  const prevOpen = openByIp(input.previous.ports);
  const curOpen = openByIp(input.current.ports);
  const out = new Map<string, UnreliableReason>();
  // Addresses with a current port_sweep of ANY status: they are not quick scans (Ruling 20). A full
  // sweep stopped by the host timeout uploads a `partial` summary plus its stage-1 open ports
  // (mostly unidentified); the quick-scan heuristics must not read those as a tarpit.
  const swept = new Set<string>();
  for (const s of input.current.portSweeps) swept.add(normalizeIp(s.ipAddress));
  // A partial sweep proves nothing absent, but a SYN proxy distorts it too: when it suspected one
  // the address is unreliable (decision: yes, `syn_proxy_suspected`).
  for (const s of input.current.portSweeps) {
    if (s.resultStatus !== 'success' && s.synProxySuspected) {
      out.set(normalizeIp(s.ipAddress), 'syn_proxy_suspected');
    }
  }

  for (const s of successful(input.current.portSweeps)) {
    const ip = normalizeIp(s.ipAddress);
    if (s.synProxySuspected) {
      out.set(ip, 'syn_proxy_suspected');
      continue;
    }
    const before = [...(prevOpen.get(ip) ?? [])].filter((p) => inRange(s, p));
    const now = curOpen.get(ip) ?? new Set<number>();
    if (before.length > 0 && !before.some((p) => now.has(p)) && s.closed === 0) {
      out.set(ip, 'previously_open_ports_silent');
    }
  }

  // A timed-out previous sweep that suspected a SYN proxy counts too (it is stored `partial`).
  const prevSynProxy = new Set(
    input.previous.portSweeps
      .filter((s) => s.synProxySuspected)
      .map((s) => normalizeIp(s.ipAddress)),
  );
  const observed = new Map<string, PortObservation[]>();
  for (const p of successful(input.current.ports)) {
    const ip = normalizeIp(p.ipAddress);
    if (swept.has(ip)) continue;
    let list = observed.get(ip);
    if (!list) observed.set(ip, (list = []));
    list.push(p);
  }
  for (const [ip, list] of observed) {
    if (prevSynProxy.has(ip)) {
      out.set(ip, 'previous_sweep_syn_proxy_suspected');
      continue;
    }
    const open = list.filter((p) => p.state === 'open');
    if (
      list.length >= QUICK_ALL_OPEN_MIN_PORTS &&
      open.length >= QUICK_ALL_OPEN_RATIO * list.length &&
      !open.some(positivelyIdentified)
    ) {
      out.set(ip, 'listed_ports_all_open');
      continue;
    }
    if (list.some((p) => p.state !== 'filtered')) continue;
    const before = prevOpen.get(ip);
    if (before && list.some((p) => before.has(p.port))) out.set(ip, 'all_listed_ports_filtered');
  }
  return out;
}

/** The addresses of {@link unreliableReasons}. */
export function unreliableAddresses(input: EvaluationInput): Set<string> {
  return new Set(unreliableReasons(input).keys());
}

/**
 * Previously open ports that a successful, reliable sweep of the same address covered and did not
 * find open: evidence of absence (sweeps upload only open ports).
 */
export function sweptAbsent(input: EvaluationInput): CheckedComponent[] {
  const unreliable = unreliableAddresses(input);
  const prevOpen = openByIp(input.previous.ports);
  const curOpen = openByIp(input.current.ports);
  const out: CheckedComponent[] = [];
  const seen = new Set<string>();
  for (const s of successful(input.current.portSweeps)) {
    const ip = normalizeIp(s.ipAddress);
    if (unreliable.has(ip)) continue;
    const now = curOpen.get(ip) ?? new Set<number>();
    for (const p of [...(prevOpen.get(ip) ?? [])].sort((a, b) => a - b)) {
      if (!inRange(s, p) || now.has(p)) continue;
      const component = portComponent(ip, p);
      if (seen.has(component)) continue;
      seen.add(component);
      out.push({ hostname: subjectHostname(input.context, ip), component });
    }
  }
  return out;
}

/**
 * A successful earlier sweep that can serve as a baseline: not a suspected SYN proxy, and either at
 * least one port answered open or closed, or nothing answered on an address that had no earlier open
 * port (an unused address behind a drop-all firewall — mirrors `unreliableAddresses`). An
 * all-filtered sweep of an address that had open ports before may have been blocked: no baseline.
 * Returns the covered ranges per address.
 */
function sweepBaselines(input: EvaluationInput): Map<string, PortSweepObservation[]> {
  const prevOpen = openByIp(input.previous.ports);
  const out = new Map<string, PortSweepObservation[]>();
  for (const s of successful(input.previous.portSweeps)) {
    const ip = normalizeIp(s.ipAddress);
    if (s.synProxySuspected) continue;
    if (s.open + s.closed === 0 && (prevOpen.get(ip)?.size ?? 0) > 0) continue;
    let list = out.get(ip);
    if (!list) out.set(ip, (list = []));
    list.push(s);
  }
  return out;
}

function evidenceString(o: PortObservation, key: string): string | null {
  const v = o.evidence[key];
  return typeof v === 'string' && v.length > 0 ? v : null;
}

function portSummary(o: PortObservation) {
  return {
    ipAddress: normalizeIp(o.ipAddress),
    port: o.port,
    protocol: o.protocol,
    state: o.state,
    service: o.service,
    product: evidenceString(o, 'product'),
    version: evidenceString(o, 'version'),
    serviceMethod: evidenceString(o, 'serviceMethod'),
    reason: evidenceString(o, 'reason'),
    method: evidenceString(o, 'method'),
    observedAt: o.observedAt,
    scanJobId: o.scanJobId,
  };
}

function adminServiceFor(
  services: readonly AdministrativeService[],
  port: number,
): AdministrativeService | undefined {
  return services.find((s) => s.port === port);
}

function closedOrFiltered(o: PortObservation, hostname: string): CheckedComponent | null {
  return o.state === 'closed' || o.state === 'filtered'
    ? { hostname, component: portComponent(o.ipAddress, o.port) }
    : null;
}

// --- EXP-001 Newly exposed TCP port -----------------------------------------------------------

export const exp001: Rule = {
  id: 'EXP-001',
  version: 2,
  category: 'exposure',
  subjects: ['domain', 'perimeter'],
  title: 'Newly exposed TCP port',
  requires: [],
  requiresChecks: ['tcp_ports'],
  defaultSeverity: 'low',
  defaultConfidence: 'high',
  evidenceRequirements:
    'Successful `port` observations of the current job, and successful `port` observations of the same address from an earlier successful job (`previous`) as the baseline. Perimeter targets: also the `port_sweep` summaries of the current and the previous full sweep; an open port whose service identification failed (`partial`) still counts as open.',
  detection:
    'A port is open now on an address that has a baseline (a successful earlier port observation of that address), and the same address+port was absent, closed or filtered in the baseline. The first scan of an address establishes the baseline and raises nothing. Low; informational when the port is also an administrative service (EXP-002 carries the severity). Perimeter targets: an address also has a baseline when an earlier successful sweep covered the port, no SYN proxy was suspected, and either at least one port answered open or closed or the address had no earlier open port (an unused address behind a drop-all firewall); a port open now that was not open then is new. Ports marked expected on the target are never raised, and addresses whose scan looks blocked or distorted (see PERIM-002) are neither raised nor resolved.',
  resolution:
    'A successful observation shows the address+port closed or filtered. Perimeter targets: also a reliable full sweep that covered the port and did not find it open. While the port stays open the finding stays active (it records the change until reviewed).',
  manualResolution: true,
  evaluate(input) {
    const { context } = input;
    const perimeter = context.perimeter;
    const baseline = new Map<string, Map<number, PortObservation['state']>>();
    // A `partial` open port in the baseline is open (stage 1 proved it; see `openByIp`).
    const usable = input.previous.ports.filter(
      (p) => p.resultStatus === 'success' || (p.resultStatus === 'partial' && p.state === 'open'),
    );
    for (const p of usable) {
      const ip = normalizeIp(p.ipAddress);
      let ports = baseline.get(ip);
      if (!ports) baseline.set(ip, (ports = new Map()));
      ports.set(p.port, p.state);
    }
    const unreliable = perimeter ? unreliableAddresses(input) : new Set<string>();
    const sweeps = perimeter ? sweepBaselines(input) : new Map<string, PortSweepObservation[]>();
    const expected = new Set((perimeter?.expectedPorts ?? []).map((c) => c.trim().toLowerCase()));

    const out: RuleOutcome = { findings: [], checked: [] };
    for (const o of successful(input.current.ports)) {
      const ip = normalizeIp(o.ipAddress);
      if (unreliable.has(ip)) continue;
      const hostname = subjectHostname(context, ip);
      const checked = closedOrFiltered(o, hostname);
      if (checked) {
        out.checked.push(checked);
        continue;
      }
      if (o.state !== 'open') continue;
      const component = portComponent(ip, o.port);
      if (expected.has(component)) continue;
      // Only a port the previous scan actually checked (closed/filtered, or covered by a reliable
      // perimeter sweep that did not find it open) can be "newly" open: a port another profile
      // never probed has no baseline. The first scan of an address raises nothing.
      const prevState = baseline.get(ip)?.get(o.port);
      if (prevState === 'open') continue;
      const sweptBefore =
        prevState === undefined && (sweeps.get(ip) ?? []).some((s) => inRange(s, o.port));
      if (prevState === undefined && !sweptBefore) continue;
      const previousState = prevState ?? 'absent';
      const admin = adminServiceFor(context.administrativeServices, o.port);
      out.findings.push({
        hostname,
        component,
        title: `TCP port ${o.port} newly reachable on ${ip}`,
        description: `Port ${o.port}/tcp on ${ip} accepted connections in this scan${o.service ? ` (service: ${o.service})` : ''}; ${previousState === 'absent' ? 'the previous full port sweep of this address did not find it open' : `in the previous scan of this address it was ${previousState}`}. A newly reachable service changes the external attack surface and should be confirmed as intended. An open port alone is not a vulnerability.`,
        severity: admin ? 'informational' : 'low',
        confidence: 'high',
        exposure: 'network_service',
        evidence: {
          ...portSummary(o),
          previousState,
          ...(admin ? { administrativeService: admin.service } : {}),
        },
      });
    }
    if (perimeter) out.checked.push(...sweptAbsent(input));
    return out;
  },
  advisory(f) {
    return {
      title: 'Confirm the newly exposed port is intended',
      summary: `${f.component}/tcp became reachable from the internet since the previous scan.`,
      businessImpact:
        'Unplanned exposure is a common way services end up reachable without the hardening, patching or monitoring expected of internet-facing systems.',
      recommendedActions: [
        'Identify the owner of the service and confirm the exposure is intentional (change ticket, deployment).',
        'If unintended, close it at the host firewall or cloud security group and re-scan.',
        'If intended, make sure it is patched, authenticated and monitored, then acknowledge the finding.',
      ],
      references: [REFS.cisControls, REFS.owaspAttackSurface, REFS.nist80041],
    };
  },
};

// --- EXP-002 Public administrative service ----------------------------------------------------

/** Nmap service names / product keywords that confirm the default policy's services. */
const SERVICE_ALIASES: Record<number, readonly string[]> = {
  21: ['ftp'],
  22: ['ssh'],
  23: ['telnet'],
  111: ['rpcbind', 'portmap'],
  135: ['msrpc', 'microsoft windows rpc'],
  139: ['netbios-ssn', 'netbios'],
  445: ['microsoft-ds', 'smb', 'samba'],
  873: ['rsync'],
  1433: ['ms-sql-s', 'microsoft sql server'],
  1521: ['oracle', 'oracle-tns'],
  2049: ['nfs'],
  2375: ['docker'],
  2376: ['docker'],
  3306: ['mysql', 'mariadb'],
  3389: ['ms-wbt-server', 'rdp', 'terminal services'],
  5432: ['postgresql'],
  5601: ['kibana'],
  5900: ['vnc'],
  5984: ['couchdb'],
  6379: ['redis'],
  6443: ['kubernetes'],
  9200: ['elasticsearch'],
  10250: ['kubelet', 'kubernetes'],
  11211: ['memcache', 'memcached'],
  15672: ['rabbitmq'],
  5985: ['wsman', 'winrm'],
  5986: ['wsman', 'winrm'],
  27017: ['mongodb', 'mongod'],
};

/**
 * Confidence that the open port runs the policy's service: high when Nmap probed the service
 * (serviceMethod `probed`) and its name/product matches; medium otherwise (port number only).
 * Exported for tests.
 */
export function serviceConfidence(o: PortObservation, admin: AdministrativeService): Confidence {
  if (evidenceString(o, 'serviceMethod') !== 'probed') return 'medium';
  const seen = [o.service, evidenceString(o, 'product')]
    .filter((v): v is string => v !== null)
    .map((v) => v.toLowerCase());
  if (seen.length === 0) return 'medium';
  const aliases = [
    ...(SERVICE_ALIASES[admin.port] ?? []),
    (admin.service.toLowerCase().split(/[\s(]/)[0] ?? '').trim(),
  ].filter((a) => a.length > 0);
  return seen.some((s) => aliases.some((a) => s.includes(a))) ? 'high' : 'medium';
}

/** Nmap names that do not identify a service (wrapped/unrecognised). */
const NON_IDENTIFYING_SERVICES = new Set(['tcpwrapped', 'unknown']);

/**
 * True when Nmap's probe positively identified a specific service: probed, a name that is not
 * `tcpwrapped`/`unknown`/empty, and not an uncertain match (trailing `?`).
 */
function positivelyIdentified(o: PortObservation): boolean {
  if (evidenceString(o, 'serviceMethod') !== 'probed') return false;
  const raw = o.service?.trim() ?? '';
  if (raw === '' || raw.endsWith('?')) return false;
  const name = serviceName(o);
  return name !== null && !NON_IDENTIFYING_SERVICES.has(name);
}

/** Nmap service name without the `ssl/` tunnel prefix or the trailing `?` of an uncertain match. */
function serviceName(o: PortObservation): string | null {
  const name = o.service
    ?.trim()
    .toLowerCase()
    .replace(/^ssl\//, '')
    .replace(/\?$/, '');
  return name ? name : null;
}

interface AdminMatch {
  admin: AdministrativeService;
  matchedBy: 'port' | 'service';
  confidence: Confidence;
}

/**
 * The policy entry an open port falls under (exported for tests):
 * 1. the entry for the port number when Nmap's probe confirmed its service (high);
 * 2. otherwise the first entry (policy order) whose aliases equal the probed Nmap service name, on
 *    any port (high) — `ms-wbt-server` on 33890 is RDP. Only the Nmap service name (a fixed
 *    vocabulary) is used here, not the free-text product, to avoid matching unrelated products;
 * 3. otherwise the entry for the port number on the number alone (medium).
 */
export function adminMatch(
  o: PortObservation,
  services: readonly AdministrativeService[],
): AdminMatch | null {
  const byPort = adminServiceFor(services, o.port);
  if (byPort && serviceConfidence(o, byPort) === 'high') {
    return { admin: byPort, matchedBy: 'port', confidence: 'high' };
  }
  const name = serviceName(o);
  if (evidenceString(o, 'serviceMethod') === 'probed' && name) {
    const byService = services.find(
      (s) => s.port !== o.port && (SERVICE_ALIASES[s.port] ?? []).includes(name),
    );
    if (byService) return { admin: byService, matchedBy: 'service', confidence: 'high' };
  }
  return byPort ? { admin: byPort, matchedBy: 'port', confidence: 'medium' } : null;
}

export const exp002: Rule = {
  id: 'EXP-002',
  version: 2,
  category: 'exposure',
  subjects: ['domain', 'perimeter'],
  title: 'Public administrative service violating the exposure policy',
  requires: [],
  requiresChecks: ['tcp_ports'],
  defaultSeverity: 'high',
  defaultConfidence: 'medium',
  evidenceRequirements:
    'Successful `port` observations (state) and, when the profile runs `service_identification`, the Nmap service/product in evidence. Perimeter targets: also the `port_sweep` summaries.',
  detection:
    "An open port matches an entry of the exposure policy (`administrativeServices`: port → service, severity), either by its port number or — when Nmap's probe identified the service — by the identified Nmap service name on any port (e.g. `ms-wbt-server` on 33890 is Remote Desktop). Severity is the policy entry's severity. Confidence high when Nmap's probe identified the matching service, medium when only the port number matches. Accepted exceptions are handled as accepted risk on the finding. On perimeter targets, addresses whose scan looks blocked or distorted (see PERIM-002) are neither raised nor resolved.",
  resolution:
    'A successful observation shows the address+port closed or filtered, or the Nmap probe positively identifies a service on it that is not in the policy (non-policy port numbers only; `tcpwrapped`, `unknown` and uncertain `name?` results are inconclusive). Perimeter targets: also a reliable full sweep that covered the port and did not find it open.',
  evaluate(input) {
    const { context } = input;
    const unreliable = context.perimeter ? unreliableAddresses(input) : new Set<string>();
    const out: RuleOutcome = { findings: [], checked: [] };
    for (const o of successful(input.current.ports)) {
      const ip = normalizeIp(o.ipAddress);
      if (unreliable.has(ip)) continue;
      const hostname = subjectHostname(context, ip);
      const checked = closedOrFiltered(o, hostname);
      if (checked) {
        // Any port number: v2 can raise on a non-default port, so closed/filtered is absence.
        out.checked.push(checked);
        continue;
      }
      if (o.state !== 'open') continue;
      const match = adminMatch(o, context.administrativeServices);
      if (!match) {
        // Open and positively identified as a non-policy service: the condition is absent. An
        // inconclusive probe (tcpwrapped, unknown, `name?`) is no evidence either way.
        if (positivelyIdentified(o)) {
          out.checked.push({ hostname, component: portComponent(ip, o.port) });
        }
        continue;
      }
      const { admin, matchedBy, confidence } = match;
      const product = evidenceString(o, 'product');
      const standard = admin.port === o.port;
      out.findings.push({
        hostname,
        component: portComponent(ip, o.port),
        title: standard
          ? `${admin.service} (port ${o.port}) reachable from the internet on ${ip}`
          : `${admin.service} on non-standard port ${o.port} reachable from the internet on ${ip}`,
        description: standard
          ? `Port ${o.port}/tcp on ${ip}, the default port for ${admin.service}, accepted connections from the internet${o.service ? ` (identified as ${o.service}${product ? `, ${product}` : ''})` : ''}. The exposure policy says ${admin.service} should not be publicly reachable. This is an exposure that increases risk; it is not evidence that the service has been accessed or compromised.`
          : `Port ${o.port}/tcp on ${ip} accepted connections from the internet, and Nmap's service probe identified it as ${o.service ?? 'unknown'}${product ? ` (${product})` : ''}, i.e. ${admin.service} (default port ${admin.port}). The exposure policy says ${admin.service} should not be publicly reachable; a non-standard port does not hide a service from internet-wide scanning. This is an exposure that increases risk; it is not evidence that the service has been accessed or compromised.`,
        severity: admin.severity,
        confidence,
        exposure: 'network_service',
        evidence: {
          ...portSummary(o),
          matchedBy,
          policy: { port: admin.port, service: admin.service, severity: admin.severity },
        },
      });
    }
    if (context.perimeter) out.checked.push(...sweptAbsent(input));
    return out;
  },
  advisory(f) {
    const policy = f.evidence['policy'] as { service?: string } | undefined;
    const service = policy?.service ?? 'administrative service';
    return {
      title: `Remove public access to ${service}`,
      summary: `${service} on ${f.component} is reachable from the internet, contrary to the exposure policy.`,
      businessImpact:
        'Internet-reachable administrative and data services are routinely targeted by automated password guessing and exploitation of known vulnerabilities; exposure of data stores can lead to data loss if authentication is weak or missing.',
      recommendedActions: [
        'Restrict the port at the firewall or cloud security group to known management networks, or close it.',
        'Put administrative access behind a VPN, bastion host or identity-aware proxy instead of exposing it directly.',
        'If the exposure is required, enforce strong authentication, keep the software patched, monitor access logs, and record an accepted-risk decision with a review date.',
      ],
      references: [REFS.cisControls, REFS.nist80041, REFS.cisaKev, REFS.cloudflareAccess],
    };
  },
};

export const exposureRules: readonly Rule[] = [exp001, exp002];
