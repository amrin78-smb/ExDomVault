import { matchManagementSignals, type ManagementEvidence } from '../perimeter-fingerprints.ts';
import type { CheckedComponent, PortSweepObservation, Rule, RuleOutcome } from '../types.ts';
import {
  portComponent,
  subjectHostname,
  sweptAbsent,
  unreliableAddresses,
  unreliableReasons,
} from './exposure.ts';

/**
 * Perimeter-only rules (PERIM-001, PERIM-002). They run only for perimeter jobs
 * (`subjects: ['perimeter']`), where the finding hostname is the IP and `domain.fqdn` holds the
 * target CIDR. Addresses whose scan looks blocked or distorted (`unreliableAddresses`) are never
 * resolved by PERIM-001; PERIM-002 reports them.
 */

const REFS = {
  cisaKev: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
  cisaBod2302:
    'https://www.cisa.gov/news-events/directives/bod-23-02-mitigating-risk-internet-exposed-management-interfaces',
  nist80041: 'https://csrc.nist.gov/publications/detail/sp/800-41/rev-1/final',
  cisControls: 'https://www.cisecurity.org/controls/cis-controls-list',
} as const;

const normalizeIp = (ip: string) => ip.trim().toLowerCase();

function evidenceString(evidence: Record<string, unknown>, key: string): string | null {
  const v = evidence[key];
  return typeof v === 'string' && v.trim().length > 0 ? v.trim() : null;
}

/** Port of an HTTP(S) URL (explicit, else the scheme default); null if unparsable. */
function urlPort(url: string): number | null {
  const m = /^(https?):\/\/(?:\[[0-9a-f:.]+\]|[^/:?#@\s]+)(?::(\d{1,5}))?(?:[/?#]|$)/i.exec(url);
  if (!m) return null;
  if (m[2]) return Number(m[2]);
  return m[1]?.toLowerCase() === 'https' ? 443 : 80;
}

interface WebEvidence extends ManagementEvidence {
  ip: string;
  port: number;
  /** A successful HTTP or TLS observation of this ip:port (evidence of absence when no match). */
  webObserved: boolean;
}

// --- PERIM-001 Firewall/VPN management interface exposed --------------------------------------

export const perim001: Rule = {
  id: 'PERIM-001',
  version: 1,
  category: 'exposure',
  subjects: ['perimeter'],
  title: 'Firewall or VPN gateway interface reachable from the internet',
  requires: [],
  requiresChecks: ['perimeter_web'],
  defaultSeverity: 'high',
  defaultConfidence: 'medium',
  evidenceRequirements:
    'Successful `http` observations of the perimeter web check (HTML `title`, `Server` header in evidence), successful `tls` observations (certificate issuer, no SNI) and open `port` observations with the Nmap service `product`, per address and port.',
  detection:
    'The HTTP title or Server header, the TLS certificate issuer or the Nmap product of an address+port matches a known firewall / VPN gateway fingerprint (Fortinet FortiGate and its SSL-VPN, Palo Alto PAN-OS and GlobalProtect, Cisco ASA/AnyConnect, SonicWall, Check Point Gaia and Mobile Access, Sophos UTM/XG, pfSense, OPNsense). High for a management interface, medium for a VPN portal. Confidence high when two or more signals match, medium for one.',
  resolution:
    'A successful HTTP or TLS observation of the address+port that matches no fingerprint, a successful observation of the port closed or filtered, or a reliable full sweep that did not find the port open. Never on an address whose scan looks blocked or distorted (PERIM-002).',
  evaluate(input) {
    const { context } = input;
    const unreliable = unreliableAddresses(input);
    const byComponent = new Map<string, WebEvidence>();
    const entry = (ip: string, port: number): WebEvidence => {
      const addr = normalizeIp(ip);
      const key = portComponent(addr, port);
      let e = byComponent.get(key);
      if (!e) byComponent.set(key, (e = { ip: addr, port, webObserved: false }));
      return e;
    };

    for (const o of input.current.http) {
      if (o.resultStatus !== 'success') continue;
      const port = urlPort(o.url);
      if (port === null) continue;
      const e = entry(o.ipAddress, port);
      e.webObserved = true;
      e.title ??= evidenceString(o.evidence, 'title');
      e.server ??= evidenceString(o.evidence, 'server');
    }
    for (const o of input.current.tls) {
      if (o.resultStatus !== 'success') continue;
      const e = entry(o.ipAddress, o.port);
      e.webObserved = true;
      e.certIssuer ??= o.issuer && o.issuer.trim() ? o.issuer.trim() : null;
    }
    const out: RuleOutcome = { findings: [], checked: [] };
    for (const o of input.current.ports) {
      if (o.resultStatus !== 'success') continue;
      if (unreliable.has(normalizeIp(o.ipAddress))) continue;
      if (o.state === 'open') {
        entry(o.ipAddress, o.port).nmapProduct ??= evidenceString(o.evidence, 'product');
      } else {
        out.checked.push({
          hostname: subjectHostname(context, o.ipAddress),
          component: portComponent(o.ipAddress, o.port),
        });
      }
    }

    for (const [component, e] of byComponent) {
      if (unreliable.has(e.ip)) continue;
      const hostname = subjectHostname(context, e.ip);
      const match = matchManagementSignals(e);
      if (!match) {
        if (e.webObserved) out.checked.push({ hostname, component });
        continue;
      }
      const { fingerprint, signals } = match;
      const what = fingerprint.kind === 'management' ? 'management interface' : 'VPN portal';
      const seen = signals
        .map((s) => {
          const label = {
            title: 'HTTP page title',
            server: 'Server header',
            certIssuer: 'certificate issuer',
            nmapProduct: 'service identification',
          }[s];
          return `${label} "${e[s] ?? ''}"`;
        })
        .join(', ');
      out.findings.push({
        hostname,
        component,
        title: `${fingerprint.product} ${what} reachable from the internet on ${component}`,
        description: `${component} answered like the ${fingerprint.product} ${what} (${seen}). Firewall and VPN gateway interfaces are high-value targets: their vulnerabilities are among the most frequently listed in the CISA Known Exploited Vulnerabilities catalogue, and an internet-reachable ${what} is the first place they are tried. This is an exposure that increases risk; it is not evidence that the device has been accessed or compromised.`,
        severity: fingerprint.kind === 'management' ? 'high' : 'medium',
        confidence: signals.length >= 2 ? 'high' : 'medium',
        exposure: 'network_service',
        evidence: {
          ipAddress: e.ip,
          port: e.port,
          fingerprint: fingerprint.key,
          product: fingerprint.product,
          kind: fingerprint.kind,
          signals,
          title: e.title ?? null,
          server: e.server ?? null,
          certIssuer: e.certIssuer ?? null,
          nmapProduct: e.nmapProduct ?? null,
        },
      });
    }
    out.checked.push(...sweptAbsent(input));
    return out;
  },
  advisory(f) {
    const product = typeof f.evidence['product'] === 'string' ? f.evidence['product'] : 'device';
    const vpn = f.evidence['kind'] === 'vpn';
    return {
      title: vpn
        ? `Keep the ${product} VPN portal patched and hardened`
        : `Remove internet access to the ${product} management interface`,
      summary: vpn
        ? `${f.component} serves the ${product} remote-access VPN portal. A VPN portal is usually meant to be public, but it is a high-value target: keep its firmware patched — vendors of these devices are frequently listed in the CISA Known Exploited Vulnerabilities catalogue.`
        : `${f.component} serves the ${product} management interface to the internet. Management interfaces should be reachable only from internal or management networks; keep the firmware patched — these devices are frequently listed in the CISA Known Exploited Vulnerabilities catalogue.`,
      businessImpact:
        'Edge devices sit in front of everything else: a vulnerability or weak credential on the firewall or VPN gateway can give an attacker a foothold inside the network and visibility of its traffic.',
      recommendedActions: [
        vpn
          ? 'Confirm the portal is intended; if not, disable the web portal on this interface.'
          : 'Restrict the management interface to internal or dedicated management networks (or a VPN), and disable administrative access on the WAN interface.',
        'Keep the device firmware patched; subscribe to the vendor security advisories and check the CISA Known Exploited Vulnerabilities catalogue for this product.',
        'Require multi-factor authentication for administrators and VPN users, and review authentication logs for unexpected access.',
        'If the exposure is required, record an accepted-risk decision with a review date.',
      ],
      references: [REFS.cisaKev, REFS.cisaBod2302, REFS.nist80041],
    };
  },
};

// --- PERIM-002 Scan possibly blocked ----------------------------------------------------------

export const perim002: Rule = {
  id: 'PERIM-002',
  version: 1,
  category: 'exposure',
  subjects: ['perimeter'],
  title: 'Perimeter scan possibly blocked or distorted by the firewall',
  requires: [],
  requiresChecks: ['tcp_ports'],
  defaultSeverity: 'medium',
  defaultConfidence: 'medium',
  manualResolution: true,
  evidenceRequirements:
    'Successful `port_sweep` summaries (full sweep) or `port` observations (quick scan) of the current job, and the open ports of the previous scan of the same address.',
  detection:
    'A successful scan of an address looks blocked or distorted: the full sweep suspected a SYN proxy (almost every port answered open; also when the sweep timed out); or the address had open ports before, none of them is open now and no port answered closed; or (quick scan) every listed port is filtered although one of them was open before; or (quick scan) at least 90% of 10 or more listed ports answered open and none was positively identified as a service (a tarpit); or (quick scan) the latest full sweep of the address suspected a SYN proxy. The quick-scan checks apply only to addresses without a full sweep in the job (a timed-out sweep is never treated as a quick scan). An address that never had an open port and shows nothing now is not flagged. While raised, the address raises and resolves no port findings.',
  resolution:
    'A later successful scan of the address that looks normal (a previously open port still open, or a port answering closed, and no SYN proxy suspected). A quick scan never resolves it while the latest full sweep of the address suspected a SYN proxy.',
  evaluate(input) {
    const { context } = input;
    const reasons = unreliableReasons(input);
    const unreliable = new Set(reasons.keys());
    const sweeps = new Map<string, PortSweepObservation>();
    for (const s of input.current.portSweeps) {
      sweeps.set(normalizeIp(s.ipAddress), s);
    }
    const prevOpen = new Map<string, number[]>();
    for (const p of input.previous.ports) {
      if (p.resultStatus !== 'success' || p.state !== 'open') continue;
      const ip = normalizeIp(p.ipAddress);
      prevOpen.set(ip, [...(prevOpen.get(ip) ?? []), p.port]);
    }

    const out: RuleOutcome = { findings: [], checked: [] };
    for (const ip of [...unreliable].sort()) {
      const sweep = sweeps.get(ip);
      const reason = reasons.get(ip) ?? 'previously_open_ports_silent';
      const observed = {
        syn_proxy_suspected: `almost every port answered as open (${sweep?.open ?? 0} open ports in stage 1), which is what a SYN proxy or tarpit does`,
        previously_open_ports_silent:
          'none of the ports that were open in the previous scan answered, and no port answered closed',
        all_listed_ports_filtered:
          'every scanned port was filtered (no response), although one of them was open in the previous scan',
        listed_ports_all_open:
          'almost every scanned port answered as open and none was identified as a known service, which is what a SYN proxy or tarpit does',
        previous_sweep_syn_proxy_suspected:
          'the latest full port sweep of this address suspected a SYN proxy or tarpit (almost every port answered as open), so the open ports of this quick scan cannot be told apart from it',
      }[reason];
      out.findings.push({
        hostname: subjectHostname(context, ip),
        component: `scan-reliability:${ip}`,
        title: `Scan of ${ip} may have been blocked or distorted by the firewall`,
        description: `In this scan of ${ip}, ${observed}. This usually means a firewall intrusion-prevention or DoS-protection feature reacted to the scan, not that services were removed. Until a scan of this address completes normally its port results are not trusted: no port finding on it is raised or resolved.`,
        severity: 'medium',
        confidence: 'medium',
        exposure: 'network_service',
        evidence: {
          ipAddress: ip,
          reason,
          sweep: sweep
            ? {
                portFrom: sweep.portFrom,
                portTo: sweep.portTo,
                open: sweep.open,
                closed: sweep.closed,
                filtered: sweep.filtered,
                synProxySuspected: sweep.synProxySuspected,
              }
            : null,
          previousOpenPorts: [...(prevOpen.get(ip) ?? [])].sort((a, b) => a - b),
        },
      });
    }

    // Resolution evidence: successful sweeps, or quick-scan ports of addresses with no current
    // port_sweep of ANY status. A partial (timed-out) sweep resolves nothing, even though its
    // stage-1 open ports are stored `success`; `sweeps` keeps it for evidence display only.
    const sweptAny = new Set(sweeps.keys());
    const withEvidence = new Set<string>([
      ...input.current.portSweeps
        .filter((s) => s.resultStatus === 'success')
        .map((s) => normalizeIp(s.ipAddress)),
      ...input.current.ports
        .filter((p) => p.resultStatus === 'success' && !sweptAny.has(normalizeIp(p.ipAddress)))
        .map((p) => normalizeIp(p.ipAddress)),
    ]);
    const checked: CheckedComponent[] = [];
    for (const address of context.perimeter?.addresses ?? []) {
      const ip = normalizeIp(address);
      if (unreliable.has(ip) || !withEvidence.has(ip)) continue;
      checked.push({ hostname: subjectHostname(context, ip), component: `scan-reliability:${ip}` });
    }
    out.checked = checked;
    return out;
  },
  advisory(f) {
    const ip = typeof f.evidence['ipAddress'] === 'string' ? f.evidence['ipAddress'] : f.hostname;
    return {
      title: 'Allowlist the scan host on the firewall',
      summary: `The scan of ${ip} looked blocked or distorted by the firewall. Results for this IP are not trusted until a normal scan: open ports may be missed and existing findings are kept open.`,
      businessImpact:
        'While the scan is blocked, newly exposed services on this address go unnoticed and resolved issues cannot be confirmed.',
      recommendedActions: [
        "Allowlist the scan host's public address on the firewall's IPS / DoS-protection policy (for this target only), then request a new scan.",
        'If the services on this address were intentionally removed, confirm it and resolve this finding after review.',
        'If the firewall uses a SYN proxy or tarpit for unused ports, exclude the scan host from it so real open ports can be told apart.',
      ],
      references: [REFS.nist80041, REFS.cisControls],
    };
  },
};

export const perimeterRules: readonly Rule[] = [perim001, perim002];
