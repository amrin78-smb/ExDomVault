import { describe, expect, it } from 'vitest';
import { evaluate, fingerprint } from '../evaluator.ts';
import {
  asPrevious,
  http,
  input,
  observations,
  perimeterContext,
  PERIMETER_TARGET_ID,
  port,
  portSweep,
  tls,
} from '../fixtures/builders.ts';
import { IP4, openPort, portState } from '../fixtures/exposure-fixtures.ts';
import { matchManagement, matchManagementSignals } from '../perimeter-fingerprints.ts';
import { DEFAULT_ADMINISTRATIVE_SERVICES } from '../policy.ts';
import { RULES, ruleById } from '../registry.ts';
import type {
  EvaluationInput,
  HttpObservation,
  ObservationSet,
  PortObservation,
  PortSweepObservation,
  SoftwareIntel,
  TlsObservation,
} from '../types.ts';
import { exp001, exp002, subjectHostname, sweptAbsent, unreliableAddresses } from './exposure.ts';
import { perim001, perim002, perimeterRules } from './perimeter.ts';

const IP_B = '203.0.113.11';

function pinput(
  current: Partial<ObservationSet>,
  previous: Partial<ObservationSet> = {},
  opts: { addresses?: string[]; expectedPorts?: string[] } = {},
): EvaluationInput {
  return {
    context: perimeterContext({
      addresses: opts.addresses ?? [IP4],
      expectedPorts: opts.expectedPorts ?? [],
      administrativeServices: DEFAULT_ADMINISTRATIVE_SERVICES,
    }),
    current: observations(current),
    previous: observations(previous),
  };
}

const sweep = (fields: Partial<PortSweepObservation> = {}) =>
  portSweep({ ipAddress: IP4, ...fields });
const prevSweep = (fields: Partial<PortSweepObservation> = {}) => asPrevious([sweep(fields)]);
const prevOpen = (...ports: number[]) => asPrevious(ports.map((p) => openPort(IP4, p)));

const webAt = (
  portNumber: number,
  evidence: Record<string, unknown>,
  ip = IP4,
  status: HttpObservation['resultStatus'] = 'success',
): HttpObservation =>
  http(
    {
      url: `https://${ip}:${portNumber}/`,
      ipAddress: ip,
      finalUrl: null,
      redirectCount: 0,
      hstsEnabled: null,
    },
    { evidence, status },
  );

const certAt = (portNumber: number, issuer: string, ip = IP4): TlsObservation =>
  tls({
    hostname: ip,
    ipAddress: ip,
    port: portNumber,
    issuer,
    subject: 'CN=device',
    subjectAltNames: [],
    hostnameMatches: null,
  });

describe('subjectHostname', () => {
  it('is the IP for perimeter contexts and the FQDN for domains', () => {
    expect(subjectHostname(perimeterContext(), '2001:DB8::1')).toBe('2001:db8::1');
    expect(subjectHostname(input().context, IP4)).toBe('example.com');
  });
});

describe('EXP-001 v2 on perimeter targets', () => {
  it('first reliable sweep establishes the baseline and raises nothing', () => {
    const out = exp001.evaluate(
      pinput({
        ports: [openPort(IP4, 443), openPort(IP4, 33890)],
        portSweeps: [sweep({ open: 2 })],
      }),
    );
    expect(out.findings).toEqual([]);
  });

  it('a second sweep with a new open port raises it, with the IP as hostname', () => {
    const out = exp001.evaluate(
      pinput(
        { ports: [openPort(IP4, 443), openPort(IP4, 33890)], portSweeps: [sweep({ open: 2 })] },
        { ports: prevOpen(443), portSweeps: prevSweep({ open: 1 }) },
      ),
    );
    expect(out.findings.map((f) => `${f.hostname}|${f.component}`)).toEqual([
      '203.0.113.10|203.0.113.10:33890',
    ]);
    expect(out.findings[0]).toMatchObject({
      severity: 'low',
      evidence: { previousState: 'absent' },
    });
  });

  it('never raises a port marked expected', () => {
    const out = exp001.evaluate(
      pinput(
        { ports: [openPort(IP4, 22), openPort(IP4, 443)], portSweeps: [sweep({ open: 2 })] },
        { ports: prevOpen(22), portSweeps: prevSweep({ open: 1 }) },
        { expectedPorts: ['203.0.113.10:443'] },
      ),
    );
    expect(out.findings).toEqual([]);
  });

  it('an all-filtered previous sweep after earlier open ports is no baseline (maybe blocked)', () => {
    const out = exp001.evaluate(
      pinput(
        {
          ports: [openPort(IP4, 443), openPort(IP4, 8443)],
          portSweeps: [sweep({ open: 2, closed: 5 })],
        },
        { ports: prevOpen(22), portSweeps: prevSweep({ open: 0, closed: 0, filtered: 65535 }) },
      ),
    );
    expect(out.findings).toEqual([]);
  });

  it('an all-filtered previous sweep of an unused address is a baseline: a new service is raised', () => {
    const out = exp001.evaluate(
      pinput(
        { ports: [openPort(IP4, 33890)], portSweeps: [sweep({ open: 1 })] },
        { portSweeps: prevSweep({ open: 0, closed: 0, filtered: 65535 }) },
      ),
    );
    expect(out.findings.map((f) => f.component)).toEqual(['203.0.113.10:33890']);
    expect(out.findings[0]).toMatchObject({ evidence: { previousState: 'absent' } });
  });

  it('a previously open port absent from a reliable sweep is checked (resolvable)', () => {
    const out = exp001.evaluate(
      pinput(
        { ports: [openPort(IP4, 443)], portSweeps: [sweep({ open: 1 })] },
        { ports: prevOpen(443, 8443), portSweeps: prevSweep({ open: 2 }) },
      ),
    );
    expect(out.checked).toEqual([{ hostname: IP4, component: '203.0.113.10:8443' }]);
  });

  it('domain behaviour is unchanged: hostname is the FQDN, baseline from port states', () => {
    const out = exp001.evaluate(
      input(
        { ports: [openPort(IP4, 8080)] },
        { ports: asPrevious([portState(IP4, 8080, 'closed')]) },
        { checks: ['tcp_ports'] },
      ),
    );
    expect(out.findings[0]).toMatchObject({
      hostname: 'example.com',
      component: '203.0.113.10:8080',
      evidence: { previousState: 'closed' },
    });
  });
});

describe('EXP-002 v2', () => {
  it('matches a probed service on a non-standard port (perimeter)', () => {
    const out = exp002.evaluate(
      pinput({
        ports: [
          openPort(IP4, 33890, 'ms-wbt-server', {
            method: 'nmap-sT',
            serviceMethod: 'probed',
            product: 'Microsoft Terminal Services',
          }),
        ],
        portSweeps: [sweep({ open: 1 })],
      }),
    );
    expect(out.findings).toHaveLength(1);
    expect(out.findings[0]).toMatchObject({
      hostname: IP4,
      component: '203.0.113.10:33890',
      severity: 'high',
      confidence: 'high',
      evidence: { matchedBy: 'service', policy: { port: 3389 } },
    });
    expect(out.findings[0]!.title).toContain('non-standard port 33890');
    expect(out.findings[0]!.title).toBe(
      'Remote Desktop (RDP) on non-standard port 33890 reachable from the internet on 203.0.113.10',
    );
  });

  it('matches a probed service on a non-standard port for domain jobs too', () => {
    const out = exp002.evaluate(
      input(
        { ports: [openPort(IP4, 2222, 'ssh', { serviceMethod: 'probed', product: 'OpenSSH' })] },
        {},
        { checks: ['tcp_ports'], administrativeServices: DEFAULT_ADMINISTRATIVE_SERVICES },
      ),
    );
    expect(out.findings[0]).toMatchObject({
      hostname: 'example.com',
      component: '203.0.113.10:2222',
      severity: 'medium',
      confidence: 'high',
    });
  });

  it('does not match by service when the service was not probed', () => {
    const out = exp002.evaluate(
      pinput({
        ports: [openPort(IP4, 33890, 'ms-wbt-server', { serviceMethod: 'table' })],
        portSweeps: [sweep({ open: 1 })],
      }),
    );
    expect(out.findings).toEqual([]);
  });

  it.each(['tcpwrapped', 'unknown', 'ms-wbt-server?', ''])(
    'an inconclusive probe (%j) on a non-standard RDP port neither raises nor resolves',
    (service) => {
      const out = exp002.evaluate(
        pinput(
          {
            ports: [openPort(IP4, 33890, service, { serviceMethod: 'probed' })],
            portSweeps: [sweep({ open: 1 })],
          },
          { ports: prevOpen(33890), portSweeps: prevSweep({ open: 1 }) },
        ),
      );
      expect(out.checked).toEqual([]);
    },
  );

  it('a positively identified non-policy service on the port is checked', () => {
    const out = exp002.evaluate(
      pinput(
        {
          ports: [openPort(IP4, 33890, 'http', { serviceMethod: 'probed', product: 'nginx' })],
          portSweeps: [sweep({ open: 1 })],
        },
        { ports: prevOpen(33890), portSweeps: prevSweep({ open: 1 }) },
      ),
    );
    expect(out).toEqual({
      findings: [],
      checked: [{ hostname: IP4, component: '203.0.113.10:33890' }],
    });
  });

  it('WinRM (5985) open is high', () => {
    const out = exp002.evaluate(
      pinput({ ports: [openPort(IP4, 5985)], portSweeps: [sweep({ open: 1 })] }),
    );
    expect(out.findings[0]).toMatchObject({
      component: '203.0.113.10:5985',
      severity: 'high',
      evidence: { policy: { service: 'WinRM (HTTP)' } },
    });
  });

  it('a previously open admin port absent from a reliable sweep is checked', () => {
    const out = exp002.evaluate(
      pinput(
        { ports: [openPort(IP4, 443)], portSweeps: [sweep({ open: 1 })] },
        { ports: prevOpen(443, 3389), portSweeps: prevSweep({ open: 2 }) },
      ),
    );
    expect(out.findings).toEqual([]);
    expect(out.checked).toEqual([{ hostname: IP4, component: '203.0.113.10:3389' }]);
  });
});

describe('scan reliability', () => {
  it('sweep with nothing open or closed after a port was open → unreliable, PERIM-002, nothing checked', () => {
    const i = pinput(
      { portSweeps: [sweep({ open: 0, closed: 0, filtered: 65535 })] },
      { ports: prevOpen(443), portSweeps: prevSweep({ open: 1 }) },
    );
    expect([...unreliableAddresses(i)]).toEqual([IP4]);
    expect(sweptAbsent(i)).toEqual([]);
    expect(exp001.evaluate(i).checked).toEqual([]);
    expect(exp002.evaluate(i).checked).toEqual([]);
    const out = perim002.evaluate(i);
    expect(out.findings).toHaveLength(1);
    expect(out.findings[0]).toMatchObject({
      hostname: IP4,
      component: 'scan-reliability:203.0.113.10',
      severity: 'medium',
      confidence: 'medium',
      title: 'Scan of 203.0.113.10 may have been blocked or distorted by the firewall',
    });
    expect(out.checked).toEqual([]);
  });

  it('previously open ports gone and nothing closed → unreliable even if a new port is open', () => {
    const i = pinput(
      { ports: [openPort(IP4, 8080)], portSweeps: [sweep({ open: 1, closed: 0 })] },
      { ports: prevOpen(443), portSweeps: prevSweep({ open: 1 }) },
    );
    expect(unreliableAddresses(i).has(IP4)).toBe(true);
    expect(exp001.evaluate(i).findings).toEqual([]);
  });

  it('a sweep with a closed port is reliable even if every previous open port is gone', () => {
    const i = pinput(
      { portSweeps: [sweep({ open: 0, closed: 3, filtered: 65532 })] },
      { ports: prevOpen(443), portSweeps: prevSweep({ open: 1 }) },
    );
    expect(unreliableAddresses(i).size).toBe(0);
    expect(exp001.evaluate(i).checked).toEqual([{ hostname: IP4, component: '203.0.113.10:443' }]);
  });

  it('SYN-proxy suspected sweep → PERIM-002', () => {
    const i = pinput(
      { portSweeps: [sweep({ open: 600, synProxySuspected: true })] },
      { ports: prevOpen(443), portSweeps: prevSweep({ open: 1 }) },
    );
    expect(perim002.evaluate(i).findings.map((f) => f.component)).toEqual([
      'scan-reliability:203.0.113.10',
    ]);
    expect(exp001.evaluate(i)).toEqual({ findings: [], checked: [] });
  });

  it('unused /25 address (never open, nothing open or closed now) is not unreliable', () => {
    const i = pinput(
      {
        ports: [openPort(IP4, 443)],
        portSweeps: [sweep({ open: 1 }), sweep({ ipAddress: IP_B, open: 0, closed: 0 })],
      },
      {},
      { addresses: [IP4, IP_B, '203.0.113.12'] },
    );
    expect(unreliableAddresses(i).size).toBe(0);
    const out = perim002.evaluate(i);
    expect(out.findings).toEqual([]);
    // .12 has no evidence in this job: neither raised nor checked.
    expect(out.checked).toEqual([
      { hostname: IP4, component: 'scan-reliability:203.0.113.10' },
      { hostname: IP_B, component: 'scan-reliability:203.0.113.11' },
    ]);
  });

  it('quick scan: every listed port filtered while 3389 was open before → unreliable', () => {
    const quickPorts = Array.from({ length: 36 }, (_, n) => (n === 0 ? 3389 : 8000 + n));
    const i = pinput(
      { ports: quickPorts.map((p) => portState(IP4, p, 'filtered')) },
      { ports: prevOpen(3389) },
    );
    expect(unreliableAddresses(i).has(IP4)).toBe(true);
    expect(exp002.evaluate(i).checked).toEqual([]);
    expect(perim002.evaluate(i).findings).toHaveLength(1);
  });

  it('quick scan with a closed port is reliable and resolves the filtered admin port', () => {
    const i = pinput(
      { ports: [portState(IP4, 3389, 'filtered'), portState(IP4, 80, 'closed')] },
      { ports: prevOpen(3389) },
    );
    expect(unreliableAddresses(i).size).toBe(0);
    expect(exp002.evaluate(i).checked).toContainEqual({
      hostname: IP4,
      component: '203.0.113.10:3389',
    });
  });

  describe('quick scan SYN-proxy / tarpit guard (I1)', () => {
    const LIST = [21, 22, 23, 445, 1433, 3306, 3389, 5432, 5900, 5985, 6379, 9200, 11211, 27017];
    const wrapped = (p: number) =>
      port(
        { ipAddress: IP4, port: p, state: 'open', service: 'tcpwrapped' },
        { evidence: { method: 'nmap-sT', serviceMethod: 'probed' } },
      );

    it('every listed port open and none identified → unreliable, PERIM-002, no EXP-002', () => {
      const i = pinput({ ports: LIST.map(wrapped) });
      expect([...unreliableAddresses(i)]).toEqual([IP4]);
      expect(exp002.evaluate(i).findings).toEqual([]);
      expect(exp001.evaluate(i)).toEqual({ findings: [], checked: [] });
      const out = perim002.evaluate(i);
      expect(out.findings.map((f) => f.evidence['reason'])).toEqual(['listed_ports_all_open']);
      expect(out.checked).toEqual([]);
    });

    it('≥90% open with none identified is still unreliable', () => {
      const ports = LIST.map((p, n) => (n === 0 ? portState(IP4, p, 'closed') : wrapped(p)));
      expect(unreliableAddresses(pinput({ ports })).has(IP4)).toBe(true);
    });

    it('one positively identified service makes the scan believable', () => {
      const ports = LIST.map((p) =>
        p === 22
          ? port(
              { ipAddress: IP4, port: 22, state: 'open', service: 'ssh' },
              { evidence: { serviceMethod: 'probed', product: 'OpenSSH' } },
            )
          : wrapped(p),
      );
      expect(unreliableAddresses(pinput({ ports })).size).toBe(0);
    });

    it('a few open ports out of the list are normal', () => {
      const ports = LIST.map((p) =>
        p === 22 || p === 3389 ? wrapped(p) : portState(IP4, p, 'filtered'),
      );
      expect(unreliableAddresses(pinput({ ports })).size).toBe(0);
    });

    describe('timed-out (partial) full sweeps are not quick scans (Ruling 20)', () => {
      const OPEN = [22, 80, 443, 5432, 6379, 8080, 8443, 9200, 10250, 27017, 11211];
      const unidentified = (p: number) =>
        port(
          { ipAddress: IP4, port: p, state: 'open', service: null },
          { evidence: { serviceIdentification: 'failed' } },
        );
      const rdp = openPort(IP4, 3389, 'ms-wbt-server', {
        method: 'nmap-sT',
        serviceMethod: 'probed',
        product: 'Microsoft Terminal Services',
      });
      const partialSweep = (fields: Partial<PortSweepObservation> = {}) =>
        portSweep({ ipAddress: IP4, open: 12, closed: 0, ...fields }, { status: 'partial' });

      it('>=10 unidentified open ports + identified RDP: no PERIM-002, EXP-002 raised', () => {
        const i = pinput({
          ports: [...OPEN.map(unidentified), rdp],
          portSweeps: [partialSweep()],
        });
        expect(unreliableAddresses(i).size).toBe(0);
        expect(perim002.evaluate(i).findings).toEqual([]);
        expect(exp002.evaluate(i).findings.map((f) => f.component)).toContain('203.0.113.10:3389');
      });

      it('without any identified service it is still not a quick scan', () => {
        const i = pinput({ ports: OPEN.map(unidentified), portSweeps: [partialSweep()] });
        expect(unreliableAddresses(i).size).toBe(0);
      });

      it('never resolves a previously open port', () => {
        const i = pinput(
          { ports: [openPort(IP4, 443)], portSweeps: [partialSweep({ open: 1 })] },
          { ports: [openPort(IP4, 443), openPort(IP4, 8080)] },
        );
        expect(sweptAbsent(i)).toEqual([]);
      });

      const resolutionsOf = (i: EvaluationInput) =>
        evaluate(i, RULES).resolutions.map((r) => `${r.ruleId}|${r.component}`);

      it('(a) partial sweep, open=0, previously open port: resolves nothing (PERIM-002 stays)', () => {
        const i = pinput(
          { portSweeps: [partialSweep({ open: 0, closed: 0, filtered: 30000 })] },
          { ports: [openPort(IP4, 443, 'https')] },
        );
        expect(resolutionsOf(i)).toEqual([]);
      });

      it('(b) partial sweep with open ports: resolves nothing, PERIM-002 included', () => {
        const i = pinput(
          { ports: [openPort(IP4, 443, 'https')], portSweeps: [partialSweep({ open: 1 })] },
          { ports: [openPort(IP4, 443, 'https'), openPort(IP4, 8080, 'http')] },
        );
        expect(resolutionsOf(i)).toEqual([]);
      });

      it('a partial sweep resolves nothing in any rule (EXP-001/002, PERIM-001/002)', () => {
        const i = pinput(
          {
            ports: [openPort(IP4, 80, 'http')],
            portSweeps: [partialSweep({ open: 1, closed: 5 })],
          },
          {
            ports: [openPort(IP4, 80, 'http'), openPort(IP4, 3389, 'ms-wbt-server')],
            portSweeps: [sweep({ open: 2 })],
          },
        );
        expect(resolutionsOf(i)).toEqual([]);
      });

      it('a previous partial sweep that suspected a SYN proxy flags the quick scan (M1)', () => {
        const i = pinput(
          { ports: [openPort(IP4, 443), portState(IP4, 80, 'closed')] },
          {
            portSweeps: [
              portSweep({ ipAddress: IP4, synProxySuspected: true }, { status: 'partial' }),
            ],
          },
        );
        expect(perim002.evaluate(i).findings.map((f) => f.evidence['reason'])).toEqual([
          'previous_sweep_syn_proxy_suspected',
        ]);
      });

      it('a partial sweep that suspected a SYN proxy is unreliable (syn_proxy_suspected)', () => {
        const i = pinput({
          ports: OPEN.map(unidentified),
          portSweeps: [partialSweep({ synProxySuspected: true })],
        });
        expect(unreliableAddresses(i).has(IP4)).toBe(true);
        expect(perim002.evaluate(i).findings.map((f) => f.evidence['reason'])).toEqual([
          'syn_proxy_suspected',
        ]);
      });
    });

    it('latest previous sweep suspected a SYN proxy → the quick scan is unreliable too', () => {
      const ports = [openPort(IP4, 443), portState(IP4, 80, 'closed')];
      const i = pinput(
        { ports },
        { portSweeps: prevSweep({ open: 65535, closed: 0, synProxySuspected: true }) },
      );
      expect([...unreliableAddresses(i)]).toEqual([IP4]);
      const out = perim002.evaluate(i);
      expect(out.findings.map((f) => f.evidence['reason'])).toEqual([
        'previous_sweep_syn_proxy_suspected',
      ]);
      // An unreliable quick scan never resolves PERIM-002.
      expect(out.checked).toEqual([]);
      expect(exp001.evaluate(i).checked).toEqual([]);
    });

    it('a suspected SYN proxy in the previous sweeps is never a baseline for EXP-001', () => {
      const i = pinput(
        { ports: [openPort(IP4, 8443)], portSweeps: [sweep({ open: 1, closed: 4 })] },
        { portSweeps: prevSweep({ open: 65535, synProxySuspected: true }) },
      );
      expect(exp001.evaluate(i).findings).toEqual([]);
    });
  });

  describe('stage 2 (service identification) failed: open ports uploaded partial', () => {
    const partialOpen = (p: number) =>
      port(
        { ipAddress: IP4, port: p, state: 'open', service: null },
        { status: 'partial', evidence: { method: 'nmap-sT', serviceIdentification: 'failed' } },
      );

    it.each([
      ['with closed ports', 3],
      ['with no closed port', 0],
    ])('%s: the port still counts as open — nothing resolved, no PERIM-002', (_, closed) => {
      const i = pinput(
        { ports: [partialOpen(3389)], portSweeps: [sweep({ open: 1, closed })] },
        { ports: prevOpen(3389), portSweeps: prevSweep({ open: 1, closed: 3 }) },
      );
      expect(unreliableAddresses(i).size).toBe(0);
      expect(sweptAbsent(i)).toEqual([]);
      const r = evaluate(i, RULES);
      expect(r.resolutions.filter((x) => x.component === '203.0.113.10:3389')).toEqual([]);
      expect(r.upserts.filter((u) => u.ruleId === 'PERIM-002')).toEqual([]);
    });

    it('a partial open port in the baseline is open: still open now is not "newly" open', () => {
      const i = pinput(
        { ports: [openPort(IP4, 3389)], portSweeps: [sweep({ open: 1, closed: 3 })] },
        { ports: asPrevious([partialOpen(3389)]), portSweeps: prevSweep({ open: 1, closed: 3 }) },
      );
      expect(exp001.evaluate(i).findings).toEqual([]);
    });
  });

  it('failed sweeps are ignored (neither reliable nor unreliable)', () => {
    const failed = portSweep(
      { ipAddress: IP4, open: 0, closed: 0, filtered: 0 },
      { status: 'error' },
    );
    const i = pinput({ portSweeps: [failed] }, { ports: prevOpen(443) });
    expect(unreliableAddresses(i).size).toBe(0);
    expect(sweptAbsent(i)).toEqual([]);
  });
});

describe('perimeter fingerprints', () => {
  it.each([
    [{ title: 'FortiGate' }, 'fortigate_admin'],
    [{ title: 'FortiGate SSL-VPN Portal' }, 'fortigate_sslvpn'],
    [{ title: 'GlobalProtect Portal' }, 'paloalto_globalprotect'],
    [{ title: 'PAN-OS Web Interface' }, 'paloalto_panos_admin'],
    [{ title: 'SSL VPN Service' }, 'cisco_asa_anyconnect'],
    [{ server: 'webvpn' }, 'cisco_asa_anyconnect'],
    [{ title: 'SonicWall - Authentication' }, 'sonicwall_admin'],
    [{ title: 'Gaia Portal' }, 'checkpoint_gaia'],
    [{ title: 'Check Point Mobile Access SSL VPN' }, 'checkpoint_sslvpn'],
    [{ title: 'Sophos UTM WebAdmin' }, 'sophos_admin'],
    [{ title: 'pfSense - Login' }, 'pfsense'],
    [{ nmapProduct: 'OPNsense' }, 'opnsense'],
  ])('%o → %s', (evidence, key) => {
    expect(matchManagement(evidence)?.key).toBe(key);
  });

  it.each([
    [
      { title: 'SonicWall - Virtual Office', server: 'SonicWALL', certIssuer: 'SonicWall Inc' },
      'sonicwall_sslvpn',
      3,
    ],
    [{ title: 'Check Point Mobile Access Portal', server: 'CPWS' }, 'checkpoint_sslvpn', 2],
    [
      { title: 'GlobalProtect Portal', certIssuer: 'Palo Alto Networks' },
      'paloalto_globalprotect',
      2,
    ],
  ])('the title decides the kind; vendor signals add confidence: %o', (evidence, key, n) => {
    const m = matchManagementSignals(evidence);
    expect(m?.fingerprint.key).toBe(key);
    expect(m?.fingerprint.kind).toBe('vpn');
    expect(m?.signals).toHaveLength(n);
  });

  it('without a title match, vendor-only signals report management', () => {
    expect(matchManagement({ certIssuer: 'O=Fortinet' })?.key).toBe('fortigate_admin');
    expect(matchManagement({ title: 'Welcome', server: 'SonicWALL' })?.kind).toBe('management');
  });

  it('ordinary pages do not match', () => {
    expect(matchManagement({ title: 'Welcome to nginx!', server: 'nginx' })).toBeNull();
    expect(matchManagement({})).toBeNull();
  });
});

describe('PERIM-001 firewall/VPN management interface', () => {
  it('FortiGate title on 10443 → high, medium confidence on one signal', () => {
    const out = perim001.evaluate(pinput({ http: [webAt(10443, { title: 'FortiGate' })] }));
    expect(out.findings).toHaveLength(1);
    expect(out.findings[0]).toMatchObject({
      hostname: IP4,
      component: '203.0.113.10:10443',
      severity: 'high',
      confidence: 'medium',
      exposure: 'network_service',
    });
    expect(out.findings[0]!.description).toMatch(/not evidence that the device has been accessed/);
    expect(out.findings[0]!.evidence).toMatchObject({
      fingerprint: 'fortigate_admin',
      kind: 'management',
      signals: ['title'],
    });
  });

  it('title plus Fortinet certificate issuer → high confidence', () => {
    const out = perim001.evaluate(
      pinput({
        http: [webAt(10443, { title: 'FortiGate' })],
        tls: [certAt(10443, 'CN=FG100F, OU=FortiGate, O=Fortinet, C=US')],
      }),
    );
    expect(out.findings[0]).toMatchObject({ severity: 'high', confidence: 'high' });
  });

  it('VPN portals with vendor-wide signals stay vpn/medium', () => {
    const sonic = perim001.evaluate(
      pinput({
        http: [webAt(443, { title: 'SonicWall - Virtual Office', server: 'SonicWALL' })],
        tls: [certAt(443, 'CN=SonicWall Inc')],
      }),
    );
    expect(sonic.findings[0]).toMatchObject({ severity: 'medium', confidence: 'high' });
    const cp = perim001.evaluate(
      pinput({ http: [webAt(443, { title: 'Check Point Mobile Access Portal', server: 'CPWS' })] }),
    );
    expect(cp.findings[0]).toMatchObject({ severity: 'medium', evidence: { kind: 'vpn' } });
    const gp = perim001.evaluate(
      pinput({
        http: [webAt(443, { title: 'GlobalProtect Portal' })],
        tls: [certAt(443, 'O=Palo Alto Networks')],
      }),
    );
    expect(gp.findings[0]).toMatchObject({
      severity: 'medium',
      evidence: { fingerprint: 'paloalto_globalprotect' },
    });
  });

  it('GlobalProtect portal → medium', () => {
    const out = perim001.evaluate(
      pinput({ http: [webAt(443, { title: 'GlobalProtect Portal' })] }),
    );
    expect(out.findings[0]).toMatchObject({ component: '203.0.113.10:443', severity: 'medium' });
  });

  it('a port product from service identification counts as a signal', () => {
    const out = perim001.evaluate(
      pinput({
        ports: [openPort(IP4, 4443, 'https', { serviceMethod: 'probed', product: 'pfSense' })],
        portSweeps: [sweep({ open: 1 })],
      }),
    );
    expect(out.findings[0]).toMatchObject({ component: '203.0.113.10:4443', severity: 'high' });
  });

  it('checked: web without a match, and swept-absent ports; nothing for unreliable IPs', () => {
    const reliable = perim001.evaluate(
      pinput(
        {
          ports: [openPort(IP4, 443)],
          portSweeps: [sweep({ open: 1 })],
          http: [webAt(443, { title: 'Welcome' })],
        },
        { ports: prevOpen(443, 10443), portSweeps: prevSweep({ open: 2 }) },
      ),
    );
    expect(reliable.findings).toEqual([]);
    expect(reliable.checked).toEqual([
      { hostname: IP4, component: '203.0.113.10:443' },
      { hostname: IP4, component: '203.0.113.10:10443' },
    ]);

    const unreliable = perim001.evaluate(
      pinput(
        { portSweeps: [sweep({ open: 0, closed: 0 })], http: [webAt(443, { title: 'Welcome' })] },
        { ports: prevOpen(443), portSweeps: prevSweep({ open: 1 }) },
      ),
    );
    expect(unreliable.checked).toEqual([]);
  });

  it('failed HTTP observations are not evidence', () => {
    const out = perim001.evaluate(
      pinput({ http: [webAt(443, { title: 'FortiGate' }, IP4, 'error')] }),
    );
    expect(out).toEqual({ findings: [], checked: [] });
  });

  it('advisory mentions patching, KEV and restricting management access', () => {
    const f = perim001.evaluate(pinput({ http: [webAt(10443, { title: 'FortiGate' })] }))
      .findings[0]!;
    const a = perim001.advisory(f, perimeterContext());
    const text = [a.summary, ...a.recommendedActions].join(' ');
    expect(text).toMatch(/firmware/i);
    expect(text).toMatch(/Known Exploited Vulnerabilities/);
    expect(text).toMatch(/internal|management network/i);
    expect(a.references.length).toBeGreaterThan(0);
  });
});

describe('perimeter rules through the evaluator', () => {
  it('fingerprints use the target id and the IP as hostname', () => {
    const res = evaluate(
      pinput({
        ports: [openPort(IP4, 3389)],
        portSweeps: [sweep({ open: 1 })],
        http: [webAt(10443, { title: 'FortiGate' })],
      }),
      RULES,
    );
    expect(res.errors).toEqual([]);
    expect(res.upserts.map((u) => `${u.ruleId}|${u.hostname}|${u.component}`).sort()).toEqual([
      'EXP-002|203.0.113.10|203.0.113.10:3389',
      'PERIM-001|203.0.113.10|203.0.113.10:10443',
    ]);
    const exp = res.upserts.find((u) => u.ruleId === 'EXP-002')!;
    expect(exp.fingerprint).toBe(
      fingerprint('EXP-002', PERIMETER_TARGET_ID, IP4, '203.0.113.10:3389'),
    );
  });

  it('a reliable sweep with no open port still resolves previously open ports', () => {
    const res = evaluate(
      pinput(
        { portSweeps: [sweep({ open: 0, closed: 12, filtered: 65523 })] },
        { ports: prevOpen(3389), portSweeps: prevSweep({ open: 1 }) },
      ),
      RULES,
    );
    expect(res.upserts).toEqual([]);
    expect(res.resolutions.map((r) => `${r.ruleId}|${r.component}`).sort()).toEqual([
      'EXP-001|203.0.113.10:3389',
      'EXP-002|203.0.113.10:3389',
      'PERIM-001|203.0.113.10:3389',
      'PERIM-002|scan-reliability:203.0.113.10',
    ]);
  });

  it('only the perimeter rule set runs for perimeter contexts', () => {
    const i = pinput({ portSweeps: [sweep({ open: 0 })] });
    i.context.checks = [
      'tcp_ports',
      'service_identification',
      'perimeter_web',
      'dns',
      'http_headers',
      'tls',
    ];
    const res = evaluate(i, RULES);
    const ran = RULES.map((r) => r.id).filter((id) => !res.skipped.includes(id));
    for (const id of ran) {
      expect([
        'EXP-001',
        'EXP-002',
        'PERIM-001',
        'PERIM-002',
        'SOFT-001',
        'SOFT-002',
        'HTTP-005',
        'TLS-001',
        'TLS-003',
        'TLS-004',
      ]).toContain(id);
    }
    expect(ran).toEqual(expect.arrayContaining(['PERIM-001', 'PERIM-002']));
  });

  it('registers PERIM-001/002 and bumps EXP to version 2', () => {
    expect(perimeterRules.map((r) => r.id)).toEqual(['PERIM-001', 'PERIM-002']);
    expect(ruleById('PERIM-001')).toMatchObject({
      version: 1,
      category: 'exposure',
      subjects: ['perimeter'],
    });
    expect(ruleById('PERIM-002')).toMatchObject({
      version: 1,
      category: 'exposure',
      subjects: ['perimeter'],
    });
    expect(ruleById('EXP-001')).toMatchObject({ version: 2, subjects: ['domain', 'perimeter'] });
    expect(ruleById('EXP-002')).toMatchObject({ version: 2, subjects: ['domain', 'perimeter'] });
    for (const id of ['SOFT-001', 'SOFT-002', 'HTTP-005', 'TLS-001', 'TLS-003', 'TLS-004']) {
      expect(ruleById(id)?.subjects).toEqual(['domain', 'perimeter']);
    }
  });
});

describe('HTTP/TLS rules on perimeter jobs', () => {
  const PERIMETER_CHECKS = ['tcp_ports', 'service_identification', 'perimeter_web'];

  it('HTTP-005, TLS-001, TLS-003 and TLS-004 run with the perimeter profile checks', () => {
    const i = pinput({
      ports: [openPort(IP4, 443)],
      portSweeps: [sweep({ open: 1 })],
      http: [webAt(443, { server: 'Apache/2.4.49 (Unix)' })],
      tls: [
        tls({
          hostname: IP4,
          ipAddress: IP4,
          port: 443,
          notBefore: '2025-01-01T00:00:00.000Z',
          notAfter: '2026-01-01T00:00:00.000Z',
          protocolVersion: 'TLSv1',
          hostnameMatches: null,
          subjectAltNames: [],
        }),
      ],
    });
    i.context.checks = PERIMETER_CHECKS;
    const ids = ['HTTP-005', 'TLS-001', 'TLS-003', 'TLS-004'];
    const res = evaluate(
      i,
      ids.map((id) => ruleById(id)!),
    );
    expect(res.skipped).toEqual([]);
    expect(res.errors).toEqual([]);
    const raised = new Set(res.upserts.map((u) => u.ruleId));
    expect(raised).toEqual(new Set(['HTTP-005', 'TLS-001', 'TLS-004']));
    const expired = res.upserts.find((u) => u.ruleId === 'TLS-001')!;
    expect(expired.hostname).toBe(IP4);
    expect(expired.fingerprint.startsWith(`TLS-001|${PERIMETER_TARGET_ID}|${IP4}|`)).toBe(true);
    // TLS-003 ran (not skipped) and checked the expired certificate without raising.
    expect(res.resolutions.some((r) => r.ruleId === 'TLS-003')).toBe(true);
  });
});

describe('SOFT-002 on a perimeter target', () => {
  const INTEL: SoftwareIntel = {
    asOf: '2026-10-21T00:00:00.000Z',
    eolCycles: [],
    advisories: [
      {
        cveId: 'CVE-2099-0001',
        product: 'apache_httpd',
        ranges: [{ startIncluding: '2.4.0', endExcluding: '2.4.50' }],
        cvss: 7.5,
        kev: true,
        kevDateAdded: '2021-10-06',
        ransomware: false,
        title: 'Synthetic path traversal',
      },
    ],
  };

  it('uses the IP as the finding hostname', () => {
    const svc: PortObservation = port(
      { ipAddress: IP4, port: 8443, service: 'https' },
      { evidence: { product: 'Apache httpd', version: '2.4.49', serviceMethod: 'probed' } },
    );
    const i = pinput({ ports: [svc], portSweeps: [sweep({ open: 1 })] });
    i.context.softwareIntel = INTEL;
    const res = evaluate(i, [ruleById('SOFT-002')!]);
    expect(res.upserts).toHaveLength(1);
    expect(res.upserts[0]!.hostname).toBe(IP4);
  });
});
