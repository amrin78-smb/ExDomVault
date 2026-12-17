/**
 * Fingerprints of firewall / VPN-gateway management and portal pages (PERIM-001). Matched against
 * evidence the perimeter checks already collect: the HTML `<title>` and `Server` header of a plain
 * GET, the certificate issuer of a no-SNI TLS handshake, and Nmap's service product.
 *
 * Deterministic and conservative: patterns name a vendor or product explicitly, never a generic
 * word ("Login", "VPN"). Management titles exclude VPN-portal wording so a vendor's VPN portal
 * title never matches its management entry; the title decides the kind and vendor-wide signals add
 * confidence (see `matchManagementSignals`).
 */

export interface ManagementFingerprint {
  key: string;
  /** Human product name used in finding titles. */
  product: string;
  /** `management`: administrative web UI (high); `vpn`: remote-access VPN portal (medium). */
  kind: 'management' | 'vpn';
  match: { title?: RegExp; server?: RegExp; certIssuer?: RegExp; nmapProduct?: RegExp };
}

export type Fingerprint = ManagementFingerprint;

export interface ManagementEvidence {
  title?: string | null;
  server?: string | null;
  certIssuer?: string | null;
  nmapProduct?: string | null;
}

/** VPN-portal wording, excluded from management titles. */
const VPN_WORDS = String.raw`(?!.*(?:SSL[- ]?VPN|Virtual Office|User Portal|Mobile Access|GlobalProtect|AnyConnect))`;
const mgmt = (vendor: string) => new RegExp(`^${VPN_WORDS}.*(?:${vendor})`, 'i');

/**
 * Vendor-wide signals (certificate issuer, Server header, Nmap product) shared by a vendor's
 * management and VPN entries: they confirm the vendor, not which interface it is. The HTML title is
 * the discriminating signal (see `matchManagementSignals`).
 */
const FORTINET = {
  certIssuer: /\bFortinet\b|\bFortiGate\b/i,
  nmapProduct: /\bForti(?:Gate|net|OS)\b/i,
};
const PALO_ALTO = { certIssuer: /\bPalo Alto Networks\b/i };
const SONICWALL = {
  server: /\bSonicWALL\b/i,
  certIssuer: /\bSonicWall\b/i,
  nmapProduct: /\bSonicWall\b/i,
};
const CHECK_POINT = { server: /\bCPWS\b|\bCheck Point\b/i, nmapProduct: /\bCheck Point\b/i };
const SOPHOS = { certIssuer: /\bSophos\b/i, nmapProduct: /\bSophos\b/i };

export const MANAGEMENT_FINGERPRINTS: readonly ManagementFingerprint[] = [
  {
    key: 'fortigate_admin',
    product: 'Fortinet FortiGate',
    kind: 'management',
    match: {
      title: mgmt(String.raw`\bFortiGate\b`),
      ...FORTINET,
    },
  },
  {
    key: 'fortigate_sslvpn',
    product: 'Fortinet FortiGate SSL-VPN',
    kind: 'vpn',
    match: {
      title: /\bForti\w*\b.*\bSSL[- ]?VPN\b|\bSSL[- ]?VPN\b.*\bForti\w*\b/i,
      ...FORTINET,
    },
  },
  {
    key: 'paloalto_panos_admin',
    product: 'Palo Alto Networks PAN-OS',
    kind: 'management',
    match: {
      title: mgmt(String.raw`\bPAN-OS\b|\bPalo Alto Networks\b`),
      ...PALO_ALTO,
      nmapProduct: /\bPAN-OS\b|\bPalo Alto\b(?!.*GlobalProtect)/i,
    },
  },
  {
    key: 'paloalto_globalprotect',
    product: 'Palo Alto Networks GlobalProtect',
    kind: 'vpn',
    match: {
      title: /\bGlobalProtect\b/i,
      ...PALO_ALTO,
      nmapProduct: /\bGlobalProtect\b/i,
    },
  },
  {
    key: 'cisco_asa_anyconnect',
    product: 'Cisco ASA / AnyConnect',
    kind: 'vpn',
    match: {
      title: /\bSSL VPN Service\b|\bAnyConnect\b/i,
      server: /\bwebvpn\b/i,
      nmapProduct: /\bCisco (?:ASA|Adaptive Security Appliance)\b|\bAnyConnect\b/i,
    },
  },
  {
    key: 'sonicwall_admin',
    product: 'SonicWall',
    kind: 'management',
    match: {
      title: mgmt(String.raw`\bSonicWall\b`),
      ...SONICWALL,
    },
  },
  {
    key: 'sonicwall_sslvpn',
    product: 'SonicWall SSL-VPN',
    kind: 'vpn',
    match: {
      title:
        /\bSonicWall\b.*\b(?:SSL[- ]?VPN|Virtual Office)\b|\b(?:SSL[- ]?VPN|Virtual Office)\b.*\bSonicWall\b/i,
      ...SONICWALL,
    },
  },
  {
    key: 'checkpoint_gaia',
    product: 'Check Point Gaia',
    kind: 'management',
    match: {
      title: mgmt(String.raw`\bGaia\b|\bCheck Point\b`),
      ...CHECK_POINT,
    },
  },
  {
    key: 'checkpoint_sslvpn',
    product: 'Check Point Mobile Access / SSL VPN',
    kind: 'vpn',
    match: {
      title:
        /\bCheck Point\b.*\b(?:SSL[- ]?VPN|Mobile Access)\b|\bSSL Network Extender\b|\bMobile Access Portal\b/i,
      ...CHECK_POINT,
    },
  },
  {
    key: 'sophos_admin',
    product: 'Sophos UTM / XG Firewall',
    kind: 'management',
    match: {
      title: mgmt(String.raw`\bSophos\b`),
      ...SOPHOS,
    },
  },
  {
    key: 'sophos_portal',
    product: 'Sophos User Portal / SSL VPN',
    kind: 'vpn',
    match: {
      title:
        /\bSophos\b.*\b(?:User Portal|SSL[- ]?VPN)\b|\b(?:User Portal|SSL[- ]?VPN)\b.*\bSophos\b/i,
      ...SOPHOS,
    },
  },
  {
    key: 'pfsense',
    product: 'pfSense',
    kind: 'management',
    match: {
      title: /\bpfSense\b/i,
      certIssuer: /\bpfSense\b/i,
      nmapProduct: /\bpfSense\b/i,
    },
  },
  {
    key: 'opnsense',
    product: 'OPNsense',
    kind: 'management',
    match: {
      title: /\bOPNsense\b/i,
      certIssuer: /\bOPNsense\b/i,
      nmapProduct: /\bOPNsense\b/i,
    },
  },
];

export interface ManagementMatch {
  fingerprint: ManagementFingerprint;
  /** Evidence fields that matched (`title`, `server`, `certIssuer`, `nmapProduct`). */
  signals: (keyof ManagementEvidence)[];
}

const FIELDS = ['title', 'server', 'certIssuer', 'nmapProduct'] as const;

function signalsOf(
  fingerprint: ManagementFingerprint,
  evidence: ManagementEvidence,
): (keyof ManagementEvidence)[] {
  return FIELDS.filter((field) => {
    const value = evidence[field];
    const re = fingerprint.match[field];
    return typeof value === 'string' && value.length > 0 && re !== undefined && re.test(value);
  });
}

/**
 * The matching fingerprint and its signals, or null.
 *
 * The HTML title decides which interface it is: when the title matches any entry, only
 * title-matching entries are candidates, and the vendor-wide signals (certificate issuer, Server
 * header, Nmap product) only add confidence to the entry the title picked. Without a title match,
 * the vendor-wide signals choose among all entries; ties go to the earlier entry, i.e. management
 * before VPN for the same vendor (the higher-risk reading when the interface cannot be told apart).
 */
export function matchManagementSignals(evidence: ManagementEvidence): ManagementMatch | null {
  const scored = MANAGEMENT_FINGERPRINTS.map((fingerprint) => ({
    fingerprint,
    signals: signalsOf(fingerprint, evidence),
  })).filter((m) => m.signals.length > 0);
  const titled = scored.filter((m) => m.signals.includes('title'));
  let best: ManagementMatch | null = null;
  for (const m of titled.length > 0 ? titled : scored) {
    if (!best || m.signals.length > best.signals.length) best = m;
  }
  return best;
}

export function matchManagement(evidence: ManagementEvidence): Fingerprint | null {
  return matchManagementSignals(evidence)?.fingerprint ?? null;
}
