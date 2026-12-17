import { describe, expect, it } from 'vitest';
import {
  PERIMETER_PROFILE_KEYS,
  isPerimeterSnapshot,
  scanJobSchema,
  scanProfileConfigSchema,
  scopeSnapshotSchema,
} from './scans.ts';

const id = '11111111-1111-4111-8111-111111111111';
const full = {
  active: true,
  checks: ['tcp_ports'],
  tcpPorts: [],
  portSweep: { from: 1, to: 65535 },
  timeouts: { connectMs: 3000, readMs: 5000, targetSeconds: 600 },
  concurrency: 1,
  ratePerSecond: 10,
  maxTargets: 256,
};
const profile = { key: 'perimeter_full', version: 1, config: full };
const perimeterSnap = {
  version: 1,
  kind: 'perimeter',
  createdAt: '2026-12-17T10:00:00.000Z',
  requestedBy: null,
  trigger: 'schedule',
  perimeter: { targetId: id, groupId: id, cidr: '203.0.113.0/24', label: 'DMZ' },
  profile,
  addresses: ['203.0.113.5'],
  approvedNetworks: ['203.0.113.0/24'],
};
const domainSnap = {
  version: 1,
  createdAt: '2026-12-17T10:00:00.000Z',
  requestedBy: null,
  trigger: 'manual',
  domain: {
    id,
    fqdn: 'example.com',
    verificationStatus: 'verified',
    verificationMethod: 'dns_txt',
    verificationExpiresAt: null,
  },
  profile,
  targets: [],
};

describe('scope snapshot union', () => {
  it('accepts a perimeter snapshot and a domain snapshot', () => {
    expect(isPerimeterSnapshot(scopeSnapshotSchema.parse(perimeterSnap))).toBe(true);
    const d = scopeSnapshotSchema.parse(domainSnap);
    expect(isPerimeterSnapshot(d)).toBe(false);
    expect('perimeterExcluded' in d && d.perimeterExcluded).toEqual([]);
  });
  it('rejects a perimeter snapshot without addresses', () => {
    expect(scopeSnapshotSchema.safeParse({ ...perimeterSnap, addresses: [] }).success).toBe(false);
  });
});

describe('perimeter profile config', () => {
  it('portSweep needs tcp_ports and excludes tcpPorts', () => {
    expect(scanProfileConfigSchema.safeParse({ ...full, checks: ['perimeter_web'] }).success).toBe(
      false,
    );
    expect(scanProfileConfigSchema.safeParse({ ...full, tcpPorts: [22] }).success).toBe(false);
    expect(
      scanProfileConfigSchema.safeParse({ ...full, portSweep: { from: 10, to: 5 } }).success,
    ).toBe(false);
    expect(scanProfileConfigSchema.safeParse(full).success).toBe(true);
  });
  it('perimeter_web is a network check and keys are exported', () => {
    expect(
      scanProfileConfigSchema.safeParse({ ...full, active: false, checks: ['perimeter_web'] })
        .success,
    ).toBe(false);
    expect(PERIMETER_PROFILE_KEYS).toEqual(['perimeter_quick', 'perimeter_full']);
  });
});

describe('scan job schema', () => {
  it('allows perimeter job type with a target', () => {
    const shape = scanJobSchema.shape;
    expect(shape.jobType.safeParse('perimeter').success).toBe(true);
    expect(shape.perimeterTarget.safeParse({ id, label: 'DMZ' }).success).toBe(true);
    expect(shape.perimeterTarget.safeParse(null).success).toBe(true);
  });
});
