import { describe, expect, it } from 'vitest';
import { observationSchema } from './observations.ts';
import {
  EXPECTED_PORT_MAX_MONTHS,
  PERIMETER_MAX_PREFIX_V4,
  createExpectedPortRequestSchema,
  createPerimeterTargetRequestSchema,
  perimeterScanRequestSchema,
} from './perimeter.ts';

const id = '11111111-1111-4111-8111-111111111111';
const sweep = {
  kind: 'port_sweep',
  targetId: id,
  observedAt: '2026-12-17T10:00:00.000Z',
  checkerVersion: '1.0.0',
  resultStatus: 'success',
  ipAddress: '203.0.113.5',
  protocol: 'tcp',
  portFrom: 1,
  portTo: 65535,
  open: 3,
  closed: 65000,
  filtered: 532,
  synProxySuspected: false,
};

describe('port_sweep observation', () => {
  it('round-trips and rejects negative counts', () => {
    expect(observationSchema.parse(sweep)).toMatchObject({ kind: 'port_sweep', open: 3 });
    expect(observationSchema.safeParse({ ...sweep, open: -1 }).success).toBe(false);
    expect(observationSchema.safeParse({ ...sweep, protocol: 'udp' }).success).toBe(false);
  });
});

describe('perimeter requests', () => {
  it('has the documented limits', () => {
    expect(PERIMETER_MAX_PREFIX_V4).toBe(24);
    expect(EXPECTED_PORT_MAX_MONTHS).toBe(12);
  });
  it('validates request bodies', () => {
    expect(
      createPerimeterTargetRequestSchema.safeParse({
        groupId: id,
        cidr: '203.0.113.0/24',
        label: 'DMZ',
        criticality: 'high',
      }).success,
    ).toBe(true);
    expect(
      createExpectedPortRequestSchema.safeParse({
        ip: '203.0.113.5',
        port: 443,
        note: 'web',
        reviewBy: '2027-01-01',
      }).success,
    ).toBe(true);
    expect(perimeterScanRequestSchema.safeParse({ mode: 'deep' }).success).toBe(false);
  });
});
