import { z } from 'zod';
import { criticalitySchema, severitySchema } from '../domain/severity.ts';
import { observationResultSchema } from './observations.ts';
import { scanJobSchema } from './scans.ts';

/**
 * Perimeter IP scanning: groups of IP-range targets, per-address open ports with expected-port
 * markings, and sweep summaries. Targets are only scanned while an active approved network covers them.
 */

const isoDateTime = z.iso.datetime();

/** IPv4 targets may be at most a /24 (prefix >= 24); IPv6 targets are exactly /128. */
export const PERIMETER_MAX_PREFIX_V4 = 24;
/** An expected-port marking must be reviewed within this many months. */
export const EXPECTED_PORT_MAX_MONTHS = 12;

const cidrSchema = z.string().min(1).max(64);

export const perimeterGroupSchema = z.object({
  id: z.uuid(),
  name: z.string(),
  description: z.string().nullable(),
  targetCount: z.int().min(0),
  createdAt: isoDateTime,
});
export type PerimeterGroup = z.infer<typeof perimeterGroupSchema>;

export const createPerimeterGroupRequestSchema = z.strictObject({
  name: z.string().trim().min(1).max(100),
  description: z.string().trim().max(500).optional(),
});
export type CreatePerimeterGroupRequest = z.input<typeof createPerimeterGroupRequestSchema>;

export const perimeterTargetSchema = z.object({
  id: z.uuid(),
  groupId: z.uuid(),
  groupName: z.string(),
  cidr: z.string(),
  label: z.string(),
  criticality: criticalitySchema,
  enabled: z.boolean(),
  /** The active approved network covering the target, or null ("Not covered"). */
  coverage: z.object({ networkId: z.uuid(), cidr: z.string(), expiresAt: isoDateTime }).nullable(),
  addressCount: z.int().min(1),
  lastQuickScanAt: isoDateTime.nullable(),
  lastFullSweepAt: isoDateTime.nullable(),
  openPorts: z.int().min(0),
  unexpectedOpenPorts: z.int().min(0),
  highestSeverity: severitySchema.nullable(),
  createdAt: isoDateTime,
});
export type PerimeterTarget = z.infer<typeof perimeterTargetSchema>;

export const createPerimeterTargetRequestSchema = z.strictObject({
  groupId: z.uuid(),
  cidr: cidrSchema,
  label: z.string().trim().min(1).max(100),
  criticality: criticalitySchema,
});
export type CreatePerimeterTargetRequest = z.input<typeof createPerimeterTargetRequestSchema>;

export const updatePerimeterTargetRequestSchema = z.strictObject({
  label: z.string().trim().min(1).max(100).optional(),
  criticality: criticalitySchema.optional(),
  enabled: z.boolean().optional(),
  groupId: z.uuid().optional(),
});
export type UpdatePerimeterTargetRequest = z.input<typeof updatePerimeterTargetRequestSchema>;

export const perimeterPortSchema = z.object({
  ip: z.string(),
  port: z.int().min(1).max(65535),
  protocol: z.literal('tcp'),
  service: z.string().nullable(),
  product: z.string().nullable(),
  version: z.string().nullable(),
  firstSeenAt: isoDateTime,
  lastSeenAt: isoDateTime,
  expected: z.object({ id: z.uuid(), note: z.string(), reviewBy: z.string() }).nullable(),
  findingIds: z.array(z.uuid()),
});
export type PerimeterPort = z.infer<typeof perimeterPortSchema>;

export const perimeterSweepSchema = z.object({
  ip: z.string(),
  observedAt: isoDateTime,
  open: z.int().min(0),
  closed: z.int().min(0),
  filtered: z.int().min(0),
  synProxySuspected: z.boolean(),
  /** `partial`: the sweep did not finish (e.g. Nmap host timeout); it proves nothing absent. */
  resultStatus: observationResultSchema,
  /** Nmap stopped the sweep at the host timeout (some ports were never probed). */
  hostTimedOut: z.boolean(),
});
export type PerimeterSweep = z.infer<typeof perimeterSweepSchema>;

export const perimeterTargetDetailSchema = z.object({
  target: perimeterTargetSchema,
  ports: z.array(perimeterPortSchema),
  sweeps: z.array(perimeterSweepSchema),
  recentScans: z.array(scanJobSchema),
});
export type PerimeterTargetDetail = z.infer<typeof perimeterTargetDetailSchema>;

const ipSchema = z.union([z.ipv4(), z.ipv6()]);

export const createExpectedPortRequestSchema = z.strictObject({
  ip: ipSchema,
  port: z.int().min(1).max(65535),
  note: z.string().trim().min(1).max(500),
  /** ISO calendar date (YYYY-MM-DD); the server caps it at `EXPECTED_PORT_MAX_MONTHS`. */
  reviewBy: z.iso.date(),
});
export type CreateExpectedPortRequest = z.input<typeof createExpectedPortRequestSchema>;

export const revokeExpectedPortRequestSchema = z.strictObject({
  reason: z.string().trim().min(1).max(500),
});
export type RevokeExpectedPortRequest = z.input<typeof revokeExpectedPortRequestSchema>;

export const perimeterScanRequestSchema = z.strictObject({
  mode: z.enum(['quick', 'full']),
  reason: z.string().trim().max(500).optional(),
});
export type PerimeterScanRequest = z.input<typeof perimeterScanRequestSchema>;
