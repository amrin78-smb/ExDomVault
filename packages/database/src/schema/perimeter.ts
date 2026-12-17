import { sql } from 'drizzle-orm';
import {
  boolean,
  check,
  cidr,
  date,
  index,
  inet,
  integer,
  pgTable,
  text,
  uniqueIndex,
  uuid,
} from 'drizzle-orm/pg-core';
import { createdAt, id, ts, updatedAt } from './common.ts';
import { criticality } from './enums.ts';
import { users } from './users.ts';

/** Named collection of perimeter targets (e.g. "Head office", "Data centre"). */
export const perimeterGroups = pgTable(
  'perimeter_groups',
  {
    id: id(),
    name: text('name').notNull(),
    description: text('description'),
    createdBy: uuid('created_by').references(() => users.id, { onDelete: 'set null' }),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  (t) => [
    uniqueIndex('perimeter_groups_name_key').on(t.name),
    check('perimeter_groups_name_not_empty', sql`length(btrim(${t.name})) > 0`),
  ],
);

/**
 * An IP range (IPv4 /24 or smaller, or a single IPv6 /128) monitored by perimeter scans. Scanning
 * is only ever allowed while the range lies inside an active `approved_networks` entry; the
 * application re-checks at creation, scheduling, claim, heartbeat and ingestion. Targets are
 * disabled (soft delete), never removed, so findings and history stay attributable.
 */
export const perimeterTargets = pgTable(
  'perimeter_targets',
  {
    id: id(),
    groupId: uuid('group_id')
      .notNull()
      .references(() => perimeterGroups.id, { onDelete: 'restrict' }),
    cidr: cidr('cidr').notNull(),
    label: text('label').notNull(),
    criticality: criticality('criticality').notNull().default('medium'),
    enabled: boolean('enabled').notNull().default(true),
    createdBy: uuid('created_by').references(() => users.id, { onDelete: 'set null' }),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
    disabledAt: ts('disabled_at'),
  },
  (t) => [
    uniqueIndex('perimeter_targets_cidr_active_key')
      .on(t.cidr)
      .where(sql`${t.disabledAt} is null`),
    index('perimeter_targets_group_idx').on(t.groupId),
    check('perimeter_targets_enabled_consistent', sql`${t.enabled} = (${t.disabledAt} is null)`),
  ],
);

/** Ports an operator has marked as intentionally open on a perimeter IP (suppresses EXP findings). */
export const perimeterExpectedPorts = pgTable(
  'perimeter_expected_ports',
  {
    id: id(),
    targetId: uuid('target_id')
      .notNull()
      .references(() => perimeterTargets.id, { onDelete: 'cascade' }),
    ipAddress: inet('ip_address').notNull(),
    port: integer('port').notNull(),
    protocol: text('protocol').notNull().default('tcp'),
    note: text('note'),
    reviewBy: date('review_by', { mode: 'string' }),
    createdBy: uuid('created_by').references(() => users.id, { onDelete: 'set null' }),
    createdAt: createdAt(),
    revokedAt: ts('revoked_at'),
    revokedBy: uuid('revoked_by').references(() => users.id, { onDelete: 'set null' }),
    revokeReason: text('revoke_reason'),
  },
  (t) => [
    uniqueIndex('perimeter_expected_ports_active_key')
      .on(t.ipAddress, t.port, t.protocol)
      .where(sql`${t.revokedAt} is null`),
    index('perimeter_expected_ports_target_idx').on(t.targetId),
    check('perimeter_expected_ports_port_range', sql`${t.port} BETWEEN 1 AND 65535`),
  ],
);
