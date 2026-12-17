import {
  createExpectedPortRequestSchema,
  createPerimeterGroupRequestSchema,
  createPerimeterTargetRequestSchema,
  perimeterScanRequestSchema,
  revokeExpectedPortRequestSchema,
  updatePerimeterTargetRequestSchema,
} from '@exdomainvault/shared';
import { Hono, type Context } from 'hono';
import { z } from 'zod';
import { parseJsonBody, uuidParam } from '../lib/validation.ts';
import { requirePermission } from '../middleware/auth.ts';
import type { Actor } from '../services/domains.ts';
import {
  addExpectedPort,
  createGroup,
  createTarget,
  deleteGroup,
  getTargetDetail,
  listGroups,
  listTargets,
  revokeExpectedPort,
  updateGroup,
  updateTarget,
} from '../services/perimeter.ts';
import { createPerimeterScan } from '../services/perimeter-scans.ts';
import type { AppBindings } from '../types.ts';

const actorOf = (c: Context<AppBindings>): Actor => ({
  userId: c.get('user').id,
  requestId: c.get('requestId'),
});

const updateGroupRequestSchema = z
  .strictObject({
    name: createPerimeterGroupRequestSchema.shape.name.optional(),
    description: createPerimeterGroupRequestSchema.shape.description,
  })
  .refine((v) => v.name !== undefined || v.description !== undefined, {
    message: 'Provide at least one field to change.',
  });

/** Perimeter IP scanning: groups, targets, scan requests and expected-port markings. */
export function perimeterRoutes(deps: { now?: () => Date } = {}) {
  const now = deps.now ?? (() => new Date());
  const manage = requirePermission('scan_policies:manage');
  const read = requirePermission('assets:read');
  const mark = requirePermission('findings:accept_risk');
  const scan = requirePermission('scans:request');
  return new Hono<AppBindings>()
    .get('/groups', read, async (c) => {
      const db = await c.get('db')();
      return c.json({ items: await listGroups(db) });
    })
    .post('/groups', manage, async (c) => {
      const body = await parseJsonBody(c, createPerimeterGroupRequestSchema);
      const db = await c.get('db')();
      return c.json(await createGroup(db, body, actorOf(c), now()), 201);
    })
    .patch('/groups/:id', manage, async (c) => {
      const id = uuidParam(c, 'id');
      const body = await parseJsonBody(c, updateGroupRequestSchema);
      const db = await c.get('db')();
      return c.json(await updateGroup(db, id, body, actorOf(c), now()));
    })
    .delete('/groups/:id', manage, async (c) => {
      const id = uuidParam(c, 'id');
      const db = await c.get('db')();
      await deleteGroup(db, id, actorOf(c));
      return c.body(null, 204);
    })
    .get('/targets', read, async (c) => {
      const db = await c.get('db')();
      return c.json({ items: await listTargets(db, now()) });
    })
    .post('/targets', manage, async (c) => {
      const body = await parseJsonBody(c, createPerimeterTargetRequestSchema);
      const db = await c.get('db')();
      const target = await createTarget(db, body, actorOf(c), now());
      c.get('logger').info('perimeter_target_created', { targetId: target.id });
      return c.json(target, 201);
    })
    .get('/targets/:id', read, async (c) => {
      const id = uuidParam(c, 'id');
      const db = await c.get('db')();
      return c.json(await getTargetDetail(db, id, now()));
    })
    .patch('/targets/:id', manage, async (c) => {
      const id = uuidParam(c, 'id');
      const body = await parseJsonBody(c, updatePerimeterTargetRequestSchema);
      const db = await c.get('db')();
      return c.json(await updateTarget(db, id, body, actorOf(c), now()));
    })
    .post('/targets/:id/scans', scan, async (c) => {
      const id = uuidParam(c, 'id');
      const body = await parseJsonBody(c, perimeterScanRequestSchema);
      const db = await c.get('db')();
      const jobId = await createPerimeterScan(
        db,
        id,
        { mode: body.mode, reason: body.reason ?? null },
        actorOf(c),
        now(),
        { activeScanningEnabled: c.get('config').activeScanningEnabled },
      );
      c.get('logger').info('perimeter_scan_requested', { targetId: id, jobId, mode: body.mode });
      return c.json({ id: jobId }, 202);
    })
    .post('/targets/:id/expected-ports', mark, async (c) => {
      const id = uuidParam(c, 'id');
      const body = await parseJsonBody(c, createExpectedPortRequestSchema);
      const db = await c.get('db')();
      return c.json(await addExpectedPort(db, id, body, actorOf(c), now()), 201);
    })
    .post('/expected-ports/:id/revoke', mark, async (c) => {
      const id = uuidParam(c, 'id');
      const { reason } = await parseJsonBody(c, revokeExpectedPortRequestSchema);
      const db = await c.get('db')();
      await revokeExpectedPort(db, id, reason, actorOf(c), now());
      return c.body(null, 204);
    });
}
