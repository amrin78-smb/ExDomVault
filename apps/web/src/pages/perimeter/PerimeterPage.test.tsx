// Perimeter overview and target pages: synthetic data (documentation address ranges).
import type { PerimeterTarget, PerimeterTargetDetail } from '@exdomainvault/shared';
import { cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { apiError, ok, renderAt, stubApi } from '../../testing/stub-api.tsx';

afterEach(() => vi.unstubAllGlobals());

const GROUP_ID = '3f6c1d7e-1111-4a2b-8c3d-000000000001';
const T1 = '3f6c1d7e-2222-4a2b-8c3d-000000000001';
const T2 = '3f6c1d7e-2222-4a2b-8c3d-000000000002';
const NET = '3f6c1d7e-3333-4a2b-8c3d-000000000001';
const EXP = '3f6c1d7e-4444-4a2b-8c3d-000000000001';

const target = (over: Partial<PerimeterTarget> = {}): PerimeterTarget => ({
  id: T1,
  groupId: GROUP_ID,
  groupName: 'Head office',
  cidr: '203.0.113.7/32',
  label: 'Edge firewall',
  criticality: 'high',
  enabled: true,
  coverage: { networkId: NET, cidr: '203.0.113.0/24', expiresAt: '2027-06-30T00:00:00.000Z' },
  addressCount: 1,
  lastQuickScanAt: '2026-12-16T10:00:00.000Z',
  lastFullSweepAt: '2026-12-10T10:00:00.000Z',
  openPorts: 3,
  unexpectedOpenPorts: 1,
  highestSeverity: 'high',
  createdAt: '2026-12-01T10:00:00.000Z',
  ...over,
});

const PATHS = {
  groups: 'GET /api/v1/perimeter/groups',
  targets: 'GET /api/v1/perimeter/targets',
  target: (id: string) => `GET /api/v1/perimeter/targets/${id}`,
  createTarget: 'POST /api/v1/perimeter/targets',
};

const groups = (n = 1) =>
  ok({
    items: [
      {
        id: GROUP_ID,
        name: 'Head office',
        description: null,
        targetCount: n,
        createdAt: '2026-12-01T10:00:00.000Z',
      },
    ],
  });

function stubOverview(role: 'admin' | 'analyst' | 'viewer') {
  return stubApi(role, {
    [PATHS.groups]: groups(2),
    [PATHS.targets]: ok({
      items: [
        target(),
        target({
          id: T2,
          cidr: '198.51.100.10/32',
          label: 'Old VPN',
          coverage: null,
          openPorts: 0,
          unexpectedOpenPorts: 0,
          highestSeverity: null,
          lastQuickScanAt: null,
          lastFullSweepAt: null,
        }),
      ],
    }),
  });
}

describe('Perimeter overview', () => {
  it('shows groups, coverage and a red not-covered warning', async () => {
    stubOverview('viewer');
    renderAt('/perimeter');
    expect(await screen.findByRole('heading', { name: 'Head office' })).toBeInTheDocument();
    expect(screen.getByText('Edge firewall')).toBeInTheDocument();
    expect(screen.getByText(/Approved until/)).toHaveTextContent('Approved until');
    expect(screen.getByText(/Not covered — scans paused/)).toBeInTheDocument();
    const row = screen.getByText('Edge firewall').closest('tr');
    expect(within(row as HTMLElement).getByText('High')).toBeInTheDocument();
  });

  it('hides the admin actions from an analyst and shows them to an admin', async () => {
    stubOverview('analyst');
    renderAt('/perimeter');
    await screen.findByText('Edge firewall');
    expect(screen.queryByRole('button', { name: 'Add target' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Add group' })).not.toBeInTheDocument();
    cleanup();
    vi.unstubAllGlobals();
    stubOverview('admin');
    renderAt('/perimeter');
    expect((await screen.findAllByRole('button', { name: 'Add target' })).length).toBeGreaterThan(
      0,
    );
    expect(screen.getAllByRole('button', { name: 'Add group' }).length).toBeGreaterThan(0);
  });

  it('explains approved networks when empty', async () => {
    stubApi('viewer', {
      [PATHS.groups]: ok({ items: [] }),
      [PATHS.targets]: ok({ items: [] }),
    });
    renderAt('/perimeter');
    expect(await screen.findByText(/No perimeter targets/)).toBeInTheDocument();
    expect(screen.getByText(/allowlist/i)).toBeInTheDocument();
  });

  it('shows the API not-covered error when adding a target', async () => {
    const calls = stubApi('admin', {
      [PATHS.groups]: groups(),
      [PATHS.targets]: ok({ items: [] }),
      [PATHS.createTarget]: apiError(
        409,
        'not_covered',
        'No approved network covers 198.51.100.9.',
      ),
    });
    renderAt('/perimeter');
    await userEvent.click((await screen.findAllByRole('button', { name: 'Add target' }))[0]!);
    await userEvent.type(screen.getByLabelText('IP address or range'), '198.51.100.9');
    await userEvent.type(screen.getByLabelText('Label'), 'New host');
    await userEvent.click(screen.getByRole('button', { name: 'Save target' }));
    expect(await screen.findByText(/No approved network covers/)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /approve a network/i })).toHaveAttribute(
      'href',
      '/settings',
    );
    expect(
      calls.find((c) => c.path === '/api/v1/perimeter/targets' && c.method === 'POST')?.body,
    ).toMatchObject({ groupId: GROUP_ID, cidr: '198.51.100.9', label: 'New host' });
  });
});

const detail = (over: Partial<PerimeterTargetDetail> = {}): PerimeterTargetDetail => ({
  target: target(),
  ports: [
    {
      ip: '203.0.113.7',
      port: 22,
      protocol: 'tcp',
      service: 'ssh',
      product: 'OpenSSH',
      version: '9.6',
      firstSeenAt: '2026-12-01T10:00:00.000Z',
      lastSeenAt: '2026-12-16T10:00:00.000Z',
      expected: { id: EXP, note: 'Admin access via bastion', reviewBy: '2027-05-01' },
      findingIds: [],
    },
    {
      ip: '203.0.113.7',
      port: 3389,
      protocol: 'tcp',
      service: 'ms-wbt-server',
      product: null,
      version: null,
      firstSeenAt: '2026-12-02T10:00:00.000Z',
      lastSeenAt: '2026-12-16T10:00:00.000Z',
      expected: null,
      findingIds: ['3f6c1d7e-5555-4a2b-8c3d-000000000001'],
    },
  ],
  sweeps: [
    {
      ip: '203.0.113.7',
      observedAt: '2026-12-10T10:00:00.000Z',
      open: 2,
      closed: 65000,
      filtered: 533,
      synProxySuspected: false,
      resultStatus: 'success',
      hostTimedOut: false,
    },
    {
      ip: '203.0.113.7',
      observedAt: '2026-12-03T10:00:00.000Z',
      open: 600,
      closed: 0,
      filtered: 0,
      synProxySuspected: true,
      resultStatus: 'success',
      hostTimedOut: false,
    },
  ],
  recentScans: [],
  ...over,
});

describe('Perimeter target page', () => {
  it('pauses scan buttons for a disabled target', async () => {
    stubApi('analyst', {
      [PATHS.target(T1)]: ok(detail({ target: target({ enabled: false }) })),
    });
    renderAt(`/perimeter/targets/${T1}`);
    expect(await screen.findByText(/This target is disabled/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Full sweep' })).toBeDisabled();
  });

  it('lets an analyst mark a port expected, but not a viewer', async () => {
    stubApi('analyst', { [PATHS.target(T1)]: ok(detail()) });
    renderAt(`/perimeter/targets/${T1}`);
    expect(await screen.findByRole('button', { name: 'Mark expected' })).toBeInTheDocument();
    expect(screen.getByText('Admin access via bastion')).toBeInTheDocument();
    expect(screen.getByText(/SYN proxy/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Quick scan' })).toBeInTheDocument();
    cleanup();
    vi.unstubAllGlobals();
    stubApi('viewer', { [PATHS.target(T1)]: ok(detail()) });
    renderAt(`/perimeter/targets/${T1}`);
    await waitFor(() => expect(screen.getByText('ms-wbt-server')).toBeInTheDocument());
    expect(screen.queryByRole('button', { name: 'Mark expected' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Quick scan' })).not.toBeInTheDocument();
  });

  it('queues a full sweep', async () => {
    const calls = stubApi('analyst', {
      [PATHS.target(T1)]: ok(detail()),
      [`POST /api/v1/perimeter/targets/${T1}/scans`]: () => ({
        status: 202,
        body: { id: '3f6c1d7e-6666-4a2b-8c3d-000000000001' },
      }),
    });
    renderAt(`/perimeter/targets/${T1}`);
    await userEvent.click(await screen.findByRole('button', { name: 'Full sweep' }));
    expect(await screen.findByText(/Full sweep queued/)).toBeInTheDocument();
    expect(calls.find((c) => c.method === 'POST')?.body).toMatchObject({ mode: 'full' });
  });

  it('marks a timed-out (partial) sweep', async () => {
    stubApi('analyst', {
      [PATHS.target(T1)]: ok(
        detail({
          sweeps: [
            {
              ip: '203.0.113.7',
              observedAt: '2026-12-10T10:00:00.000Z',
              open: 1,
              closed: 10,
              filtered: 40000,
              synProxySuspected: false,
              resultStatus: 'partial',
              hostTimedOut: true,
            },
          ],
        }),
      ),
    });
    renderAt(`/perimeter/targets/${T1}`);
    expect(await screen.findByText('Timed out / partial')).toBeInTheDocument();
  });

  it('shows the not-covered state and pauses scan buttons', async () => {
    stubApi('analyst', {
      [PATHS.target(T1)]: ok(detail({ target: target({ coverage: null }) })),
    });
    renderAt(`/perimeter/targets/${T1}`);
    expect(await screen.findByText(/Not covered — scans paused/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Quick scan' })).toBeDisabled();
  });
});
