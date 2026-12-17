import type { PerimeterTargetDetail } from '@exdomainvault/shared';
import { useState } from 'react';
import { Link, useParams } from 'react-router';
import { ExpectedPortDialog } from '../../components/perimeter/ExpectedPortDialog.tsx';
import {
  TableFrame,
  linkClass,
  tdClass,
  thClass,
  theadRowClass,
} from '../../components/inventory/ListBody.tsx';
import { RelativeTime } from '../../components/inventory/RelativeTime.tsx';
import { ScanStatusBadge } from '../../components/scans/ScanStatusBadge.tsx';
import { Button } from '../../components/ui/Button.tsx';
import { Card } from '../../components/ui/Card.tsx';
import { ErrorAlert } from '../../components/ui/ErrorAlert.tsx';
import { PageHeader } from '../../components/ui/PageHeader.tsx';
import { PageLoading } from '../../components/ui/PageLoading.tsx';
import { api } from '../../lib/api.ts';
import { formatDate } from '../../lib/format.ts';
import { usePermission } from '../../lib/session.ts';
import { useRefreshableAsync } from '../../lib/use-refreshable-async.ts';
import { Coverage } from './PerimeterPage.tsx';

const toError = (err: unknown) => (err instanceof Error ? err : new Error(String(err)));

export function PerimeterTargetPage() {
  const { id = '' } = useParams();
  const [reload, setReload] = useState(0);
  const { state } = useRefreshableAsync(
    (signal) => api.perimeter.targets.get(id, { signal }),
    [id],
    reload,
  );
  if (state.status === 'loading') return <PageLoading />;
  if (state.status === 'error') return <ErrorAlert error={state.error} />;
  return <TargetDetail detail={state.data} onChanged={() => setReload((r) => r + 1)} />;
}

function TargetDetail({
  detail,
  onChanged,
}: {
  detail: PerimeterTargetDetail;
  onChanged: () => void;
}) {
  const { target } = detail;
  const canScan = usePermission('scans:request');
  const paused = target.coverage === null || !target.enabled;
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<Error | null>(null);

  const scan = async (mode: 'quick' | 'full') => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const { id } = await api.perimeter.scan(target.id, { mode });
      setNotice(`${mode === 'full' ? 'Full sweep' : 'Quick scan'} queued (job ${id}).`);
      onChanged();
    } catch (err) {
      setError(toError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <PageHeader
        title={target.label}
        description={`${target.cidr} · ${target.groupName} · ${target.criticality} criticality`}
        actions={
          canScan && (
            <>
              <Button onClick={() => scan('quick')} disabled={busy || paused}>
                Quick scan
              </Button>
              <Button variant="primary" onClick={() => scan('full')} disabled={busy || paused}>
                Full sweep
              </Button>
            </>
          )
        }
      />
      <div className="space-y-6">
        <p className="text-sm">
          <Coverage target={target} />
          {target.coverage === null && (
            <span className="ml-2 text-fg-muted">
              An administrator must{' '}
              <Link to="/settings" className={linkClass}>
                approve a covering network in Settings
              </Link>
              .
            </span>
          )}
        </p>
        {!target.enabled && (
          <p className="text-sm text-fg-muted">
            This target is disabled, so scans are paused until it is enabled again.
          </p>
        )}
        {notice && (
          <p
            role="status"
            className="rounded-md border border-sky-200 bg-sky-50 px-3 py-2 text-sm text-sky-900"
          >
            {notice}
          </p>
        )}
        {error && <ErrorAlert error={error} title="The scan was not queued" />}
        <PortsCard detail={detail} onChanged={onChanged} />
        <SweepsCard sweeps={detail.sweeps} />
        <ScansCard scans={detail.recentScans} />
      </div>
    </>
  );
}

function PortsCard({
  detail,
  onChanged,
}: {
  detail: PerimeterTargetDetail;
  onChanged: () => void;
}) {
  const canMark = usePermission('findings:accept_risk');
  const [marking, setMarking] = useState<string | null>(null);
  const [error, setError] = useState<Error | null>(null);
  const revoke = async (expectedId: string) => {
    const reason = window.prompt('Why is this port no longer expected?');
    if (!reason?.trim()) return;
    setError(null);
    try {
      await api.perimeter.expectedPorts.revoke(expectedId, reason.trim());
      onChanged();
    } catch (err) {
      setError(toError(err));
    }
  };
  const th = (h: string) => (
    <th key={h} scope="col" className={thClass}>
      {h}
    </th>
  );
  return (
    <Card title="Open ports">
      {error && <ErrorAlert error={error} />}
      {detail.ports.length === 0 ? (
        <p className="text-sm text-fg-muted">No open ports observed yet.</p>
      ) : (
        <TableFrame caption="Open ports per address">
          <thead>
            <tr className={theadRowClass}>
              {[
                'Address',
                'Port',
                'Service',
                'Product / version',
                'First seen',
                'Last seen',
                'Expected',
                'Findings',
              ].map(th)}
            </tr>
          </thead>
          <tbody className="divide-y divide-line-soft">
            {detail.ports.map((p) => {
              const key = `${p.ip}/${p.port}`;
              const exp = p.expected;
              return (
                <tr key={key}>
                  <td className={`${tdClass} font-mono`}>{p.ip}</td>
                  <td className={`${tdClass} font-mono`}>
                    {p.port}
                    <span className="text-fg-subtle">/{p.protocol}</span>
                  </td>
                  <td className={tdClass}>
                    {p.service ?? <span className="text-fg-faint">Unidentified</span>}
                  </td>
                  <td className={tdClass}>
                    {[p.product, p.version].filter(Boolean).join(' ') || (
                      <span className="text-fg-faint">—</span>
                    )}
                  </td>
                  <td className={`${tdClass} text-xs text-fg-muted`}>
                    <RelativeTime iso={p.firstSeenAt} />
                  </td>
                  <td className={`${tdClass} text-xs text-fg-muted`}>
                    <RelativeTime iso={p.lastSeenAt} />
                  </td>
                  <td className={tdClass}>
                    {exp ? (
                      <div className="space-y-1">
                        <span className="inline-block rounded-full bg-emerald-50 px-2 py-0.5 text-xs font-medium text-emerald-800 ring-1 ring-inset ring-emerald-600/25">
                          Expected
                        </span>
                        <div className="text-xs text-fg-muted">{exp.note}</div>
                        <div className="text-xs text-fg-subtle">
                          Review by {formatDate(exp.reviewBy)}
                        </div>
                        {canMark && <Button onClick={() => revoke(exp.id)}>Revoke</Button>}
                      </div>
                    ) : marking === key ? (
                      <ExpectedPortDialog
                        targetId={detail.target.id}
                        ip={p.ip}
                        port={p.port}
                        onCancel={() => setMarking(null)}
                        onDone={() => {
                          setMarking(null);
                          onChanged();
                        }}
                      />
                    ) : canMark ? (
                      <Button onClick={() => setMarking(key)}>Mark expected</Button>
                    ) : (
                      <span className="text-fg-faint">—</span>
                    )}
                  </td>
                  <td className={tdClass}>
                    {p.findingIds.length === 0 ? (
                      <span className="text-fg-faint">—</span>
                    ) : (
                      p.findingIds.map((fid, i) => (
                        <Link key={fid} to={`/findings/${fid}`} className={`${linkClass} mr-2`}>
                          Finding {i + 1}
                        </Link>
                      ))
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </TableFrame>
      )}
    </Card>
  );
}

function SweepsCard({ sweeps }: { sweeps: PerimeterTargetDetail['sweeps'] }) {
  return (
    <Card title="Sweep history">
      {sweeps.length === 0 ? (
        <p className="text-sm text-fg-muted">No full sweep has completed yet.</p>
      ) : (
        <TableFrame caption="Full sweep summaries per address">
          <thead>
            <tr className={theadRowClass}>
              {['Address', 'Observed', 'Open', 'Closed', 'Filtered', ''].map((h, i) => (
                <th key={i} scope="col" className={thClass}>
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-line-soft">
            {sweeps.map((s) => (
              <tr key={`${s.ip}/${s.observedAt}`}>
                <td className={`${tdClass} font-mono`}>{s.ip}</td>
                <td className={`${tdClass} text-xs text-fg-muted`}>
                  <RelativeTime iso={s.observedAt} />
                </td>
                <td className={`${tdClass} tabular-nums`}>{s.open}</td>
                <td className={`${tdClass} tabular-nums`}>{s.closed}</td>
                <td className={`${tdClass} tabular-nums`}>{s.filtered}</td>
                <td className={tdClass}>
                  {(s.resultStatus !== 'success' || s.hostTimedOut) && (
                    <span
                      className="mr-1 rounded-full bg-amber-50 px-2 py-0.5 text-xs font-medium text-amber-900 ring-1 ring-inset ring-amber-600/30"
                      title="The sweep did not finish (for example the Nmap host timeout was reached). It proves no port closed and does not count as the last full sweep."
                    >
                      Timed out / partial
                    </span>
                  )}
                  {s.synProxySuspected && (
                    <span
                      className="rounded-full bg-amber-50 px-2 py-0.5 text-xs font-medium text-amber-900 ring-1 ring-inset ring-amber-600/30"
                      title="Nearly every port answered as open, which suggests a SYN proxy or tarpit. Per-port results were not recorded."
                    >
                      SYN proxy suspected
                    </span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </TableFrame>
      )}
    </Card>
  );
}

function ScansCard({ scans }: { scans: PerimeterTargetDetail['recentScans'] }) {
  return (
    <Card title="Recent scans">
      {scans.length === 0 ? (
        <p className="text-sm text-fg-muted">No scans yet.</p>
      ) : (
        <ul className="divide-y divide-line-soft text-sm">
          {scans.map((s) => (
            <li key={s.id} className="flex flex-wrap items-center gap-3 py-2">
              <Link to={`/scans/${s.id}`} className={`${linkClass} capitalize`}>
                {s.profile.replace('_', ' ')}
              </Link>
              <ScanStatusBadge status={s.status} />
              <span className="text-xs text-fg-muted">
                <RelativeTime iso={s.createdAt} />
              </span>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}
