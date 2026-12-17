import type { PerimeterGroup, PerimeterTarget } from '@exdomainvault/shared';
import { Router, ShieldAlert } from 'lucide-react';
import { useState } from 'react';
import { Link } from 'react-router';
import { GroupForm } from '../../components/perimeter/GroupForm.tsx';
import { TargetForm } from '../../components/perimeter/TargetForm.tsx';
import {
  TableFrame,
  linkClass,
  tdClass,
  thClass,
  theadRowClass,
} from '../../components/inventory/ListBody.tsx';
import { RelativeTime } from '../../components/inventory/RelativeTime.tsx';
import { Button } from '../../components/ui/Button.tsx';
import { Card } from '../../components/ui/Card.tsx';
import { EmptyState } from '../../components/ui/EmptyState.tsx';
import { ErrorAlert } from '../../components/ui/ErrorAlert.tsx';
import { PageHeader } from '../../components/ui/PageHeader.tsx';
import { PageLoading } from '../../components/ui/PageLoading.tsx';
import { SeverityBadge } from '../../components/ui/SeverityBadge.tsx';
import { api } from '../../lib/api.ts';
import { usePermission } from '../../lib/session.ts';
import { useAsync } from '../../lib/use-async.ts';

/** Coverage cell: the approval the target sits in, or the red "scans paused" warning. */
export function Coverage({ target }: { target: PerimeterTarget }) {
  return target.coverage ? (
    <span className="text-fg-2">Approved until {target.coverage.expiresAt.slice(0, 10)}</span>
  ) : (
    <span className="inline-flex items-center gap-1 rounded bg-red-50 px-1.5 py-0.5 text-xs font-medium text-red-800">
      <ShieldAlert className="size-3.5" aria-hidden />
      Not covered — scans paused
    </span>
  );
}

const never = <span className="text-fg-faint">Never</span>;

export function PerimeterPage() {
  const [reload, setReload] = useState(0);
  const [form, setForm] = useState<'group' | 'target' | null>(null);
  const canManage = usePermission('scan_policies:manage');
  const groups = useAsync((signal) => api.perimeter.groups.list({ signal }), [reload]);
  const targets = useAsync((signal) => api.perimeter.targets.list({ signal }), [reload]);
  const refresh = () => {
    setForm(null);
    setReload((r) => r + 1);
  };

  const body = () => {
    if (groups.status === 'error') return <ErrorAlert error={groups.error} />;
    if (targets.status === 'error') return <ErrorAlert error={targets.error} />;
    if (groups.status === 'loading' || targets.status === 'loading') return <PageLoading />;
    const list = groups.data.items;
    if (targets.data.items.length === 0 && form === null) {
      return (
        <Card>
          <EmptyState title="No perimeter targets" icon={Router}>
            Perimeter targets are IP addresses or ranges (up to a /24) you operate. They are only
            scanned while an active approved network covers them (an administrator approves networks
            in{' '}
            <Link to="/settings" className={linkClass}>
              Settings
            </Link>
            ). Allowlist the scan host&apos;s address on your firewall or IPS, otherwise a full
            sweep looks like an attack and may be blocked.
          </EmptyState>
        </Card>
      );
    }
    return (
      <div className="space-y-6">
        {list.map((g) => (
          <GroupSection
            key={g.id}
            group={g}
            targets={targets.data.items.filter((t) => t.groupId === g.id)}
            canManage={canManage}
            onChanged={refresh}
          />
        ))}
      </div>
    );
  };

  return (
    <>
      <PageHeader
        title="Perimeter"
        description="IP addresses and ranges you operate, swept for open ports on approved networks only. Evidence of exposure, not a claim of compromise."
        actions={
          canManage && (
            <>
              <Button onClick={() => setForm('group')}>Add group</Button>
              <Button
                variant="primary"
                onClick={() => setForm('target')}
                disabled={groups.status !== 'success' || groups.data.items.length === 0}
              >
                Add target
              </Button>
            </>
          )
        }
      />
      <div className="space-y-6">
        {form === 'group' && <GroupForm onSaved={refresh} onCancel={() => setForm(null)} />}
        {form === 'target' && groups.status === 'success' && (
          <TargetForm groups={groups.data.items} onSaved={refresh} onCancel={() => setForm(null)} />
        )}
        {body()}
      </div>
    </>
  );
}

function GroupSection({
  group,
  targets,
  canManage,
  onChanged,
}: {
  group: PerimeterGroup;
  targets: PerimeterTarget[];
  canManage: boolean;
  onChanged: () => void;
}) {
  const [error, setError] = useState<Error | null>(null);
  const remove = async () => {
    setError(null);
    try {
      await api.perimeter.groups.remove(group.id);
      onChanged();
    } catch (err) {
      setError(err instanceof Error ? err : new Error(String(err)));
    }
  };
  return (
    <section>
      <Card
        actions={
          canManage && targets.length === 0 ? (
            <Button onClick={remove}>Delete group</Button>
          ) : undefined
        }
        title={group.name}
      >
        {group.description && <p className="mb-3 text-sm text-fg-muted">{group.description}</p>}
        {error && <ErrorAlert error={error} title="The group was not deleted" />}
        {targets.length === 0 ? (
          <p className="text-sm text-fg-muted">No targets in this group.</p>
        ) : (
          <TargetsTable targets={targets} />
        )}
      </Card>
    </section>
  );
}

function TargetsTable({ targets }: { targets: PerimeterTarget[] }) {
  return (
    <TableFrame caption="Perimeter targets">
      <thead>
        <tr className={theadRowClass}>
          {[
            'Target',
            'Coverage',
            'Last quick scan',
            'Last full sweep',
            'Open ports',
            'Unexpected',
            'Highest',
          ].map((h) => (
            <th key={h} scope="col" className={thClass}>
              {h}
            </th>
          ))}
        </tr>
      </thead>
      <tbody className="divide-y divide-line-soft">
        {targets.map((t) => (
          <tr key={t.id} className={t.enabled ? '' : 'opacity-60'}>
            <td className={tdClass}>
              <Link to={`/perimeter/targets/${t.id}`} className={linkClass}>
                {t.label}
              </Link>
              <div className="font-mono text-xs text-fg-subtle">{t.cidr}</div>
            </td>
            <td className={tdClass}>
              <Coverage target={t} />
            </td>
            <td className={`${tdClass} text-xs text-fg-muted`}>
              {t.lastQuickScanAt ? <RelativeTime iso={t.lastQuickScanAt} /> : never}
            </td>
            <td className={`${tdClass} text-xs text-fg-muted`}>
              {t.lastFullSweepAt ? <RelativeTime iso={t.lastFullSweepAt} /> : never}
            </td>
            <td className={`${tdClass} tabular-nums`}>{t.openPorts}</td>
            <td className={`${tdClass} tabular-nums`}>{t.unexpectedOpenPorts}</td>
            <td className={tdClass}>
              {t.highestSeverity ? (
                <SeverityBadge severity={t.highestSeverity} />
              ) : (
                <span className="text-fg-faint">—</span>
              )}
            </td>
          </tr>
        ))}
      </tbody>
    </TableFrame>
  );
}
