import { CRITICALITIES, type Criticality, type PerimeterGroup } from '@exdomainvault/shared';
import { useState, type FormEvent } from 'react';
import { Link } from 'react-router';
import { ApiClientError, api } from '../../lib/api.ts';
import { Button } from '../ui/Button.tsx';
import { ErrorAlert } from '../ui/ErrorAlert.tsx';

const inputClass = 'w-full rounded-md border border-line-strong px-2.5 py-1.5 text-sm shadow-sm';
const toError = (err: unknown) => (err instanceof Error ? err : new Error(String(err)));

/**
 * Adds an IP address or range. The API refuses (409 `not_covered`) a target no active approved
 * network covers; the message is shown with a link to where networks are approved.
 */
export function TargetForm({
  groups,
  onSaved,
  onCancel,
}: {
  groups: PerimeterGroup[];
  onSaved: () => void;
  onCancel: () => void;
}) {
  const [groupId, setGroupId] = useState(groups[0]?.id ?? '');
  const [cidr, setCidr] = useState('');
  const [label, setLabel] = useState('');
  const [criticality, setCriticality] = useState<Criticality>('medium');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error | null>(null);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.perimeter.targets.create({ groupId, cidr: cidr.trim(), label, criticality });
      onSaved();
    } catch (err) {
      setError(toError(err));
    } finally {
      setBusy(false);
    }
  };

  const notCovered = error instanceof ApiClientError && error.code === 'not_covered';

  return (
    <form
      onSubmit={submit}
      aria-label="Add a perimeter target"
      className="space-y-3 rounded-md border border-line p-3 text-sm"
    >
      <div className="grid gap-3 sm:grid-cols-2">
        <label className="block font-medium text-fg-2">
          Group
          <select
            className={`${inputClass} mt-1`}
            value={groupId}
            onChange={(e) => setGroupId(e.target.value)}
            required
          >
            {groups.map((g) => (
              <option key={g.id} value={g.id}>
                {g.name}
              </option>
            ))}
          </select>
        </label>
        <label className="block font-medium text-fg-2">
          IP address or range
          <input
            className={`${inputClass} mt-1 font-mono`}
            value={cidr}
            onChange={(e) => setCidr(e.target.value)}
            placeholder="203.0.113.7 or 203.0.113.0/25"
            spellCheck={false}
            autoComplete="off"
            maxLength={64}
            required
          />
        </label>
        <label className="block font-medium text-fg-2">
          Label
          <input
            className={`${inputClass} mt-1`}
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            maxLength={100}
            required
          />
        </label>
        <label className="block font-medium text-fg-2">
          Criticality
          <select
            className={`${inputClass} mt-1`}
            value={criticality}
            onChange={(e) => setCriticality(e.target.value as Criticality)}
          >
            {CRITICALITIES.map((c) => (
              <option key={c} value={c}>
                {c}
              </option>
            ))}
          </select>
        </label>
      </div>
      <p className="text-xs text-fg-subtle">
        Public IPv4 addresses up to a /24, or a single IPv6 address. The target must sit inside an
        active approved network.
      </p>
      {error && <ErrorAlert error={error} title="The target was not saved" />}
      {notCovered && (
        <p className="text-sm text-fg-muted">
          An administrator can{' '}
          <Link to="/settings" className="text-sky-800 hover:underline">
            approve a network in Settings
          </Link>{' '}
          that contains it, then add the target again.
        </p>
      )}
      <div className="flex gap-2">
        <Button
          type="submit"
          variant="primary"
          disabled={busy || groupId === '' || cidr.trim() === '' || label.trim() === ''}
        >
          Save target
        </Button>
        <Button onClick={onCancel} disabled={busy}>
          Cancel
        </Button>
      </div>
    </form>
  );
}
