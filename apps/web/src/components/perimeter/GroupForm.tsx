import { useState, type FormEvent } from 'react';
import { api } from '../../lib/api.ts';
import { Button } from '../ui/Button.tsx';
import { ErrorAlert } from '../ui/ErrorAlert.tsx';

const inputClass = 'w-full rounded-md border border-line-strong px-2.5 py-1.5 text-sm shadow-sm';
const toError = (err: unknown) => (err instanceof Error ? err : new Error(String(err)));

/** Creates a perimeter group (a named collection of IP targets). */
export function GroupForm({ onSaved, onCancel }: { onSaved: () => void; onCancel: () => void }) {
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error | null>(null);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.perimeter.groups.create({
        name,
        ...(description.trim() ? { description } : {}),
      });
      onSaved();
    } catch (err) {
      setError(toError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form
      onSubmit={submit}
      aria-label="Add a perimeter group"
      className="space-y-3 rounded-md border border-line p-3 text-sm"
    >
      <label className="block font-medium text-fg-2">
        Group name
        <input
          className={`${inputClass} mt-1`}
          value={name}
          onChange={(e) => setName(e.target.value)}
          maxLength={100}
          required
        />
      </label>
      <label className="block font-medium text-fg-2">
        Description <span className="font-normal text-fg-subtle">(optional)</span>
        <input
          className={`${inputClass} mt-1`}
          value={description}
          onChange={(e) => setDescription(e.target.value)}
          maxLength={500}
        />
      </label>
      {error && <ErrorAlert error={error} title="The group was not saved" />}
      <div className="flex gap-2">
        <Button type="submit" variant="primary" disabled={busy || name.trim() === ''}>
          Save group
        </Button>
        <Button onClick={onCancel} disabled={busy}>
          Cancel
        </Button>
      </div>
    </form>
  );
}
