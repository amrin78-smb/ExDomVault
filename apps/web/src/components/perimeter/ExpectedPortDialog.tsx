import { EXPECTED_PORT_MAX_MONTHS } from '@exdomainvault/shared';
import { useState, type FormEvent } from 'react';
import { api } from '../../lib/api.ts';
import { addMonthsIso } from '../../lib/format.ts';
import { Button } from '../ui/Button.tsx';
import { ErrorAlert } from '../ui/ErrorAlert.tsx';

const inputClass = 'w-full rounded-md border border-line-strong px-2.5 py-1.5 text-sm shadow-sm';
const toError = (err: unknown) => (err instanceof Error ? err : new Error(String(err)));

/** Marks one open port on one address as expected (with a note and a review date). */
export function ExpectedPortDialog({
  targetId,
  ip,
  port,
  onDone,
  onCancel,
}: {
  targetId: string;
  ip: string;
  port: number;
  onDone: () => void;
  onCancel: () => void;
}) {
  const [note, setNote] = useState('');
  const [reviewBy, setReviewBy] = useState(() => addMonthsIso(6));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error | null>(null);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.perimeter.expectedPorts.add(targetId, { ip, port, note, reviewBy });
      onDone();
    } catch (err) {
      setError(toError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form
      onSubmit={submit}
      role="dialog"
      aria-label={`Mark ${ip} port ${port} expected`}
      className="space-y-3 rounded-md border border-line bg-surface-2 p-3 text-sm"
    >
      <p className="text-fg-muted">
        Marking{' '}
        <span className="font-mono">
          {ip}:{port}
        </span>{' '}
        expected stops it being reported as an unexpected exposure until the review date. The
        decision is audited.
      </p>
      <label className="block font-medium text-fg-2">
        Why is this port expected?
        <textarea
          className={`${inputClass} mt-1`}
          rows={2}
          value={note}
          onChange={(e) => setNote(e.target.value)}
          maxLength={500}
          required
        />
      </label>
      <label className="block font-medium text-fg-2">
        Review by
        <input
          type="date"
          className={`${inputClass} mt-1 sm:w-48`}
          value={reviewBy}
          min={addMonthsIso(0, 1)}
          max={addMonthsIso(EXPECTED_PORT_MAX_MONTHS)}
          onChange={(e) => setReviewBy(e.target.value)}
          required
        />
      </label>
      {error && <ErrorAlert error={error} title="The port was not marked expected" />}
      <div className="flex gap-2">
        <Button type="submit" variant="primary" disabled={busy || note.trim() === ''}>
          Save expected port
        </Button>
        <Button onClick={onCancel} disabled={busy}>
          Cancel
        </Button>
      </div>
    </form>
  );
}
