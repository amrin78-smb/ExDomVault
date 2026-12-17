import type { SubjectRef } from '@exdomainvault/shared';
import { Link } from 'react-router';
import { subjectPath, subjectText } from './subject.ts';

/** The finding's subject as a link (domain, or perimeter target as `IP · group`). */
export function SubjectLink({
  subject,
  hostname,
  className = 'font-mono text-sky-800 hover:underline',
}: {
  subject: SubjectRef;
  hostname?: string | null;
  className?: string;
}) {
  const to = subjectPath(subject);
  const text = subjectText(subject, hostname);
  return to ? (
    <Link to={to} className={className}>
      {text}
    </Link>
  ) : (
    <span className="font-mono">{text}</span>
  );
}
