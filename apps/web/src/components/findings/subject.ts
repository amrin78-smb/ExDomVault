import type { SubjectRef } from '@exdomainvault/shared';

/** Plain-text name of what a finding is about: the domain, or `IP · group` for a perimeter target. */
export function subjectText(s: SubjectRef, hostname?: string | null): string {
  if (s.domain) return s.domain.fqdn;
  if (!s.perimeter) return hostname ?? '';
  const name = hostname || s.perimeter.label;
  return s.perimeter.groupName ? `${name} · ${s.perimeter.groupName}` : name;
}

/** Where the subject's page lives (domain page, or the perimeter target page). */
export function subjectPath(s: SubjectRef): string | null {
  if (s.domain) return `/domains/${s.domain.id}`;
  if (s.perimeter) return `/perimeter/targets/${s.perimeter.targetId}`;
  return null;
}
