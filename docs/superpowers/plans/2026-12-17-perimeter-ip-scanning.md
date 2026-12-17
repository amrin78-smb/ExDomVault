# Perimeter IP Scanning Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Admin-registered public IPs/ranges (firewall outside interfaces) are swept for every open TCP port, services are identified, and risky/new/management exposures become findings attached to the IP, shown in a new Perimeter section.

**Architecture:** A new scan subject next to domains: `perimeter_groups` / `perimeter_targets` (each inside an active approved network) get their own job type (`perimeter`), a perimeter scope snapshot, a domain-free worker policy, a two-stage Nmap sweep that uploads only open ports plus one `port_sweep` summary per address, and an evaluation path that writes findings with `perimeter_target_id` instead of `domain_id`. Rules stay pure; a `subjects` flag on each rule selects which rules run for perimeter jobs.

**Tech Stack:** TypeScript (Hono Worker, Drizzle, zod 4, Vitest/PGlite), React 19 + Tailwind, Python 3.12 worker (Nmap, pytest).

**Spec:** `docs/superpowers/specs/2026-12-17-perimeter-ip-scanning-design.md`

## Global Constraints

- Active scanning of an address only when it is inside an **active** (not revoked, not expired) `approved_networks` entry — checked at target creation, scheduling, claim, heartbeat (shrink) and ingestion.
- Perimeter target size: IPv4 ≤ /24 (≥ 24 prefix), IPv6 exactly /128. Public unicast only (`prohibitedReason` must be null).
- Full sweep: TCP connect, ports `1-65535`, `--max-rate 100` (profile `ratePerSecond: 10`), `--max-parallelism 4` (concurrency 1) — superseded for the sweep run by Controller Ruling 17: `--max-parallelism` = `--max-rate` (100). Quick scan: `ratePerSecond: 1`, concurrency 2.
- Nmap argv only from the fixed template in `worker/app/port_checks.py`; the only additions are a range form `-p 1-65535` and the two-stage split. No new Nmap options, no NSE categories, `shell=False`.
- No SNI and no hostnames in perimeter HTTP/TLS checks; never follow a redirect to a different host than the target IP.
- Failed/incomplete/unreliable scans never resolve findings.
- Severity only from deterministic rules. New rule ids: `PERIM-001`, `PERIM-002`. Bumped: `EXP-001` → v2, `EXP-002` → v2.
- Rules that run for perimeter jobs: `EXP-001, EXP-002, PERIM-001, PERIM-002, SOFT-001, SOFT-002, HTTP-005, TLS-001, TLS-003, TLS-004`. All others are domain-only.
- Permissions: manage groups/targets = `scan_policies:manage`; scan now = `scans:request`; mark/unmark expected = `findings:accept_risk`; read perimeter = `assets:read`.
- Audit actions (same transaction): `perimeter.group_created|group_updated|group_deleted`, `perimeter.target_created|target_updated|target_disabled`, `perimeter.expected_port_added|expected_port_revoked`, `scan.requested` (with `perimeterTargetId`), `finding.superseded`.
- Migration is `0010_perimeter_scanning` (generated + hand-added seeds). **Do not apply to production and do not deploy** — the owner approves each separately.
- Full test runs: cap Vitest workers (`npm test -- --maxWorkers=2`); never run two full suites in parallel (host OOMs).
- Decisions to record in `docs/progress.md`: no software-inventory rows for perimeter jobs (SOFT findings still raised); change feed (`changes.ts`) and attack-surface stay domain-only; asset_owner sees no perimeter findings (no asset); WinRM added to the default exposure policy.

## Review Focus

1. **Firewall answers every port as open (SYN proxy / tarpit).** Expect no 65k observations and no 65k findings: >512 open ports in stage 1 → stage 2 skipped, only the `port_sweep` summary uploaded with `synProxySuspected: true`, PERIM-002 raised, nothing resolved. Test in Task 4 and Task 3.
2. **IPS blocks the scan (all filtered), including mid-sweep.** Expect PERIM-002 and no resolutions for that IP. Reliability rule (Task 3): a sweep is reliable only if `open + closed > 0` **and** (`previousOpen` is empty **or** at least one previously open port is still open **or** `closed > 0`). Quick scan analogue on its port list.
3. **Approved network revoked/expired after a target exists.** Expect: scheduler creates no job, claim refuses (`network_not_approved`), heartbeat shrinks, ingestion drops port evidence, UI shows "Not covered". Tests in Tasks 5 and 6.
4. **An IP is both a domain address and a perimeter target.** Expect domain jobs to skip port checks for it (worker and ingestion), and existing domain EXP findings on it resolved once with reason `superseded_by_perimeter`. Tests in Tasks 4, 5 and 6.
5. **Range target with unused addresses (/25 with mostly nothing behind it).** Expect no PERIM-002 for addresses that never had an open port, no findings, and the per-weekday split giving each address exactly one full sweep per 7 days. Tests in Tasks 3 and 6.

---

### Task 1: Shared contracts

**Files:**

- Create: `packages/shared/src/api/perimeter.ts`
- Modify: `packages/shared/src/api/scans.ts` (checks, profile config, snapshot), `packages/shared/src/api/observations.ts` (port_sweep kind), `packages/shared/src/api/workers.ts` (observation union), `packages/shared/src/index.ts` (exports)
- Test: `packages/shared/src/api/perimeter.test.ts`, `packages/shared/src/api/scans.test.ts` (create if absent)

**Interfaces:**

- Produces:
  - `SCAN_CHECKS` gains `'perimeter_web'`; `NETWORK_CHECKS` gains `'perimeter_web'`.
  - `scanProfileConfigSchema` gains optional `portSweep: { from: int 1–65535, to: int 1–65535 }` (refine: `from <= to`; `portSweep` requires `tcp_ports` in checks; `portSweep` and non-empty `tcpPorts` are mutually exclusive).
  - `PERIMETER_PROFILE_KEYS = ['perimeter_quick', 'perimeter_full'] as const`, `PerimeterScanMode = 'quick' | 'full'`.
  - `domainScopeSnapshotSchema` = the current `scopeSnapshotSchema` object plus `perimeterExcluded: z.array(cidr string).default([])`.
  - `perimeterScopeSnapshotSchema = { version: 1, kind: z.literal('perimeter'), createdAt, requestedBy: uuid|null, trigger: 'manual'|'schedule', perimeter: { targetId: uuid, groupId: uuid, cidr: string, label: string }, profile: {key, version, config}, addresses: string[] (1–256), approvedNetworks: string[] }`.
  - `scopeSnapshotSchema = z.union([perimeterScopeSnapshotSchema, domainScopeSnapshotSchema])` (perimeter first; domain snapshots have no `kind`). Export `isPerimeterSnapshot(s): s is PerimeterScopeSnapshot`.
  - `scanJobSchema.jobType` enum gains `'perimeter'`; `scanJobSchema` gains `perimeterTarget: { id, label } | null`.
  - `portSweepObservationSchema = strictObject({ kind: 'port_sweep', ...observationBase, ipAddress, protocol: 'tcp', portFrom, portTo, open: int≥0, closed: int≥0, filtered: int≥0, synProxySuspected: boolean })`; added to the observation union.
  - `httpObservationSchema` evidence may carry `title?: string ≤ 200` (evidence is free-form; document only).
  - `perimeter.ts`: `perimeterGroupSchema {id, name, description|null, targetCount, createdAt}`, `createPerimeterGroupRequestSchema {name 1–100, description? ≤500}`, `perimeterTargetSchema {id, groupId, groupName, cidr, label, criticality, enabled, coverage: {networkId, cidr, expiresAt} | null, addressCount, lastQuickScanAt|null, lastFullSweepAt|null, openPorts, unexpectedOpenPorts, highestSeverity|null, createdAt}`, `createPerimeterTargetRequestSchema {groupId, cidr, label 1–100, criticality}`, `updatePerimeterTargetRequestSchema {label?, criticality?, enabled?, groupId?}`, `perimeterPortSchema {ip, port, protocol:'tcp', service|null, product|null, version|null, firstSeenAt, lastSeenAt, expected: {id, note, reviewBy}|null, findingIds: uuid[]}`, `perimeterTargetDetailSchema {target, ports: perimeterPortSchema[], sweeps: {ip, observedAt, open, closed, filtered, synProxySuspected}[], recentScans: scanJobSchema[]}`, `createExpectedPortRequestSchema {ip, port, note 1–500, reviewBy: ISO date}`, `revokeExpectedPortRequestSchema {reason 1–500}`, `perimeterScanRequestSchema {mode: 'quick'|'full', reason?}`, `PERIMETER_MAX_PREFIX_V4 = 24`, `EXPECTED_PORT_MAX_MONTHS = 12`.

- [ ] **Step 1: Write failing tests**

```ts
// scans.test.ts
it('accepts a perimeter snapshot and a domain snapshot', () => {
  expect(isPerimeterSnapshot(scopeSnapshotSchema.parse(perimeterSnap))).toBe(true);
  expect(scopeSnapshotSchema.parse(domainSnap).perimeterExcluded).toEqual([]);
});
it('portSweep needs tcp_ports and excludes tcpPorts', () => {
  expect(scanProfileConfigSchema.safeParse({ ...full, checks: ['perimeter_web'] }).success).toBe(
    false,
  );
  expect(scanProfileConfigSchema.safeParse({ ...full, tcpPorts: [22] }).success).toBe(false);
  expect(
    scanProfileConfigSchema.safeParse({ ...full, portSweep: { from: 10, to: 5 } }).success,
  ).toBe(false);
  expect(scanProfileConfigSchema.safeParse(full).success).toBe(true); // portSweep 1-65535, ratePerSecond 10
});
// perimeter.test.ts
it('port_sweep observation round-trips', () => {
  /* parse a valid one; reject negative counts */
});
```

- [ ] **Step 2:** `npx vitest run --project shared` → FAIL (exports missing).
- [ ] **Step 3:** Implement the schemas above. Keep every existing export name working (`scopeSnapshotSchema`, `ScopeSnapshot` type = union).
- [ ] **Step 4:** `npx vitest run --project shared` → PASS; `npm run typecheck` will now fail in web where `snapshot.domain` is read — fix call sites by narrowing with `isPerimeterSnapshot` (domain code paths throw `ApiError(500,'internal')` / skip if a perimeter snapshot ever reaches them). Re-run typecheck → PASS.
- [ ] **Step 5:** Commit `Perimeter: shared contracts (snapshot union, port_sweep, perimeter API schemas)`.

---

### Task 2: Database migration 0010

**Files:**

- Create: `packages/database/src/schema/perimeter.ts`
- Modify: `packages/database/src/schema/{index,enums,findings,scans,observations}.ts`
- Generate: `packages/database/migrations/0010_perimeter_scanning.sql` (+ meta snapshot/journal; rename tag to `0010_perimeter_scanning`)
- Test: `packages/database/src/migrations.test.ts`

**Interfaces:**

- Produces (Drizzle names):
  - `perimeterGroups` (`perimeter_groups`): id, name (unique, non-empty check), description, createdBy (set null), createdAt, updatedAt.
  - `perimeterTargets` (`perimeter_targets`): id, groupId (FK restrict), cidr (`cidr`, not null), label, criticality (existing enum, default `'medium'`), enabled (default true), createdBy, createdAt, updatedAt, disabledAt. Partial unique on `cidr` where `disabled_at is null`; check `enabled = (disabled_at is null)`.
  - `perimeterExpectedPorts` (`perimeter_expected_ports`): id, targetId (FK cascade), ipAddress inet, port int (1–65535 check), protocol text default 'tcp', note, reviewBy date, createdBy, createdAt, revokedAt, revokedBy, revokeReason. Partial unique `(ip_address, port, protocol)` where `revoked_at is null`.
  - `portSweepObservations` (`port_sweep_observations`): `observationColumns()` + ipAddress inet not null, protocol, portFrom, portTo, open, closed, filtered (ints ≥0), synProxySuspected bool. Index `(ip_address, observed_at desc)`.
  - `scanJobType` enum gains `'perimeter'`.
  - `scanJobs.perimeterTargetId` uuid FK (`set null`), index `(perimeter_target_id, created_at)`, partial unique `(perimeter_target_id, profile)` where status in queued/claimed/running; check `job_type <> 'perimeter' OR perimeter_target_id IS NOT NULL OR status IN (terminal)`; check `domain_id IS NULL OR perimeter_target_id IS NULL`.
  - `findings.domainId` becomes nullable; `findings.perimeterTargetId` uuid FK **cascade**; check `findings_one_subject`: `(domain_id IS NULL) <> (perimeter_target_id IS NULL)`; index `(perimeter_target_id, status)`.
- Hand-added SQL (after `--> statement-breakpoint`, comment `-- Seed (hand-added): perimeter profiles`): two `INSERT INTO scan_profiles ... ON CONFLICT ("key") DO NOTHING`:
  - `perimeter_quick`: `{"active":true,"checks":["tcp_ports","service_identification","perimeter_web"],"tcpPorts":[21,22,23,80,111,135,139,443,445,541,873,1433,1521,2049,2375,2376,3306,3389,4443,5432,5601,5900,5985,5986,5984,6379,6443,8080,8443,8888,9200,10250,10443,11211,15672,27017],"timeouts":{"connectMs":5000,"readMs":10000,"targetSeconds":600},"concurrency":2,"ratePerSecond":1,"maxTargets":256}`, schedule `'daily'`.
  - `perimeter_full`: `{"active":true,"checks":["tcp_ports","service_identification","perimeter_web"],"tcpPorts":[],"portSweep":{"from":1,"to":65535},"timeouts":{"connectMs":5000,"readMs":10000,"targetSeconds":2400},"concurrency":1,"ratePerSecond":10,"maxTargets":256}`, schedule `'weekly'`.

- [ ] **Step 1: Failing tests** in `migrations.test.ts`: (a) inserting a finding with both `domain_id` and `perimeter_target_id` fails `findings_one_subject`; with neither fails; with only perimeter succeeds; (b) two active targets with the same cidr fail; (c) two active expected ports same ip/port fail, revoked + active passes; (d) both perimeter profiles exist and their config parses with `scanProfileConfigSchema`.
- [ ] **Step 2:** `npx vitest run --project database` → FAIL.
- [ ] **Step 3:** Edit schema, `npm run db:generate`, rename to `0010_perimeter_scanning` (file + journal tag), append the seed SQL.
- [ ] **Step 4:** `npx vitest run --project database` and `npm run db:check` → PASS. Apply to local dev only: `npm run db:migrate` (`.env.local` → `exdomainvault_dev`).
- [ ] **Step 5:** Fix TS fallout from nullable `findings.domainId` only where it breaks compilation with a `// perimeter: handled in Task 8` narrowing (`if (!f.domainId) continue/return`), keeping behaviour unchanged for domain findings. `npm run typecheck` → PASS.
- [ ] **Step 6:** Commit `Perimeter: migration 0010 (targets, expected ports, port sweeps, finding subject)`.

---

### Task 3: Rules — subjects, EXP v2, PERIM-001/002

**Files:**

- Create: `packages/rules/src/rules/perimeter.ts`, `packages/rules/src/rules/perimeter.test.ts`, `packages/rules/src/perimeter-fingerprints.ts`
- Modify: `packages/rules/src/types.ts`, `evaluator.ts`, `registry.ts`, `policy.ts` (WinRM), `rules/exposure.ts`, `rules/software.ts` (hostname fallback), `rules/tls.ts` + `rules/http.ts` (subjects), `rules/exposure.test.ts`, `fixtures/builders.ts`
- Regenerate: `docs/advisory-rules.md` (`npm run rules:docs`)

**Interfaces:**

- Produces:
  - `type RuleSubject = 'domain' | 'perimeter'`; `Rule.subjects?: readonly RuleSubject[]` (absent = `['domain']`).
  - `ObservationKind` gains `'port_sweep'`; `ObservationSet.portSweeps: PortSweepObservation[]` (`{ ...ObservationBase, ipAddress, portFrom, portTo, open, closed, filtered, synProxySuspected }`); `emptyObservationSet` includes it.
  - `EvaluationContext.perimeter?: { targetId: string; label: string; addresses: readonly string[]; expectedPorts: readonly string[] /* portComponent form */ }`. For perimeter jobs the caller sets `domain = { id: targetId, fqdn: cidr, criticality, verified: true }`.
  - `evaluate()` skips a rule when `(context.perimeter ? 'perimeter' : 'domain')` is not in `rule.subjects ?? ['domain']` (counted in `skipped`).
  - In `exposure.ts` (exported for PERIM rules and tests):
    - `unreliableAddresses(input: EvaluationInput): Set<string>` — per IP (canonical): sweep present and (`synProxySuspected` or `open+closed === 0` or (prevOpen non-empty and none of prevOpen still open and `closed === 0`)); or no sweep but current port observations exist for the IP, none open/closed, and previous had an open port among the ports observed now.
    - `sweptAbsent(input: EvaluationInput): CheckedComponent[]` — for each IP with a successful, reliable sweep: every previously open port (from `previous.ports`, state open) in `[portFrom, portTo]` that is not open now.
    - `subjectHostname(context, ip): string` — `ip` for perimeter, `context.domain.fqdn` otherwise.
  - EXP-001 v2 (`subjects: ['domain','perimeter']`): for perimeter, an IP has a baseline when `previous.portSweeps` has a reliable successful sweep for it; a current open port is new when absent from previous opens; skip components in `context.perimeter.expectedPorts`; `checked` excludes IPs in `unreliableAddresses` and includes `sweptAbsent`.
  - EXP-002 v2 (`subjects: ['domain','perimeter']`): admin entry = by port (as v1) **or** by identified service: when `serviceMethod === 'probed'` and `service`/`product` matches an entry's `SERVICE_ALIASES`, that entry applies on any port (confidence high). Title for non-default port: `` `${service} on non-standard port ${port} reachable from the internet on ${ip}` ``. Same unreliable/sweptAbsent handling.
  - `DEFAULT_ADMINISTRATIVE_SERVICES` gains `{ port: 5985, service: 'WinRM (HTTP)', severity: 'high' }`, `{ port: 5986, service: 'WinRM (HTTPS)', severity: 'high' }`; `SERVICE_ALIASES[5985]=['wsman','winrm']`, `[5986]=['wsman','winrm']`.
  - `perimeter-fingerprints.ts`: `MANAGEMENT_FINGERPRINTS: readonly { key: string; product: string; kind: 'management' | 'vpn'; match: { title?: RegExp; server?: RegExp; certIssuer?: RegExp; nmapProduct?: RegExp } }[]` covering FortiGate admin + FortiGate SSL-VPN, Palo Alto GlobalProtect portal + PAN-OS admin, Cisco ASA/AnyConnect (`SSL VPN Service`, `webvpn`), SonicWall, Check Point Gaia/SSL VPN, Sophos UTM/XG, pfSense, OPNsense; `matchManagement(evidence: {title?, server?, certIssuer?, nmapProduct?}): Fingerprint | null`.
  - PERIM-001 v1 (`category: 'exposure'`, `subjects: ['perimeter']`, `requires: []`, `requiresChecks: ['perimeter_web']`): one finding per `ip:port` whose HTTP title/server, TLS issuer or port `product` matches; severity `high` for `management`, `medium` for `vpn`; confidence `high` if two signals match else `medium`; advisory says keep firmware patched, these devices are frequent CISA KEV targets, restrict management to internal networks. `checked`: the IP:port observed with successful HTTP/TLS and no match, port closed/filtered, or `sweptAbsent`; never for unreliable IPs.
  - PERIM-002 v1 (`category: 'exposure'`, `subjects: ['perimeter']`, `requires: []`, `requiresChecks: ['tcp_ports']`, severity `medium`, confidence `medium`): component `scan-reliability:${ip}`; raised for every IP in `unreliableAddresses`; `checked` for every other IP in `context.perimeter.addresses` that has current port or sweep evidence. Title: `` `Scan of ${ip} may have been blocked or distorted by the firewall` ``. Advisory: allowlist the scan host on the firewall's IPS/DoS policy; results for this IP are not trusted until a normal scan.
  - `subjects: ['domain','perimeter']` on SOFT-001, SOFT-002, HTTP-005, TLS-001, TLS-003, TLS-004. SOFT `hostnameOf` falls back to the sighting's IP (not `domain.fqdn`) when `context.perimeter` is set.

- [ ] **Step 1: Failing tests** (`perimeter.test.ts`, `exposure.test.ts`, `evaluator.test.ts`), using `fixtures/builders.ts` with a new `perimeterContext({ addresses, expectedPorts })` builder:
  - evaluator: a domain-only rule is skipped for a perimeter context; EXP-001 runs for both.
  - EXP-001 perimeter: first reliable sweep raises nothing; second sweep with new open 33890 raises `203.0.113.10:33890`; expected `203.0.113.10:443` never raised; port open previously and absent from a reliable sweep is in `checked`.
  - EXP-002: `ms-wbt-server` probed on 33890 → finding with severity `high`, confidence `high`, title containing `non-standard port 33890`; 5985 open → WinRM `high`.
  - unreliable: sweep `open:0, closed:0` with previous open 443 → PERIM-002 raised, EXP `checked` empty for that IP; sweep with `synProxySuspected` → PERIM-002; a /25 address with no previous opens and `open:0, closed:0` → **not** unreliable, PERIM-002 `checked`.
  - quick-scan analogue: all 36 ports filtered and previous had 3389 open → unreliable.
  - PERIM-001: HTTP title `FortiGate` on 10443 → `high`, title+cert issuer `Fortinet` → confidence `high`; `GlobalProtect Portal` → `medium`.
  - SOFT-002 perimeter: finding hostname is the IP.
- [ ] **Step 2:** `npx vitest run packages/rules` → FAIL.
- [ ] **Step 3:** Implement as specified; bump EXP versions; register PERIM rules in `registry.ts`.
- [ ] **Step 4:** `npx vitest run packages/rules` → PASS; `npm run rules:docs`; `npm run typecheck` → PASS.
- [ ] **Step 5:** Commit `Rules: perimeter subjects, EXP-001/002 v2, PERIM-001/002, WinRM in exposure policy`.

---

### Task 4: Python worker — perimeter jobs, sweep, perimeter_web, exclusions

**Files:**

- Create: `worker/app/perimeter.py` (spec parsing helpers + `PerimeterPolicy`), `worker/app/perimeter_web.py`, `worker/tests/test_perimeter.py`, `worker/tests/test_perimeter_web.py`
- Modify: `worker/app/scope.py` (`perimeter_web` in `NETWORK_CHECKS`/`KNOWN_CHECKS`), `worker/app/policy.py` (`tier_of`), `worker/app/queue.py`, `worker/app/port_checks.py`, `worker/tests/test_port_checks.py`, `worker/tests/test_queue.py`, `worker/tests/test_redteam.py`, `docs/scan-safety.md`, `docs/worker-protocol.md`

**Interfaces:**

- Consumes: Task 1 snapshot/observation shapes.
- Produces:
  - `PerimeterPolicy(job_id, addresses: tuple[IPAddress,...], checks, approved_networks, deny_networks, active_scanning_enabled)` with `from_job(*, job_id, snapshot, deny_networks, active_scanning_enabled)`, `assert_check_allowed(check)` (network tier only; anything else → `ScopeError('scope_rejected')`), `assert_destination(address, *, tier) -> IPAddress` (must be one of `addresses` **and** pass the same `refusal_reason` as `ScopePolicy`), `with_approved_networks_shrunk(networks)`, and `resolve`/`assert_hostname` raising `ScopeError('scope_rejected', 'Perimeter jobs have no hostnames.')`. Construction fails (`scope_rejected`) if any snapshot address is not inside the snapshot's approved networks or is prohibited/deny-listed.
  - `queue.parse_job`: when `snapshot.kind == 'perimeter'`, `JobSpec.perimeter = True`, targets are `JobTarget(id, hostname=ip)` where each claimed target's `ip` must equal its hostname and be listed in `snapshot.addresses`; `port_sweep: tuple[int,int] | None` from `profile.config.portSweep`; `perimeter_excluded: tuple[IPNetwork,...]` from domain snapshots.
  - `_check_target` for perimeter: skip all passive and hostname checks; run `check_tcp_ports_address(policy, target_id, ip, ctx, sink, settings) -> list[PortResult]` then `check_perimeter_web(policy, target_id, ip, open_ports, ctx, sink)`.
  - `port_checks`:
    - `build_nmap_argv(..., ports: list[int] | tuple[int,int], ...)` — a `(from, to)` tuple renders `-p {from}-{to}`; validated `1 <= from <= to <= 65535`.
    - `SYN_PROXY_THRESHOLD = 512`.
    - `check_tcp_ports_address(...)`: stage 1 = argv without `-sV` over the sweep range (or the port list); collect open ports; if `len(open) > SYN_PROXY_THRESHOLD` → emit only the summary with `synProxySuspected: True`, return `[]`; else stage 2 = `-sV --version-light` on the open ports (skip when none or the profile lacks `service_identification`); emit one `port` observation per **open** port only (stage-2 data when available) for sweeps, all states for list scans (unchanged); emit one `port_sweep` observation per address for sweeps (`open`, `closed`, `filtered` counts from stage 1, `portFrom`, `portTo`). `assert_destination` before each stage.
    - `check_tcp_ports` (domain jobs): addresses inside `perimeter_excluded` are dropped before scanning (logged `perimeter_excluded`); if none remain, return without observations and without `nmap_no_results`.
  - `perimeter_web.check_perimeter_web(...)`: for each open port whose service is `http`/`https`/`ssl/http`/`http-proxy` or port in {80, 443, 541, 4443, 8080, 8443, 8888, 10443}: TLS attempt with **no SNI** (non-verifying context, `server_hostname=None`) via `net.connect_tcp` + wrap; on TLS success emit a `tls` observation with `hostname=ip`, `hostnameMatches=None`, then `GET https://{ip}:{port}/`; otherwise `GET http://{ip}:{port}/`. One request, no redirect following (record `Location` in evidence `redirectTo`, `finalUrl=None`, `redirectCount=0`). Evidence: `server`, `xPoweredBy`, `securityHeaders`, `title` (first `<title>` in the first 64 KB, ≤200 chars, whitespace-collapsed). Host header = `ip:port`. URL for IPv6 bracketed.

- [ ] **Step 1: Failing tests:**
  - `test_port_checks.py`: `test_argv_range_form` (`-p 1-65535`, no `-sV` in stage 1, `--max-rate 100` for rate 10); `test_two_stage_only_open_ports_get_sv`; `test_sweep_emits_only_open_ports_and_one_summary` (XML with 3 open + extraports filtered 65532 → 3 port obs + summary `filtered 65532`); `test_syn_proxy_suspected_skips_stage_two` (600 open → no port obs, summary flag true); `test_excluded_addresses_are_not_scanned`.
  - `test_perimeter.py`: policy refuses an address outside `addresses`, outside approved networks, private (`10.0.0.1`), deny-listed; `assert_hostname` refuses; `parse_job` rejects a claimed target whose `ip` ≠ hostname or not in `addresses`; a perimeter job with `dns` check is refused (`scope_rejected`).
  - `test_perimeter_web.py`: no SNI is sent (fake socket records `server_hostname is None`); redirect to `https://vpn.example.com/` is recorded and not followed; title extracted; non-web port skipped.
  - `test_redteam.py`: perimeter job whose snapshot lists `127.0.0.1` / `169.254.169.254` / `::ffff:10.0.0.1` makes no socket (`sockets_created` empty).
  - `test_queue.py`: end-to-end perimeter job with faked `run_nmap` and `net` → uploads port + port_sweep + tls + http observations, target `succeeded`.
- [ ] **Step 2:** `npm run worker:test` → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** `npm run worker:test` and `npm run worker:lint` → PASS.
- [ ] **Step 5:** Update `docs/scan-safety.md` (perimeter tier, range form, two stages, rate 100, SYN-proxy guard, no SNI/no redirects) and `docs/worker-protocol.md` (perimeter snapshot, `port_sweep` kind). Commit `Worker: perimeter jobs (two-stage sweep, port_sweep summary, perimeter_web), domain port scans skip perimeter addresses`.

---

### Task 5: Perimeter management API (groups, targets, expected ports, supersede)

**Files:**

- Create: `apps/web/worker/services/perimeter.ts`, `apps/web/worker/routes/perimeter.ts`, `apps/web/worker/routes/perimeter.test.ts`
- Modify: `apps/web/worker/app.ts` (mount `/perimeter` on `authed`), `docs/api-specification.md`

**Interfaces:**

- Consumes: `activeNetworkCidrs`, `listNetworks` (`services/networks.ts`), `parseCidr`, `cidrContains`, `prohibitedReason`, `canonicalCidr` (`@exdomainvault/shared/net`), `writeAudit`.
- Produces (services/perimeter.ts):
  - `coveringNetwork(db, cidr: string, now: Date): Promise<{ id: string; cidr: string; expiresAt: Date } | null>` — an active approved network that contains the whole target.
  - `validatePerimeterCidr(input: string): string` — canonical; 400 `validation_failed` if not public, IPv4 prefix < 24, IPv6 prefix ≠ 128.
  - `listGroups(db)`, `createGroup(db, input, actor, now)`, `updateGroup(...)`, `deleteGroup(...)` (409 if it has targets).
  - `listTargets(db, now): Promise<PerimeterTarget[]>`, `getTargetDetail(db, id, now): Promise<PerimeterTargetDetail>`.
  - `createTarget(db, input, actor, now)` — 409 `not_covered` when `coveringNetwork` is null; 409 on overlap with another enabled target (`cidrsOverlap`); in the same transaction calls `supersedeDomainPortFindings(tx, cidr, targetId, actor, now)`.
  - `updateTarget(db, id, input, actor, now)` — enabling re-checks coverage and supersedes; disabling sets `disabledAt` and calls `stopActivePerimeterJobs(tx, id, reason, actor, now)` (Task 6).
  - `supersedeDomainPortFindings(tx, cidr, targetId, actor|null, now): Promise<number>` — active findings with `domain_id is not null`, `rule_id in ('EXP-001','EXP-002')`, whose component IP (`split_part`/evidence `ipAddress`) is inside `cidr` → `status='resolved'`, `resolvedAt=now`, history `reason='superseded_by_perimeter'`, note `` `Now monitored by perimeter target ${targetId}` ``; audit `finding.superseded` with count.
  - `addExpectedPort(db, targetId, input, actor, now)` — ip must be inside the target; reviewBy in the future and ≤ 12 months; audit. `revokeExpectedPort(db, id, reason, actor, now)`.
  - `activeExpectedPorts(db, targetId, now): Promise<string[]>` (component form, review date not lapsed) — used by Task 7.
- Routes (`perimeterRoutes(deps: { now?: () => Date })`): `GET /groups`, `POST /groups`, `PATCH /groups/:id`, `DELETE /groups/:id`, `GET /targets`, `POST /targets`, `GET /targets/:id`, `PATCH /targets/:id`, `POST /targets/:id/expected-ports`, `POST /expected-ports/:id/revoke`, `POST /targets/:id/scans` (Task 6 fills the handler). Permissions per Global Constraints.

- [ ] **Step 1: Failing tests** (`routes/perimeter.test.ts`, PGlite via `harness`):
  - admin creates group + target `203.0.113.10` inside approved `203.0.113.0/24` → 201, audit `perimeter.target_created`.
  - target outside any approved network → 409 `not_covered`; `10.0.0.0/24` → 400; `/23` → 400; overlapping enabled target → 409.
  - analyst cannot create targets (403) but can add an expected port; viewer can GET; asset_owner can GET.
  - creating a target resolves an active domain EXP-002 finding on `203.0.113.10:3389` with history reason `superseded_by_perimeter`; a finding on `198.51.100.5:3389` is untouched.
  - expected port outside target → 400; reviewBy > 12 months → 400; duplicate active → 409.
  - revoked approved network → target detail shows `coverage: null`.
- [ ] **Step 2:** `npx vitest run apps/web/worker/routes/perimeter.test.ts` → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Same command → PASS; `npm run typecheck` → PASS.
- [ ] **Step 5:** Commit `Perimeter: groups, targets, expected ports API; supersede domain port findings`.

---

### Task 6: Perimeter jobs — create, schedule, claim, ingest; domain exclusion

**Files:**

- Create: `apps/web/worker/services/perimeter-scans.ts`, `apps/web/worker/routes/perimeter-scans.test.ts`
- Modify: `apps/web/worker/services/{scans,job-lifecycle,observations,maintenance,scan-schedule,retention}.ts`, `apps/web/worker/routes/perimeter.ts`, `apps/web/worker/routes/internal-worker.ts` (none expected beyond types)

**Interfaces:**

- Consumes: Task 5 `coveringNetwork`; Task 1 `perimeterScopeSnapshotSchema`, `isPerimeterSnapshot`.
- Produces:
  - `perimeterAddresses(cidr: string): string[]` — all addresses of the target (a /24 → 256 incl. network/broadcast; single → 1).
  - `fullSweepWeekday(ip: string): number` — `fnv1a32(ip) % 7` (0 = Sunday, UTC).
  - `createPerimeterScan(db, targetId, input: { mode: 'quick'|'full'; reason?: string }, actor: Actor | null, now, policy: ScanPolicy, opts?: { addresses?: string[]; trigger?: 'manual'|'schedule' }): Promise<string>` — kill switch → 409; target enabled and covered → else 409 `not_covered`; snapshot built with `activeNetworkCidrs`; inserts job (`jobType 'perimeter'`, `perimeterTargetId`, `domainId null`, profile `perimeter_quick|perimeter_full`, priority 200 manual / 230 scheduled) and one `scan_job_targets` row per address (`targetHostname = ip`, `targetIp = ip`, `assetId null`); audit `scan.requested` (`perimeterTargetId`, `mode`, `addresses`). Unique violation → 409.
  - `schedulePerimeterScans(db, now, policy, logger?): Promise<number>` — maintenance step `perimeter_jobs_scheduled`: for each enabled, covered target: a quick job if none created in the last 23 h; a full job for the addresses whose `fullSweepWeekday(ip) === now.getUTCDay()` if no full job for that target created in the last 23 h. Batch 30 targets per run.
  - `stopActivePerimeterJobs(tx, targetId, reason, actor|null, now)` — cancels queued/claimed/running jobs of the target (same mechanics as `stopActiveJobsForDomains`).
  - `job-lifecycle.claimRefusal`: perimeter branch — refuse `active_scanning_disabled`, `perimeter_target_missing` (null id / row gone / disabled), `network_not_approved` (no covering network now). `skipUnapprovedTargets` is **not** applied to perimeter jobs.
  - `observations.validate` perimeter branch: target hostname is an IP; `port`/`port_sweep`/`tls`/`http` IP must equal the target IP and lie in the effective approved networks; `http` URL host must be that IP (allow IP literals only here); `tls.hostname` must equal the IP; port must be in `config.tcpPorts` or inside `config.portSweep`. Insert `port_sweep` rows into `portSweepObservations`. Domain-only steps (discovery, registration, DNS→assets, lookalike) are skipped.
  - Domain snapshots (`buildSnapshot` in `scans.ts`, scheduled path): `perimeterExcluded` = CIDRs of enabled perimeter targets. Ingestion rejects (drops with warning, like out-of-network) domain-job `port` observations inside `perimeterExcluded`.
  - `retention.ts`: partition TLS/HTTP/port/port_sweep rows by `coalesce(j.domain_id, j.perimeter_target_id)`.
  - Route `POST /perimeter/targets/:id/scans` → `createPerimeterScan` (permission `scans:request`), 202 `{ id }`.

- [ ] **Step 1: Failing tests** (`perimeter-scans.test.ts`, using `workerCall`):
  - analyst POST scan mode `full` on a /28 → job with 16 targets, snapshot `kind: 'perimeter'`, profile `perimeter_full`; second request while active → 409.
  - claim returns the perimeter snapshot; after revoking the approved network the claim is refused `network_not_approved` and the job cancelled with audit `scan.refused`.
  - results with a port observation for an IP of the target → stored; for another IP → rejected (400 per existing ingestion error contract); port_sweep stored; http URL `https://203.0.113.10:8443/` accepted; `https://example.com/` rejected.
  - `schedulePerimeterScans` at a fixed `now`: creates one quick job per target and a full job whose addresses all have `fullSweepWeekday === now.getUTCDay()`; over 7 consecutive days each address of a /25 appears in exactly one full job (Review Focus 5); disabled or uncovered target → no jobs; second run same day → 0.
  - domain job snapshot carries `perimeterExcluded: ['203.0.113.10/32']`; a domain-job port observation for `203.0.113.10` is dropped.
- [ ] **Step 2:** Run the file → FAIL.
- [ ] **Step 3:** Implement; add the maintenance step after `active_jobs_scheduled`.
- [ ] **Step 4:** Run the file plus `routes/scans.test.ts`, `routes/observations.test.ts`, `routes/worker-protocol.hardening.test.ts`, `routes/scan-schedule.test.ts`, `services/retention.test.ts` → PASS.
- [ ] **Step 5:** Commit `Perimeter: job creation, weekly sweep rotation, claim/ingest rules, domain exclusion`.

---

### Task 7: Perimeter evaluation

**Files:**

- Modify: `apps/web/worker/services/evaluation.ts`
- Test: `apps/web/worker/routes/perimeter-evaluation.test.ts`

**Interfaces:**

- Consumes: Task 3 rules/context; Task 5 `activeExpectedPorts`; Task 2 tables.
- Produces:
  - Extract from `evaluateInTx` (no behaviour change for domains): `persistOutcome(tx, args: { subject: { domainId: string } | { perimeterTargetId: string }; jobId: string; result: EvaluationResult; assetOf: ReadonlyMap<string, string>; seenAt: Date; now: Date }): Promise<Pick<EvaluationSummary, 'created'|'refreshed'|'reopened'|'resolved'>>` — the existing upsert/reopen/resolve/advisory/SLA code; inserts set `domainId` or `perimeterTargetId`.
  - `evaluateInTx` dispatch: `job.perimeterTargetId` → `evaluatePerimeterInTx` (lock key `hashtext('findings:perimeter:' + id)`; defer while an earlier succeeded, unevaluated job of the same target exists).
  - `previousPerimeterObservations(tx, job, targetId, completedAt): Promise<ObservationSet>` — like `previousObservations` keyed by `scanJobs.perimeterTargetId`, loading ports (distinct ip+port), TLS (ip+port), HTTP (url) and `portSweeps` (latest per ip).
  - `currentObservations` also loads `port_sweep_observations`.
  - Context: `domain = { id: target.id, fqdn: target.cidr, criticality: target.criticality, verified: true }`, `perimeter = { targetId, label, addresses: job target IPs that succeeded, expectedPorts: await activeExpectedPorts(...) }`, `checks` from snapshot, `assets: []`, `administrativeServices: DEFAULT_ADMINISTRATIVE_SERVICES`, `softwareIntel` via `loadSoftwareIntel`. No `upsertSoftwareInventory`.
- [ ] **Step 1: Failing tests** (drive through `workerCall` results then `evaluateJob`):
  - full sweep #1 with 443 + 3389 open → EXP-002 RDP finding with `perimeter_target_id` set, `domain_id` null, hostname `203.0.113.10`; no EXP-001.
  - sweep #2 adds 33890 (`ms-wbt-server`) → EXP-001 + EXP-002 (non-standard port) findings; expected port 443 never raised.
  - sweep #3 reliable, 3389 absent → RDP finding resolved (`condition_absent`).
  - sweep #4 `open 0 closed 0` → PERIM-002 raised; no other finding resolved.
  - quick scan all filtered after previous 33890 open → PERIM-002, nothing resolved.
  - HTTP evidence title `FortiGate` on 10443 → PERIM-001 `high`.
  - domain evaluation regression: existing `routes/evaluation.test.ts` passes unchanged.
- [ ] **Step 2:** Run → FAIL. **Step 3:** Implement. **Step 4:** Run the new file + `routes/evaluation.test.ts` + `routes/finding-lifecycle.test.ts` → PASS.
- [ ] **Step 5:** Commit `Perimeter: evaluation path (findings on perimeter targets)`.

---

### Task 8: Read models — findings with a perimeter subject

**Files:**

- Modify: `packages/shared/src/api/{findings,dashboard,search,reports,monthly-report}.ts`; `apps/web/worker/services/{findings,finding-lifecycle,dashboard,reports,monthly-reports,search,exports,security-score,assets,lookalikes}.ts`; `apps/web/src/pages/findings/{FindingsPage,FindingDetailPage}.tsx`; dashboard/search/report UI components that render `domain.fqdn`
- Test: extend `routes/{findings,dashboard,reports,monthly-reports,search,exports,security-score,finding-lifecycle}.test.ts`

**Interfaces:**

- Produces:
  - Shared `subjectRefSchema`: finding-like items carry `domain: { id, fqdn } | null` and `perimeter: { targetId, label, groupName } | null` (exactly one non-null). Applies to `findingSchema`, `advisoryListItemSchema`, dashboard remediation queue items, search finding results, report top findings / accepted risks, monthly `topFindings`. `findingListQuerySchema` gains `perimeterTargetId?: uuid` and `subject?: 'domain' | 'perimeter'`.
  - Report "top domains" / `byOwner` / security score stay domain-only and filter `domain_id is not null`; reports gain `topPerimeterTargets` (same shape as top domains with `{ targetId, label }`) in `reports.ts` and `monthly-report.ts`.
  - SQL rule: every `join domains` on findings becomes `left join domains` + `left join perimeter_targets` + `left join perimeter_groups`; counts and items stay consistent.
  - Findings CSV (`reports.ts exportFindingsCsv`): new columns `subject_type` (`domain`|`perimeter`) and `perimeter_target`; `domain` empty for perimeter rows.
  - `reassessFinding`: perimeter finding → `createPerimeterScan(targetId, { mode: component port in perimeter_quick list ? 'quick' : 'full' }, ...)` limited to the finding's IP.
  - UI: findings list shows `IP · group` with a link to `/perimeter/targets/:id` when `perimeter` is set; finding detail shows a "Perimeter target" row; filter chip "Perimeter only".
- [ ] **Step 1: Failing tests:** seed one domain finding and one perimeter finding, then assert each endpoint returns both with the right subject (list total = 2, dashboard queue has 2, search by IP finds the perimeter finding, monthly report `topPerimeterTargets` lists the target, CSV has `subject_type=perimeter`, security score unaffected, PATCH status on the perimeter finding returns 200 with `perimeter` set, reassess creates a perimeter job). UI: `FindingsPage` test renders a perimeter row without crashing.
- [ ] **Step 2:** Run those test files → FAIL. **Step 3:** Implement. **Step 4:** Run them → PASS; `npm run typecheck`, `npm run lint` → PASS.
- [ ] **Step 5:** Commit `Findings, dashboard, reports, search and exports include perimeter findings`.

---

### Task 9: Perimeter UI

**Files:**

- Create: `apps/web/src/pages/perimeter/PerimeterPage.tsx`, `PerimeterTargetPage.tsx`, `apps/web/src/components/perimeter/{TargetForm,GroupForm,ExpectedPortDialog}.tsx`, `apps/web/src/pages/perimeter/PerimeterPage.test.tsx`
- Modify: `apps/web/src/components/layout/nav.ts` (item `Perimeter`, path `/perimeter`, icon `Shield`/`Router`, after Ports), `apps/web/src/routes.tsx` (`/perimeter`, `/perimeter/targets/:id`, add to `IMPLEMENTED`), `apps/web/src/lib/api.ts` (`api.perimeter.{groups.list/create/update/remove, targets.list/get/create/update, expectedPorts.add/revoke, scan}`)

**Interfaces:**

- Consumes: Task 1 schemas, Task 5/6 routes.
- Produces: pages as follows (use `PageHeader`, `Card`, `SeverityBadge`, `useAsync`, `usePermission`):
  - `/perimeter`: groups as sections; per target row: IP/range, label, coverage ("Approved until 2027-06-30" or red "Not covered — scans paused"), last quick scan, last full sweep, open ports, unexpected, highest severity. Admin: "Add group", "Add target" (form shows the covering network or the not-covered error from the API). Empty state explains approved networks and the firewall allowlisting note.
  - `/perimeter/targets/:id`: header with coverage; buttons "Quick scan" / "Full sweep" (`scans:request`); per-IP port table (port, service, product/version, first/last seen, Expected badge with note + review date or "Mark expected" for `findings:accept_risk`, linked findings); sweep history (open/closed/filtered, SYN-proxy badge); recent scans.
- [ ] **Step 1: Failing test** `PerimeterPage.test.tsx`: renders groups and a not-covered target warning from a mocked API; "Add target" hidden for analyst, visible for admin; target page shows "Mark expected" for analyst and not for viewer.
- [ ] **Step 2:** `npx vitest run apps/web/src/pages/perimeter` → FAIL. **Step 3:** Implement. **Step 4:** → PASS; `npm run lint`, `npm run typecheck`, `npm run build` → PASS.
- [ ] **Step 5:** Commit `Perimeter UI: targets overview, target detail, expected ports, scan now`.

---

### Task 10: Docs, full verification, hand-off

**Files:**

- Modify: `docs/progress.md` (Decisions log: the Global Constraints decisions + rate 100/s owner decision 2026-12-17; files changed; checks run), `docs/database-schema.md`, `docs/api-specification.md`, `docs/architecture.md` (perimeter subject), `docs/threat-model.md` (perimeter scope), `docs/deployment.md` (operator: allowlist the scan host's public IP on each firewall's IPS/DoS policy; tell the firewall team before the first sweep; apply migration 0010 with approval), `docs/troubleshooting.md` (PERIM-002, SYN proxy).
- [ ] **Step 1:** Run sequentially: `npm run lint`, `npm run typecheck`, `npm test -- --maxWorkers=2`, `npm run build`, `npm run worker:lint`, `npm run worker:test`, `npm run db:check`. All must pass; report any failure verbatim.
- [ ] **Step 2:** Commit and push to `main` `Perimeter IP scanning: docs and progress`.
- [ ] **Step 3:** Stop. Ask the owner for approval to (a) apply migration 0010 to production, (b) `npm run build && cd apps/web && npx wrangler deploy`, (c) reinstall/restart the scan worker on the host (`npm run worker:install`, systemd restart) so it understands perimeter jobs. Order once approved: worker first (it refuses unknown snapshot kinds safely), migration, then deploy.
