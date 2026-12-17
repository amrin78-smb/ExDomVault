# Perimeter IP scanning — design

Status: draft for owner approval (2026-12-17).

## Intent and why

A few days ago one of the organisation's IIS servers was compromised. The attacker came in through a
destination-NAT rule on a perimeter firewall that published the server to the internet. The owner
wants ExDomainVault to scan the public IP addresses the organisation owns — mainly firewall outside
interfaces — so that **every service the firewalls publish (their own portals and every DNAT rule to
internal servers) is visible from the outside, risky ones are flagged, and new ones are noticed
quickly.** The open ports on a firewall's public IP are, in effect, the firewall's published NAT
rule set seen the way an attacker sees it.

Today ExDomainVault is domain-centric: active port scans only reach addresses that an approved
domain's hostnames resolve to, and every finding belongs to a domain. A firewall IP with no hostname
pointing at it, or a NAT'd port nobody published in DNS, is never scanned.

## Goals

1. Admins can register the organisation's public IPs (single addresses and small ranges, up to /24
   IPv4; in practice singles, /28s and a /25 — roughly 150 addresses) as **perimeter targets**,
   grouped by firewall/site, each covered by an existing **approved network** (the authorisation).
2. Every perimeter address gets a **full TCP sweep (1–65535)** at least once a week, because NAT
   rules commonly use non-standard ports (e.g. RDP on 33890).
3. Every perimeter address also gets a **nightly quick scan** of the risky/admin port list, so a
   newly opened RDP/SMB/WinRM/SQL/VNC/Telnet/admin-portal port is caught the next morning.
4. Each open port is **identified** (Nmap `-sV --version-light`, as today) and HTTP(S) ports get the
   existing HTTP/TLS/software checks, so a NAT'd IIS/ASP.NET server raises the same findings
   (incl. SOFT-002 / NemesIIS) as a domain-hosted one.
5. Findings for: risky service exposed (by **identified service on any port**, not only the default
   port), newly opened port, and the existing HTTP/TLS/software rules — attached to the IP.
6. Analysts can mark an open port as **expected** (e.g. 443 → web server) with a note and a review
   date; expected ports do not raise "new port" findings. Risky services stay findings and are
   handled with the existing accepted-risk lifecycle.
7. A **Perimeter** section in the UI: targets grouped by firewall/site, per-IP open ports with
   service/product/version, expected vs unexpected, last full sweep / last quick scan, and findings.
8. Perimeter findings appear in the findings list, dashboard, monthly report, exports and search,
   clearly labelled as perimeter (IP) rather than domain findings.

## Non-goals

- UDP scanning (IKE 500/4500, SNMP 161, etc.) — v1 is TCP only.
- Vulnerability/exploit scripts (NSE `vuln`, `exploit`, `brute`, `intrusive`), authenticated scans,
  or firmware checks against the firewall itself. "Vulnerability" means the existing deterministic
  rules: exposed risky services, KEV/NVD matching of identified versions, HTTP/TLS rules.
- Reading firewall configuration or NAT rule tables (no firewall API integration).
- Email/Slack notifications (the product has none today; findings are surfaced in the app).
- Ranges broader than /24 IPv4 or any IPv6 range sweep (single IPv6 addresses are allowed).
- Domain-only features for IPs: DNS/email/registration/lookalike checks, security grade.

## Anti-goals (failure even if it "works")

- **A blocked scan that looks clean.** If the firewall's IPS blocks the scan host, every port shows
  filtered. That must never resolve findings or read as "nothing exposed".
- Scanning anything not covered by an active approved network, or an IP a user typed without admin
  approval.
- Hammering the firewalls: scan rate must stay within the existing per-profile caps.
- Perimeter results mixed into domain views with fake domains or meaningless grades.

## Constraints (from CLAUDE.md / existing safety model)

- Authorisation for active scanning of IPs = an active, admin-created `approved_networks` entry
  (reason, reference, review date ≤ 12 months, audited, public unicast only, ≤ /16). Perimeter
  targets must lie entirely inside one active approved network; when the approval lapses or is
  revoked, scanning of the target stops (no deletion of history).
- Worker scope enforcement stays as is: each address is revalidated by `ScopePolicy` immediately
  before Nmap starts; fixed argv template; no user input in arguments.
- Failed/incomplete/suspected-blocked scans never resolve findings.
- Findings are deduplicated by fingerprint (asset + rule + component) via the partial unique index.
- Severity from deterministic rules only.
- Production DB migration needs owner approval; deploy needs owner approval.

## Approaches considered

1. **Stand-in "domain" per firewall/site** — reuse everything unchanged by creating fake domain
   records with IP assets. Rejected: every domain-level check (DNS, email, TLS cert, registration,
   lookalikes, grade) would need suppressing, and perimeter results would be mixed into domain
   reports.
2. **First-class perimeter targets (chosen by the owner).** New Perimeter section; IP targets tied to
   approved networks; findings attached to an IP target instead of a domain. More work (about 20
   read-model call sites assume a domain), but gives a clean, trustworthy view of what the firewalls
   publish and reuses the scanner, scope validator, rules and finding lifecycle.

## Decided design

### Data model (one migration)

- `perimeter_groups`: id, name (e.g. "Bangkok HQ FortiGate"), description, created_by/at. Unique
  name.
- `perimeter_targets`: id, group_id, `cidr` (single IP stored as /32 or /128), label, criticality,
  enabled, created_by/at, disabled_at. Must lie inside an active approved network at creation
  (checked server-side; re-checked at schedule and claim time). Max /24 IPv4, /128 IPv6.
- `perimeter_expected_ports`: id, target_id, ip (inet, inside the target), port, protocol ('tcp'),
  note, review_by (date, ≤ 12 months), created_by/at, revoked_at. Partial unique on
  (ip, port, protocol) where not revoked. Lapsed review date = no longer expected.
- `findings`: `domain_id` becomes nullable; add `perimeter_target_id` (FK, cascade like domain);
  check constraint: exactly one of `domain_id` / `perimeter_target_id` is set. `hostname` holds the
  IP for perimeter findings. Fingerprint unique index extended to cover perimeter findings
  (target + rule + component).
- `scan_jobs`: add nullable `perimeter_target_id` with check "exactly one of domain / perimeter
  target"; `scan_job_targets.target_hostname` holds the IP string for perimeter jobs.
- Observations (`port`, HTTP, TLS, software inventory) already carry `ip_address`; add nullable
  `perimeter_target_id` where they currently require a domain/asset, so baselines (EXP-001) work per
  IP.

### Scan profiles (server-defined, new)

- `perimeter_quick` (nightly): TCP connect scan of the risky/admin port list (the EXP-002 default
  policy ports + common firewall/VPN admin ports 443, 4443, 8443, 10443, 8080, 8888, 541, 22, 23)
  plus 80/443, with `service_identification`; HTTP checks on open HTTP(S) ports.
- `perimeter_full` (weekly per address): TCP connect `-p 1-65535` at **100 probes/s** (owner
  decision 2026-12-17; the existing `--max-rate` ceiling — today's `standard` profile runs at 10/s,
  which would make a full cycle ~5 weeks). Profile `ratePerSecond: 10` → `--max-rate 100`.
  Quick scans keep the gentle standard-profile rate. **Two stages**: stage 1 sweep without `-sV`; stage 2 `-sV
  --version-light` + HTTP/TLS checks only on the ports found open. Per-address host timeout sized
  for a full sweep (~15 min) + margin.
- Worker: the port-list validator currently caps the list length; perimeter_full uses a validated
  range form (`1-65535`) in the fixed argv template instead of an enumerated list. No other new
  Nmap options.

### Scheduling

- There is no time-of-day window today (cron every 5 min + "due every N days"); perimeter scans
  follow the same model (builder's call, recorded): quick scan due daily per target.
- Full sweeps rotate: each address is assigned a weekday (stable hash of the IP), so ~1/7 of
  addresses get a full sweep per night (~150 addresses ≈ 22 per night ≈ 4–5 h at the rate cap).
  Ranges are expanded to individual addresses for jobs; one job per target, targets ≤ 256 addresses.
- Admin/analyst can trigger "scan now" (quick or full) for a target, audited, like domain scans.

### Rules

- **EXP-001 (new open port)** — evaluated per perimeter IP; first successful full sweep sets the
  baseline and raises nothing. Not raised for ports marked expected. Quick scans compare only the
  ports they cover.
- **EXP-002 (administrative service)** — extended (version bump) to match **by identified service
  name/product on any port** (e.g. `ms-wbt-server` on 33890 → RDP), not only the default port.
  Applies to domain assets too. Confidence high when probed and matched.
- **New PERIM-001 — firewall/VPN management interface exposed**: identified admin/VPN portals
  (FortiGate, Palo Alto GlobalProtect, Cisco ASA/AnyConnect, SonicWall, Check Point, Sophos,
  pfSense/OPNsense web UI) on an IP. High for management UI, medium for a VPN portal (expected but
  high-value; carries the "keep firmware patched, KEV-targeted" advisory). Exact fingerprints left to
  the builder, from banners/HTTP titles/certificates already collected.
- **New PERIM-002 — scan possibly blocked**: a successful scan in which an address that previously
  had open ports now shows every port filtered/no response. Raised as an informational/medium
  finding on the target ("scan host may be blocked by the firewall's IPS — allowlist it"); while it
  is active, resolutions for that address are suppressed.
- Existing HTTP, TLS and SOFT-001/002 rules run on HTTP(S) services found on perimeter IPs, with the
  IP (and port) as the affected component — **except hostname-dependent rules** (certificate name
  mismatch, HSTS, redirect-host checks), which are skipped for IP targets via a rule applicability
  flag. Software/version (incl. ASP.NET/IIS), certificate expiry and weak-protocol rules still run.
  The scanner never sends SNI names guessed from certificates (that would leave approved scope).

### Overlap with domain assets (decided, my call)

- When an address is covered by an enabled perimeter target, **port-level findings (EXP-001,
  EXP-002, PERIM-*) come only from the perimeter scan**. Domain active scans skip TCP port checks for
  that address but keep hostname-based HTTP/TLS checks (which use SNI and the real hostname).
  Existing domain port findings on such addresses are not resolved by the skip (no evidence of
  absence); they are closed as superseded with a status-history reason when the perimeter target is
  created, pointing to the perimeter finding.

### Resolution and blocked-scan safety

- Only a successful scan that covered the port and saw it closed/filtered resolves a port finding,
  **and** only when that address's scan was not suspected blocked (at least one port responded open
  or closed/RST, or the target had no previous open ports).
- Quick scans can resolve only findings on ports in their list; everything else waits for a full
  sweep.

### UI

- New nav item **Perimeter**: list of groups → targets (IP/range, label, approved-network coverage
  and its review date, last quick scan, last full sweep, open port count, unexpected count, highest
  finding severity).
- Target detail: per-IP table of open ports (port, service, product/version, first seen, last seen,
  expected?/note, findings), scan history, "Scan now" (quick/full), "Mark expected" per port.
- Admin: create/edit groups and targets; creation form shows which approved network covers the
  address, and if none, links to create the approval (admin) — no implicit approval.
- Findings list/detail, dashboard, monthly report, CSV/JSON exports and search include perimeter
  findings with an "IP / Perimeter group" column instead of domain.

### Permissions

- admin: manage groups/targets, scan now.
- analyst: scan now, mark/unmark expected ports, finding status changes (as today).
- asset_owner/viewer: read.
- All privileged actions audit-logged in the same transaction.

### Docs and operations

- `docs/scan-safety.md`, `docs/advisory-rules.md` (regenerated), `docs/api-specification.md`,
  `docs/database-schema.md`, `docs/progress.md`.
- Operator note: allowlist the scan host's public IP on each firewall's IPS/DoS policy (or accept
  that blocked scans will be reported as PERIM-002); inform the firewall team before the first run.

## Left to the builder

- Exact fingerprints for PERIM-001 products; exact quick-scan port list beyond the items above.
- Whether perimeter observations reuse existing observation tables with a new nullable FK or new
  tables — whichever keeps EXP-001 baselines simplest.
- Read-model refactor approach for nullable `domain_id`.
- Job sizing / batching inside the overnight window.
