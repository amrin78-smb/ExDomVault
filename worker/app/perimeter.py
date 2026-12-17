"""Perimeter jobs (IP targets): the per-job scope gate and snapshot helpers.

A perimeter job's scope snapshot (``kind: "perimeter"``, see ``docs/worker-protocol.md``) lists the
exact ``addresses`` to probe and the ``approvedNetworks`` they lie in. There is no domain and no
hostname: nothing is resolved, nothing is sent as SNI, and only network-tier checks
(``tcp_ports``, ``service_identification``, ``perimeter_web``) may run.

:class:`PerimeterPolicy` mirrors the parts of :class:`app.policy.ScopePolicy` that connecting code
uses (``assert_check_allowed``, ``assert_destination``, ``with_approved_networks_shrunk``) and adds
one rule: a destination must be **one of the job's addresses** *and* pass the same refusal checks as
``ScopePolicy`` at the network tier (prohibited ranges, deny list incl. this host's own networks,
inside a still-approved network). ``resolve`` and ``assert_hostname`` always refuse.

Construction (:meth:`PerimeterPolicy.from_job`) fails closed with ``scope_rejected`` when the
snapshot is not a perimeter snapshot, an address is malformed (non-canonical text), outside the
perimeter target's CIDR (IPv4 /24 or narrower, IPv6 /128), outside every approved network,
prohibited or deny-listed.
"""

from __future__ import annotations

import ipaddress
import logging
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any, NoReturn

from app.logging_config import get_logger, log_event
from app.policy import (
    ACTIVE_SCANNING_DISABLED,
    CHECK_NOT_ALLOWED,
    NETWORK_NOT_APPROVED,
    PROHIBITED_ADDRESS,
    SCOPE_REJECTED,
    AddressRefused,
    IPAddress,
    IPNetwork,
    Tier,
    address_refusal_reason,
    parse_address,
    parse_approved_networks,
    parse_deny_networks,
    parse_network,
    shrink_networks,
    tier_of,
)
from app.scope import ScopeError

#: Most addresses one perimeter job may list (one /24).
MAX_PERIMETER_ADDRESSES = 256
#: Narrowest prefix per family a perimeter target may have (IPv4 /24, IPv6 a single /128).
MIN_TARGET_PREFIX = {4: 24, 6: 128}
#: Refusal reason for an address that is not one of the job's addresses.
NOT_IN_JOB = "not_in_job"

_LOG = get_logger("policy")


def is_perimeter_snapshot(snapshot: Any) -> bool:
    return isinstance(snapshot, Mapping) and snapshot.get("kind") == "perimeter"


def parse_snapshot_addresses(raw: Any) -> tuple[IPAddress, ...]:
    """The snapshot's ``addresses``: a non-empty list (≤ 256) of canonical IP texts. Raises
    ValueError on anything else (a non-canonical form such as ``093.184.216.34`` included)."""
    if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_PERIMETER_ADDRESSES:
        raise ValueError("addresses")
    out: list[IPAddress] = []
    for value in raw:
        try:
            address = parse_address(value)
        except ScopeError as exc:
            raise ValueError("addresses") from exc
        if str(address) != value:
            raise ValueError("addresses")  # canonical text only: one spelling per address
        out.append(address)
    return tuple(dict.fromkeys(out))


def parse_target_cidr(raw: Any) -> IPNetwork:
    """The perimeter target's CIDR (``snapshot.perimeter.cidr``). Raises ValueError when malformed
    or wider than :data:`MIN_TARGET_PREFIX`."""
    network = parse_network(raw)
    if network.prefixlen < MIN_TARGET_PREFIX[network.version]:
        raise ValueError("cidr")
    return network


def _refuse(message: str) -> NoReturn:
    raise ScopeError(SCOPE_REJECTED, message)


@dataclass(frozen=True)
class PerimeterPolicy:
    """Per-job scope of a perimeter job. Immutable; a heartbeat shrink returns a new policy."""

    job_id: str
    addresses: tuple[IPAddress, ...]
    checks: frozenset[str] = field(default_factory=frozenset)
    approved_networks: tuple[IPNetwork, ...] = ()
    deny_networks: tuple[IPNetwork, ...] = ()
    active_scanning_enabled: bool = False
    #: Perimeter jobs have no hostnames (kept for code that reads the redirect allow-list).
    target_hostnames: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.active_scanning_enabled is not True:
            object.__setattr__(self, "active_scanning_enabled", False)
        object.__setattr__(self, "target_hostnames", ())

    @classmethod
    def from_job(
        cls,
        *,
        job_id: str,
        snapshot: Mapping[str, Any],
        deny_networks: Sequence[str],
        active_scanning_enabled: bool,
        **_ignored: Any,
    ) -> PerimeterPolicy:
        """Builds and validates the policy; see the module docstring for what is refused."""
        if not is_perimeter_snapshot(snapshot):
            _refuse("The job's scope snapshot is not a perimeter snapshot.")
        try:
            raw_checks = snapshot["profile"]["config"]["checks"]
            cidr = parse_target_cidr(snapshot["perimeter"]["cidr"])
            addresses = parse_snapshot_addresses(snapshot["addresses"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ScopeError(SCOPE_REJECTED, "The perimeter snapshot is malformed.") from exc
        if not isinstance(raw_checks, list | tuple):
            _refuse("The job's profile checks are malformed.")
        policy = cls(
            job_id=job_id,
            addresses=addresses,
            checks=frozenset(c for c in raw_checks if isinstance(c, str)),
            approved_networks=parse_approved_networks(snapshot.get("approvedNetworks"), job_id),
            deny_networks=parse_deny_networks(deny_networks),
            active_scanning_enabled=active_scanning_enabled is True,
        )
        for address in addresses:
            reason = NOT_IN_JOB if address not in cidr else policy.refusal_reason(address)
            if reason is not None:
                policy._log(f"addr:{address}", "network", False, reason)
                _refuse(f"A perimeter address may not be scanned ({reason}).")
        return policy

    def with_approved_networks_shrunk(self, networks: Any) -> PerimeterPolicy:
        """As :meth:`ScopePolicy.with_approved_networks_shrunk`: intersect, never widen."""
        shrunk = shrink_networks(self.approved_networks, networks)
        if shrunk != self.approved_networks:
            log_event(
                _LOG, logging.WARNING, "approved_networks_shrunk",
                jobId=self.job_id, before=len(self.approved_networks), after=len(shrunk),
            )  # fmt: skip
        return replace(self, approved_networks=shrunk)

    # ----------------------------------------------------------------------------------------

    def _log(self, subject: str, tier: str, allowed: bool, reason: str) -> None:
        log_event(
            _LOG,
            logging.INFO if allowed else logging.WARNING,
            "scope_decision",
            jobId=self.job_id,
            subject=subject[:300],
            tier=tier,
            allowed=allowed,
            reason=reason,
        )

    def assert_check_allowed(self, check: str) -> Tier:
        """Network-tier checks the profile lists only. Any other check (passive, web, unknown) is
        refused with ``scope_rejected``: a perimeter job has no hostname to run them against."""
        subject = f"check:{str(check)[:64]}"
        try:
            tier = tier_of(check)
        except ScopeError:
            tier = "unknown"  # type: ignore[assignment]
        if tier != "network":
            self._log(subject, str(tier), False, SCOPE_REJECTED)
            _refuse("Perimeter jobs run network-tier checks only.")
        if check not in self.checks:
            self._log(subject, tier, False, CHECK_NOT_ALLOWED)
            raise ScopeError(CHECK_NOT_ALLOWED, "The job's profile does not include this check.")
        if not self.active_scanning_enabled:
            self._log(subject, tier, False, ACTIVE_SCANNING_DISABLED)
            raise ScopeError(ACTIVE_SCANNING_DISABLED, "Active scanning is disabled.")
        self._log(subject, tier, True, "allowed")
        return tier

    def assert_hostname(self, hostname: str) -> NoReturn:
        self._log(f"host:{str(hostname)[:253]!r}", "-", False, SCOPE_REJECTED)
        _refuse("Perimeter jobs have no hostnames.")

    def resolve(self, hostname: str, resolver: Any, *, tier: Tier, lifetime: float) -> NoReturn:
        self._log(f"host:{str(hostname)[:253]!r}", str(tier), False, SCOPE_REJECTED)
        _refuse("Perimeter jobs have no hostnames.")

    def refusal_reason(self, address: IPAddress, tier: Tier = "network") -> str | None:
        """``not_in_job``, or the same reason :meth:`ScopePolicy.refusal_reason` gives at the
        network tier; None when allowed. Pure: no logging."""
        if address not in self.addresses:
            return NOT_IN_JOB
        return address_refusal_reason(address, tier, self.approved_networks, self.deny_networks)

    def assert_destination(self, address: IPAddress | str, *, tier: Tier) -> IPAddress:
        """Re-validates one address immediately before a connection (or an Nmap run) to it.

        Raises :class:`AddressRefused` with code ``scope_rejected`` (reason ``not_in_job``),
        ``prohibited_address`` (prohibited or deny-listed) or ``network_not_approved``; ScopeError
        ``check_not_allowed`` for any tier but ``network`` and ``active_scanning_disabled``."""
        if isinstance(address, str):
            try:
                ip = parse_address(address)
            except ScopeError:
                self._log(f"dest:{address[:64]!r}", str(tier), False, "unparseable")
                raise AddressRefused(
                    PROHIBITED_ADDRESS, "unparseable", "Destination is not a valid IP address."
                ) from None
        elif isinstance(address, ipaddress.IPv4Address | ipaddress.IPv6Address):
            ip = address
        else:
            self._log("dest:<non-address>", str(tier), False, "unparseable")
            raise AddressRefused(
                PROHIBITED_ADDRESS, "unparseable", "Destination is not an address."
            )
        subject = f"dest:{ip}"
        if tier != "network":
            self._log(subject, str(tier), False, CHECK_NOT_ALLOWED)
            raise ScopeError(CHECK_NOT_ALLOWED, "Perimeter jobs connect at the network tier only.")
        if not self.active_scanning_enabled:
            self._log(subject, tier, False, ACTIVE_SCANNING_DISABLED)
            raise ScopeError(ACTIVE_SCANNING_DISABLED, "Active scanning is disabled.")
        reason = self.refusal_reason(ip, tier)
        if reason is not None:
            self._log(subject, tier, False, reason)
            if reason == NOT_IN_JOB:
                code = SCOPE_REJECTED
            elif reason == NETWORK_NOT_APPROVED:
                code = NETWORK_NOT_APPROVED
            else:
                code = PROHIBITED_ADDRESS
            raise AddressRefused(code, reason, "Destination address is not allowed.")
        self._log(subject, tier, True, "allowed")
        return ip


__all__ = [
    "MAX_PERIMETER_ADDRESSES",
    "NOT_IN_JOB",
    "PerimeterPolicy",
    "is_perimeter_snapshot",
    "parse_snapshot_addresses",
    "parse_target_cidr",
]
