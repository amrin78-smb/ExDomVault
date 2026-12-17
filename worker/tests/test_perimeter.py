"""Perimeter jobs: the per-job PerimeterPolicy and claim parsing. No network is used."""

import copy
import ipaddress

import pytest

from app.perimeter import PerimeterPolicy
from app.policy import AddressRefused
from app.queue import InvalidJob, parse_job
from app.scope import ScopeError

from .test_queue import (
    APEX_ID,
    PERIM_ADDR,
    PERIM_ADDR_2,
    PERIM_NETWORK,
    PERIMETER_QUICK_CONFIG,
    WWW_ID,
    make_job,
    make_perimeter_job,
)

CHECKS = ["tcp_ports", "service_identification", "perimeter_web"]


def snapshot(addresses=(PERIM_ADDR,), approved=(PERIM_NETWORK,), checks=CHECKS, cidr=None):
    snap = make_perimeter_job(addresses=tuple(addresses), approved=approved, cidr=cidr)["snapshot"]
    snap["profile"]["config"]["checks"] = list(checks)
    return snap


def build(snap=None, *, deny=(), active=True):
    return PerimeterPolicy.from_job(
        job_id="job-perimeter",
        snapshot=snap if snap is not None else snapshot(),
        deny_networks=list(deny),
        active_scanning_enabled=active,
    )


def test_listed_address_inside_an_approved_network_is_allowed():
    policy = build()
    assert policy.addresses == (ipaddress.ip_address(PERIM_ADDR),)
    assert policy.assert_destination(PERIM_ADDR, tier="network") == ipaddress.ip_address(PERIM_ADDR)
    assert policy.assert_destination(ipaddress.ip_address(PERIM_ADDR), tier="network")


def test_address_not_listed_in_the_job_is_refused_even_inside_the_approved_network():
    policy = build()
    with pytest.raises(AddressRefused) as err:
        policy.assert_destination(PERIM_ADDR_2, tier="network")
    assert err.value.code == "scope_rejected"
    assert err.value.reason == "not_in_job"


def test_address_outside_the_approved_networks_fails_construction():
    with pytest.raises(ScopeError) as err:
        build(snapshot(approved=("93.184.217.0/24",)))
    assert err.value.code == "scope_rejected"
    with pytest.raises(ScopeError):
        build(snapshot(approved=()))
    with pytest.raises(ScopeError):
        build(snapshot(approved=("0.0.0.0/0",)))  # over-broad: ignored, so nothing approved


@pytest.mark.parametrize(
    "address,approved",
    [
        ("10.0.0.1", "10.0.0.0/24"),
        ("127.0.0.1", "127.0.0.0/8"),
        ("169.254.169.254", "169.254.169.0/24"),
        ("100.64.0.1", "100.64.0.0/24"),
        ("::ffff:10.0.0.1", "::ffff:10.0.0.0/120"),
        ("198.51.100.7", "198.51.100.0/24"),  # documentation range
    ],
)
def test_prohibited_addresses_fail_construction(address, approved):
    with pytest.raises(ScopeError) as err:
        build(snapshot(addresses=(address,), approved=(approved,), cidr=f"{address}/32"
                       if ":" not in address else f"{address}/128"))  # fmt: skip
    assert err.value.code == "scope_rejected"


def test_deny_listed_address_fails_construction():
    with pytest.raises(ScopeError) as err:
        build(deny=("93.184.216.32/30",))
    assert err.value.code == "scope_rejected"


@pytest.mark.parametrize("bad", ["93.184.216.034", "0x5db8d822", "93.184.216.34/32", "", None, 7])
def test_malformed_snapshot_addresses_fail_construction(bad):
    snap = snapshot()
    snap["addresses"] = [bad]
    with pytest.raises(ScopeError) as err:
        build(snap)
    assert err.value.code == "scope_rejected"


def test_addresses_outside_the_target_cidr_fail_construction():
    with pytest.raises(ScopeError) as err:
        build(snapshot(addresses=(PERIM_ADDR, PERIM_ADDR_2), cidr=f"{PERIM_ADDR}/32"))
    assert err.value.code == "scope_rejected"
    policy = build(snapshot(addresses=(PERIM_ADDR, PERIM_ADDR_2), cidr="93.184.216.0/24"))
    assert len(policy.addresses) == 2


@pytest.mark.parametrize("cidr", ["93.184.216.0/23", "93.184.0.0/16", "2606:4700::/64", "x"])
def test_oversized_or_malformed_target_cidr_fails_construction(cidr):
    with pytest.raises(ScopeError):
        build(snapshot(cidr=cidr))


def test_wrong_snapshot_kind_fails_construction():
    snap = snapshot()
    snap["kind"] = "domain"
    with pytest.raises(ScopeError):
        build(snap)
    with pytest.raises(ScopeError):
        build(make_job()["snapshot"])


def test_hostnames_are_refused():
    policy = build()
    with pytest.raises(ScopeError) as err:
        policy.assert_hostname("www.example.com")
    assert err.value.code == "scope_rejected"
    with pytest.raises(ScopeError) as err:
        policy.resolve(PERIM_ADDR, None, tier="network", lifetime=1)
    assert err.value.code == "scope_rejected"
    assert policy.target_hostnames == ()


@pytest.mark.parametrize("tier", ["web", "passive", "Network", None])
def test_only_the_network_tier_may_connect(tier):
    with pytest.raises(ScopeError):
        build().assert_destination(PERIM_ADDR, tier=tier)


def test_active_scanning_disabled_refuses_every_destination():
    policy = build(active=False)
    with pytest.raises(ScopeError) as err:
        policy.assert_destination(PERIM_ADDR, tier="network")
    assert err.value.code == "active_scanning_disabled"


def test_only_network_tier_checks_are_allowed():
    policy = build(snapshot(checks=[*CHECKS, "dns", "http_headers"]))
    for check in CHECKS:
        assert policy.assert_check_allowed(check) == "network"
    for check in ("dns", "rdap", "http_headers", "tls_certificate", "discovery", "exploit"):
        with pytest.raises(ScopeError) as err:
            policy.assert_check_allowed(check)
        assert err.value.code == "scope_rejected"
    narrow = build(snapshot(checks=["tcp_ports"]))
    with pytest.raises(ScopeError) as err:
        narrow.assert_check_allowed("perimeter_web")
    assert err.value.code == "check_not_allowed"


def test_shrinking_approved_networks_refuses_the_address():
    policy = build().with_approved_networks_shrunk(["93.184.216.0/25"])
    assert policy.assert_destination(PERIM_ADDR, tier="network")
    shrunk = policy.with_approved_networks_shrunk(["93.184.217.0/24"])
    assert shrunk.approved_networks == ()
    with pytest.raises(AddressRefused) as err:
        shrunk.assert_destination(PERIM_ADDR, tier="network")
    assert err.value.code == "network_not_approved"
    widened = shrunk.with_approved_networks_shrunk([PERIM_NETWORK])
    assert widened.approved_networks == ()  # never widened


# -- parse_job ----------------------------------------------------------------------------------


def test_parse_perimeter_job():
    spec = parse_job(make_perimeter_job(addresses=(PERIM_ADDR, PERIM_ADDR_2), cidr=PERIM_NETWORK))
    assert spec.perimeter is True
    assert spec.port_sweep == (1, 65535)
    assert spec.tcp_ports == ()
    assert [(t.id, t.hostname) for t in spec.targets] == [
        (APEX_ID, PERIM_ADDR), (WWW_ID, PERIM_ADDR_2),
    ]  # fmt: skip
    quick = parse_job(make_perimeter_job(PERIMETER_QUICK_CONFIG, profile="perimeter_quick"))
    assert quick.port_sweep is None and quick.tcp_ports == (22, 80, 443, 8443)


@pytest.mark.parametrize(
    "target",
    [
        {"id": APEX_ID, "hostname": PERIM_ADDR, "ip": PERIM_ADDR_2},  # ip != hostname
        {"id": APEX_ID, "hostname": PERIM_ADDR_2, "ip": PERIM_ADDR_2},  # not in addresses
        {"id": APEX_ID, "hostname": PERIM_ADDR, "ip": None},
        {"id": APEX_ID, "hostname": "www.example.com", "ip": "www.example.com"},
        {"id": APEX_ID, "hostname": "093.184.216.34", "ip": "093.184.216.34"},
        {"id": APEX_ID, "hostname": PERIM_ADDR},
    ],
)
def test_parse_job_rejects_targets_not_matching_the_snapshot(target):
    with pytest.raises(InvalidJob):
        parse_job(make_perimeter_job(targets=[target]))


@pytest.mark.parametrize(
    "sweep",
    [{"from": 0, "to": 10}, {"from": 10, "to": 5}, {"from": 1, "to": 65536}, {"from": "1", "to": 2},
     {"from": True, "to": 2}, {"from": 1}, [1, 2], "1-65535"],
)  # fmt: skip
def test_parse_job_rejects_malformed_port_sweeps(sweep):
    job = make_perimeter_job()
    job["snapshot"]["profile"]["config"]["portSweep"] = sweep
    with pytest.raises(InvalidJob):
        parse_job(job)


def test_parse_job_rejects_sweep_together_with_a_port_list_or_on_domain_jobs():
    job = make_perimeter_job()
    job["snapshot"]["profile"]["config"]["tcpPorts"] = [22]
    with pytest.raises(InvalidJob):
        parse_job(job)
    domain = make_job()
    domain["snapshot"]["profile"]["config"]["portSweep"] = {"from": 1, "to": 65535}
    with pytest.raises(InvalidJob):
        parse_job(domain)


def test_parse_job_rejects_unknown_snapshot_kinds():
    job = make_perimeter_job()
    job["snapshot"]["kind"] = "range"
    with pytest.raises(InvalidJob):
        parse_job(job)


def test_parse_domain_job_perimeter_exclusions():
    job = make_job()
    assert parse_job(job).perimeter_excluded == ()
    assert parse_job(job).perimeter is False
    job["snapshot"]["perimeterExcluded"] = [f"{PERIM_ADDR}/32", "2606:4700::1/128"]
    assert parse_job(job).perimeter_excluded == (
        ipaddress.ip_network(f"{PERIM_ADDR}/32"), ipaddress.ip_network("2606:4700::1/128"),
    )  # fmt: skip
    for bad in (["93.184.216.34/33"], ["nope"], "93.184.216.34/32", [None]):
        broken = copy.deepcopy(job)
        broken["snapshot"]["perimeterExcluded"] = bad
        with pytest.raises(InvalidJob):
            parse_job(broken)
