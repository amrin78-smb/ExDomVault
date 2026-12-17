"""perimeter_web: IP-literal HTTP/TLS probes of open web ports. No SNI, no redirects, no network
(net.connect_tcp and the TLS context are faked)."""

import ipaddress

import pytest

from app import net, perimeter_web
from app.port_checks import PortResult
from app.scope import ScopeError

from .test_queue import FakeNoSniContext, FakeTlsSocket
from .test_tls_checks import (
    TARGET_ID,
    FakePolicy,
    assert_http_schema,
    assert_tls_schema,
    make_cert,
    make_ctx,
)

IP = "93.184.216.34"
IP6 = "2606:4700:4700::1111"


@pytest.fixture
def fake(monkeypatch):
    state = {"connects": [], "sockets": [], "responses": {}, "tls_ports": set(),
             "der": make_cert(sans=("fw.example.com",))}  # fmt: skip
    context = FakeNoSniContext()
    state["context"] = context

    def connect(policy, address, port, *, timeout, tier):
        ip = policy.assert_destination(address, tier=tier)
        state["connects"].append((str(ip), port, tier))
        sock = FakeTlsSocket(
            ip, port, state["responses"].get(port, b"HTTP/1.1 204 No Content\r\n\r\n"),
            tls=port in state["tls_ports"], der=state["der"],
        )  # fmt: skip
        state["sockets"].append(sock)
        return sock

    monkeypatch.setattr(net, "connect_tcp", connect)
    monkeypatch.setattr(perimeter_web, "_no_sni_context", lambda: context)
    return state


def run(ports, policy=None, ip=IP):
    out = []
    perimeter_web.check_perimeter_web(
        policy or FakePolicy(), TARGET_ID, ip, ports, make_ctx(), out.append
    )
    return out


def open_port(number, service=None, ip=IP):
    return PortResult(ip=ip, port=number, state="open", service=service)


def test_no_sni_is_sent(fake):
    fake["tls_ports"] = {443}
    fake["responses"][443] = b"HTTP/1.1 200 OK\r\nServer: FortiGate\r\n\r\n<title>Login</title>"
    out = run([open_port(443, "https")])
    assert fake["context"].server_hostnames == [None, None]  # TLS probe + HTTPS request
    assert all(s.server_hostnames == [None] for s in fake["sockets"])
    assert fake["connects"] == [(IP, 443, "network"), (IP, 443, "network")]
    (tls,) = [o for o in out if o["kind"] == "tls"]
    assert_tls_schema(tls)
    assert tls["hostname"] == IP and tls["ipAddress"] == IP and tls["port"] == 443
    assert tls["hostnameMatches"] is None
    assert tls["subjectAltNames"] == ["fw.example.com"]
    assert tls["protocolVersion"] == "TLSv1.2"
    (http,) = [o for o in out if o["kind"] == "http"]
    assert_http_schema(http)
    assert http["url"] == f"https://{IP}:443/"
    assert http["statusCode"] == 200
    assert http["evidence"]["server"] == "FortiGate"
    assert http["evidence"]["title"] == "Login"
    request = fake["sockets"][1].sent.decode()
    assert request.startswith("GET / HTTP/1.1\r\n")
    assert f"\r\nHost: {IP}:443\r\n" in request


def test_redirect_is_recorded_and_not_followed(fake):
    fake["tls_ports"] = {443}
    fake["responses"][443] = (
        b"HTTP/1.1 302 Found\r\nLocation: https://vpn.example.com/remote/login\r\n\r\n"
    )
    out = run([open_port(443)])
    (http,) = [o for o in out if o["kind"] == "http"]
    assert http["statusCode"] == 302
    assert http["evidence"]["redirectTo"] == "https://vpn.example.com/remote/login"
    assert http["finalUrl"] is None and http["redirectCount"] == 0
    # Only the TLS probe and the one request: the redirect target is never contacted.
    assert fake["connects"] == [(IP, 443, "network"), (IP, 443, "network")]


def test_title_extracted_over_plain_http_when_tls_fails(fake):
    fake["responses"][8080] = (
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Powered-By: PHP/8.1\r\n"
        b"Strict-Transport-Security: max-age=600\r\n\r\n"
        b"<html><head><TITLE>\n  FortiGate \t\r\n  Login\x00 </TITLE></head></html>"
    )
    out = run([open_port(8080, "http-proxy")])
    assert [o["kind"] for o in out] == ["http"]
    (http,) = out
    assert_http_schema(http)
    assert http["url"] == f"http://{IP}:8080/"
    assert http["evidence"]["title"] == "FortiGate Login"
    assert http["evidence"]["xPoweredBy"] == "PHP/8.1"
    assert http["evidence"]["securityHeaders"]["strict-transport-security"] == "max-age=600"
    assert http["hstsEnabled"] is None  # hostname-dependent: not evaluated for IP targets
    assert f"\r\nHost: {IP}:8080\r\n" in fake["sockets"][1].sent.decode()


def test_long_titles_are_truncated(fake):
    fake["responses"][80] = b"HTTP/1.1 200 OK\r\n\r\n<title>" + b"a" * 500 + b"</title>"
    (http,) = run([open_port(80)])
    assert http["evidence"]["title"] == "a" * 200


def test_no_title_is_null(fake):
    (http,) = run([open_port(80)])
    assert http["evidence"]["title"] is None
    assert http["statusCode"] == 204


def test_non_web_ports_are_skipped(fake):
    out = run([open_port(22, "ssh"), open_port(3389, "ms-wbt-server")])
    assert out == [] and fake["connects"] == []


def test_web_service_on_an_unusual_port_is_probed(fake):
    out = run([open_port(33333, "http")])
    assert [o["url"] for o in out] == [f"http://{IP}:33333/"]


@pytest.mark.parametrize(
    "service", ["ssl/https", "https-alt", "http-alt", "ssl/http-alt", "HTTPS?"]
)
def test_nmap_web_service_names_are_probed(fake, service):
    out = run([open_port(33333, service)])
    assert [o["url"].rsplit(":", 1)[1] for o in out] == ["33333/"]


def test_ipv6_urls_and_host_headers_are_bracketed(fake):
    (http,) = run([open_port(80, ip=IP6)], ip=IP6)
    assert http["url"] == f"http://[{IP6}]:80/"
    assert http["ipAddress"] == IP6
    assert f"\r\nHost: [{IP6}]:80\r\n" in fake["sockets"][1].sent.decode()


def test_refused_destination_stops_before_any_connection(fake):
    with pytest.raises(ScopeError):
        run([open_port(443)], policy=FakePolicy(refuse={IP}))
    assert fake["connects"] == []


def test_connection_failure_is_an_error_observation(fake, monkeypatch):
    def refuse(policy, address, port, *, timeout, tier):
        policy.assert_destination(address, tier=tier)
        raise ConnectionRefusedError

    monkeypatch.setattr(net, "connect_tcp", refuse)
    (http,) = run([open_port(443)])
    assert http["resultStatus"] == "error" and http["statusCode"] is None
    assert http["evidence"]["error"] == "connection_refused"
    assert_http_schema(http)


def test_ports_come_from_the_address_and_are_capped(fake):
    ports = [open_port(p, "http") for p in range(20000, 20100)]
    out = run(ports)
    assert len(out) == perimeter_web.MAX_WEB_PORTS
    assert {ipaddress.ip_address(c[0]) for c in fake["connects"]} == {ipaddress.ip_address(IP)}


def test_current_policy_is_read_before_every_connection(fake):
    initial, revoked = FakePolicy(), FakePolicy(refuse={IP})
    current = {"policy": initial}
    original = net.connect_tcp

    def connect_then_revoke(policy, address, port, *, timeout, tier):
        sock = original(policy, address, port, timeout=timeout, tier=tier)
        current["policy"] = revoked  # heartbeat shrink after the TLS probe
        return sock

    net.connect_tcp = connect_then_revoke  # restored by the fixture's monkeypatch
    with pytest.raises(ScopeError):
        perimeter_web.check_perimeter_web(
            initial, TARGET_ID, IP, [open_port(80)], make_ctx(), lambda _o: None,
            current_policy=lambda: current["policy"],
        )  # fmt: skip
    assert len(fake["connects"]) == 1  # the GET was refused before connecting
