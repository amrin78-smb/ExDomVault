"""``perimeter_web``: IP-literal HTTP/TLS probes of the open web ports of a perimeter address.

Network tier, perimeter jobs only. For each open port whose identified service is a web service
(any Nmap name containing ``http``: ``http``, ``https``, ``http-proxy``, ``http-alt``,
``https-alt``, also with the ``ssl/`` tunnel prefix) or whose number is a common web/admin port
(:data:`WEB_PORTS`), at most :data:`MAX_WEB_PORTS` per address:

1. One TLS handshake **without SNI** (``server_hostname=None``, non-verifying context: there is no
   name to verify against) through :func:`app.net.connect_tcp`, which re-validates the address with
   ``policy.assert_destination`` and pins it. On success the leaf certificate becomes a ``tls``
   observation with ``hostname`` = the IP and ``hostnameMatches`` = null (hostname-dependent rules
   do not apply to IP targets).
2. One ``GET /`` over HTTPS (again no SNI) if the handshake succeeded, else over plain HTTP, on a
   new pinned connection. ``Host: <ip>:<port>`` (IPv6 bracketed). **No redirect is followed**: a
   ``Location`` header is recorded as ``evidence.redirectTo`` and ``finalUrl`` is null,
   ``redirectCount`` 0. The scanner never sends a name taken from a certificate or a redirect.

Evidence of the ``http`` observation: ``server``, ``xPoweredBy``, ``securityHeaders`` (as
``app.http_checks``), ``title`` (first ``<title>`` within the first 64 KB of the body, whitespace
collapsed, at most 200 characters, null when absent), ``redirectTo`` when present, and ``error`` for
a request that got no response. ``hstsEnabled`` is null (HSTS is hostname-dependent).
"""

from __future__ import annotations

import ipaddress
import logging
import re
import ssl
import time
from collections.abc import Callable
from typing import Any

from app import net
from app.checks import CHECKER_VERSION, CheckContext, CheckStopped, utc_now_iso
from app.http_checks import MAX_HEADER_VALUE, SECURITY_HEADERS, _clean
from app.logging_config import get_logger, log_event
from app.port_checks import PortResult
from app.tls_checks import build_tls_observation

WEB_SERVICES = frozenset({"http", "https", "ssl/http", "http-proxy"})
WEB_PORTS = frozenset({80, 443, 541, 4443, 8080, 8443, 8888, 10443})
#: Most web ports probed per address (a host with hundreds of "web" ports is not browsed fully).
MAX_WEB_PORTS = 32
MAX_TITLE = 200
MAX_URL = 2048
_TITLE_RE = re.compile(rb"<title[^>]*>(.*?)</title\s*>", re.IGNORECASE | re.DOTALL)
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_SPACE_RE = re.compile(r"\s+")

_log = get_logger("perimeter_web")


def _no_sni_context() -> ssl.SSLContext:
    """TLS client context for IP targets: no hostname check, no chain verification (the
    certificate is evidence, not trusted). Wrapped with ``server_hostname=None``: no SNI is sent.
    Tests replace this function with ``monkeypatch``."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _is_web_service(service: str | None) -> bool:
    """Nmap names a web service ``http``, ``https``, ``http-proxy``, ``http-alt``, ``https-alt`` …,
    optionally with the ``ssl/`` tunnel prefix or a trailing ``?`` (uncertain match): any name
    containing ``http``."""
    name = (service or "").strip().lower().removeprefix("ssl/").removesuffix("?")
    return name in WEB_SERVICES or "http" in name


def is_web_port(result: PortResult) -> bool:
    return result.state == "open" and (_is_web_service(result.service) or result.port in WEB_PORTS)


def _authority(ip: str, port: int) -> str:
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def extract_title(body: bytes) -> str | None:
    match = _TITLE_RE.search(body[: net.MAX_BODY_BYTES])
    if match is None:
        return None
    text = match.group(1).decode("utf-8", errors="replace")
    text = _SPACE_RE.sub(" ", _CONTROL_RE.sub(" ", text)).strip()
    return text[:MAX_TITLE] or None


def _tls_probe(policy: Any, ip: str, port: int, timeout: float) -> net.TlsResult | None:
    """One no-SNI handshake. None when the handshake fails (the port does not speak TLS); OSError
    when the TCP connection itself fails; ScopeError when the destination is refused (no socket
    is opened)."""
    sock = net.connect_tcp(policy, ip, port, timeout=timeout, tier="network")
    try:
        tls = _no_sni_context().wrap_socket(sock, server_hostname=None)
        try:
            return net.TlsResult(
                address=ipaddress.ip_address(ip),
                port=port,
                protocol=tls.version(),
                certificate_der=tls.getpeercert(binary_form=True),
                verified=False,
                verify_error=None,
            )
        finally:
            tls.close()
    except OSError:  # ssl.SSLError, a timeout (plain-HTTP server waiting), a reset: not TLS
        return None
    finally:
        sock.close()


def _get(
    policy: Any, ip: str, port: int, scheme: str, timeout: float
) -> tuple[int, dict[str, str], bytes]:
    deadline = time.monotonic() + 2 * timeout
    sock = net.connect_tcp(policy, ip, port, timeout=timeout, tier="network")
    try:
        if scheme == "https":
            sock.settimeout(max(0.01, deadline - time.monotonic()))
            sock = _no_sni_context().wrap_socket(sock, server_hostname=None)
        request = (
            "GET / HTTP/1.1\r\n"
            f"Host: {_authority(ip, port)}\r\n"
            f"User-Agent: {net.USER_AGENT}\r\n"
            "Accept: */*\r\n"
            "Accept-Encoding: identity\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        sock.settimeout(max(0.01, deadline - time.monotonic()))
        sock.sendall(request)
        head, rest = net._read_head(sock, deadline)
        status, headers = net._parse_head(head)
        _count, body = net._read_body(sock, rest, net.MAX_BODY_BYTES, deadline)
        return status, headers, body
    finally:
        sock.close()


def _http_observation(
    target_id: str, ip: str, url: str, *, status: int | None, headers: dict[str, str],
    body: bytes, error: str | None,
) -> dict[str, Any]:  # fmt: skip
    evidence: dict[str, Any] = {}
    if status is not None:
        evidence["securityHeaders"] = {
            name: _clean(headers[name], MAX_HEADER_VALUE) if name in headers else None
            for name in SECURITY_HEADERS
        }
        for key, name in (("server", "server"), ("xPoweredBy", "x-powered-by")):
            evidence[key] = _clean(headers[name], MAX_HEADER_VALUE) if name in headers else None
        evidence["title"] = extract_title(body)
        location = headers.get("location")
        if location:
            evidence["redirectTo"] = _clean(location, MAX_URL)
    if error is not None:
        evidence["error"] = error
    result = "success" if status is not None else ("timeout" if error == "timeout" else "error")
    return {
        "kind": "http",
        "targetId": target_id,
        "observedAt": utc_now_iso(),
        "checkerVersion": CHECKER_VERSION,
        "resultStatus": result,
        "evidence": evidence,
        "url": url,
        "ipAddress": ip,
        "statusCode": status,
        "finalUrl": None,
        "redirectCount": 0,
        "hstsEnabled": None,
    }


def check_perimeter_web(
    policy: Any,
    target_id: str,
    ip: str,
    open_ports: list[PortResult],
    ctx: CheckContext,
    sink: Callable[[dict[str, Any]], None],
    *,
    current_policy: Callable[[], Any] | None = None,
) -> None:
    """Probes the web ports among ``open_ports`` of ``ip`` (see the module docstring). Raises
    ScopeError when the address is refused, CheckStopped or TargetTimeout."""
    address = str(ipaddress.ip_address(ip))
    ports = sorted({r.port for r in open_ports if r.ip == address and is_web_port(r)})
    if len(ports) > MAX_WEB_PORTS:
        log_event(_log, logging.WARNING, "web_ports_capped", targetId=target_id, ports=len(ports))
        ports = ports[:MAX_WEB_PORTS]
    for port in ports:
        ctx.before_network_call()
        timeout = ctx.bounded(ctx.connect_seconds + ctx.read_seconds)
        tls: net.TlsResult | None = None
        try:
            # The job's current policy (heartbeat shrinks) before every connection.
            tls = _tls_probe(current_policy() if current_policy else policy, address, port, timeout)
        except OSError as exc:
            # The port stopped answering: one error observation, no further request.
            url = f"https://{_authority(address, port)}/"
            sink(_http_observation(target_id, address, url, status=None, headers={}, body=b"",
                                   error=net._error_detail(exc)))  # fmt: skip
            continue
        if tls is not None:
            observation = build_tls_observation(target_id, address, tls, tls.address)
            observation["hostnameMatches"] = None  # no SNI: the name check does not apply
            observation["evidence"].pop("trusted", None)
            observation["evidence"]["sni"] = None
            sink(observation)
        if ctx.should_stop():
            raise CheckStopped
        ctx.before_network_call()
        scheme = "https" if tls is not None else "http"
        url = f"{scheme}://{_authority(address, port)}/"
        try:
            status, headers, body = _get(
                current_policy() if current_policy else policy, address, port, scheme,
                ctx.bounded(timeout),
            )  # fmt: skip
        except net._HttpError as exc:
            sink(_http_observation(target_id, address, url, status=None, headers={}, body=b"",
                                   error=exc.detail))  # fmt: skip
            continue
        except (OSError, ValueError) as exc:
            sink(_http_observation(target_id, address, url, status=None, headers={}, body=b"",
                                   error=net._error_detail(exc)))  # fmt: skip
            continue
        sink(_http_observation(target_id, address, url, status=status, headers=headers, body=body,
                               error=None))  # fmt: skip


__all__ = ["MAX_WEB_PORTS", "WEB_PORTS", "WEB_SERVICES", "check_perimeter_web", "extract_title"]
