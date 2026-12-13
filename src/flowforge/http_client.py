"""SSRF-safe HTTP client for the http_request workflow step."""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlparse, urlunparse

import httpx

ResolverFn = Callable[[str, int], list[tuple[Any, ...]]]

_ALLOWED_SCHEMES = frozenset({"http", "https"})
_STANDARD_PORTS = frozenset({80, 443})
_BLOCKED_HOSTNAMES = frozenset({"localhost", "localhost.localdomain", "ip6-localhost"})
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_METADATA_NET = ipaddress.ip_network("169.254.0.0/16")


@dataclass(frozen=True)
class PinnedTarget:
    """Validated HTTP target with resolved IP pinned to eliminate DNS-rebinding TOCTOU."""

    logical_url: str
    pinned_url: str
    host_header: str
    sni_hostname: str | None
    pinned_ip: str


class SSRFError(ValueError):
    """Raised when an HTTP target URL violates SSRF safety rules."""


class ResponseTooLargeError(ValueError):
    """Raised when an HTTP response exceeds the configured byte limit."""


def _default_resolver(host: str, port: int) -> list[tuple[Any, ...]]:
    return socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)


def _is_forbidden_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return _is_forbidden_ip(ip.ipv4_mapped)
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or (isinstance(ip, ipaddress.IPv4Address) and (ip in _CGNAT_NET or ip in _METADATA_NET))
    )


def _parse_literal_or_legacy_ip(
    hostname: str,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(hostname)
    except ValueError:
        pass
    # Catch decimal (e.g. 2130706433) and octal/hex (e.g. 0177.0.0.1) IPv4 forms
    has_legacy_prefix = any(
        part.startswith(("0", "0x", "0X")) and len(part) > 1 for part in hostname.split(".")
    )
    if hostname.isdigit() or has_legacy_prefix:
        try:
            packed = socket.inet_aton(hostname)
            return ipaddress.ip_address(packed)
        except OSError:
            return None
    return None


def resolve_and_pin_http_url(
    url: str,
    *,
    allowed_domains: list[str] | None = None,
    resolver: ResolverFn | None = None,
    allow_nonstandard_ports: bool = False,
) -> PinnedTarget:
    """Validate URL, resolve DNS once, verify all IPs, and return an IP-pinned target."""
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise SSRFError(f"Blocked URL scheme '{scheme or '<empty>'}': only http/https allowed")

    if parsed.username is not None or parsed.password is not None:
        raise SSRFError("Blocked URL containing userinfo credentials")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise SSRFError("URL must include a valid hostname")

    if hostname in _BLOCKED_HOSTNAMES or hostname.endswith(".localhost"):
        raise SSRFError(f"Blocked loopback/local hostname '{hostname}'")

    default_port = 443 if scheme == "https" else 80
    port = parsed.port or default_port
    if not allow_nonstandard_ports and port not in _STANDARD_PORTS:
        raise SSRFError(f"Blocked non-standard port {port}: only 80 and 443 allowed")

    if allowed_domains:
        normalized_allow = [d.strip().lower().lstrip(".") for d in allowed_domains if d.strip()]
        if not any(
            hostname == dom or hostname.endswith(f".{dom}") for dom in normalized_allow
        ):
            raise SSRFError(f"Hostname '{hostname}' is not in allowed_domains")

    host_header = f"{hostname}:{port}" if parsed.port is not None else hostname
    sni_hostname = hostname if scheme == "https" else None

    literal_ip = _parse_literal_or_legacy_ip(hostname)
    if literal_ip is not None:
        if _is_forbidden_ip(literal_ip):
            raise SSRFError(f"Blocked private/reserved IP address '{literal_ip}'")
        ip_str = str(literal_ip)
        pinned_host = f"[{ip_str}]" if isinstance(literal_ip, ipaddress.IPv6Address) else ip_str
        pinned_netloc = f"{pinned_host}:{port}" if parsed.port is not None else pinned_host
        pinned_url = urlunparse(
            (
                scheme,
                pinned_netloc,
                parsed.path or "/",
                parsed.params,
                parsed.query,
                parsed.fragment,
            )
        )
        return PinnedTarget(
            logical_url=url,
            pinned_url=pinned_url,
            host_header=host_header,
            sni_hostname=None,
            pinned_ip=ip_str,
        )

    resolve_fn = resolver or _default_resolver
    try:
        addr_info = resolve_fn(hostname, port)
    except OSError as exc:
        raise SSRFError(f"DNS resolution failed for '{hostname}': {exc}") from exc

    if not addr_info:
        raise SSRFError(f"DNS resolution returned no addresses for '{hostname}'")

    validated_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for entry in addr_info:
        sockaddr = entry[4]
        ip_str = str(sockaddr[0]).split("%", 1)[0]
        try:
            resolved_ip = ipaddress.ip_address(ip_str)
        except ValueError as exc:
            raise SSRFError(f"Invalid resolved IP '{ip_str}' for '{hostname}'") from exc
        if _is_forbidden_ip(resolved_ip):
            raise SSRFError(
                f"Hostname '{hostname}' resolved to blocked IP '{resolved_ip}'"
            )
        validated_ips.append(resolved_ip)

    chosen_ip = validated_ips[0]
    chosen_str = str(chosen_ip)
    pinned_host = f"[{chosen_str}]" if isinstance(chosen_ip, ipaddress.IPv6Address) else chosen_str
    pinned_netloc = f"{pinned_host}:{port}" if parsed.port is not None else pinned_host
    pinned_url = urlunparse(
        (scheme, pinned_netloc, parsed.path or "/", parsed.params, parsed.query, parsed.fragment)
    )
    return PinnedTarget(
        logical_url=url,
        pinned_url=pinned_url,
        host_header=host_header,
        sni_hostname=sni_hostname,
        pinned_ip=chosen_str,
    )


def validate_http_url(
    url: str,
    *,
    allowed_domains: list[str] | None = None,
    resolver: ResolverFn | None = None,
    allow_nonstandard_ports: bool = False,
) -> str:
    """Validate URL scheme, hostname, optional domain allowlist, and resolved IPs."""
    return resolve_and_pin_http_url(
        url,
        allowed_domains=allowed_domains,
        resolver=resolver,
        allow_nonstandard_ports=allow_nonstandard_ports,
    ).logical_url


def safe_http_request(
    *,
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    json_body: Any = None,
    timeout_seconds: float = 10.0,
    max_bytes: int = 1_048_576,
    max_redirects: int = 5,
    allowed_domains: list[str] | None = None,
    transport: httpx.BaseTransport | None = None,
    resolver: ResolverFn | None = None,
    allow_nonstandard_ports: bool = False,
) -> dict[str, Any]:
    """Perform an SSRF-safe IP-pinned HTTP request, re-validating every redirect target."""
    target = resolve_and_pin_http_url(
        url,
        allowed_domains=allowed_domains,
        resolver=resolver,
        allow_nonstandard_ports=allow_nonstandard_ports,
    )
    current_method = method.upper()

    with httpx.Client(
        transport=transport,
        timeout=timeout_seconds,
        follow_redirects=False,
    ) as client:
        for _ in range(max_redirects + 1):
            req_headers = dict(headers or {})
            if not any(k.lower() == "host" for k in req_headers):
                req_headers["Host"] = target.host_header

            req_kwargs: dict[str, Any] = {"headers": req_headers}
            if json_body is not None and current_method not in {"GET", "HEAD"}:
                req_kwargs["json"] = json_body
            if target.sni_hostname is not None:
                req_kwargs["extensions"] = {"sni_hostname": target.sni_hostname}

            response = client.request(current_method, target.pinned_url, **req_kwargs)
            if response.is_redirect and "location" in response.headers:
                next_url = urljoin(target.logical_url, response.headers["location"])
                target = resolve_and_pin_http_url(
                    next_url,
                    allowed_domains=allowed_domains,
                    resolver=resolver,
                    allow_nonstandard_ports=allow_nonstandard_ports,
                )
                if response.status_code == 303:
                    current_method = "GET"
                continue

            raw_bytes = response.content
            if len(raw_bytes) > max_bytes:
                raise ResponseTooLargeError(
                    f"Response size {len(raw_bytes)} bytes exceeds limit {max_bytes} bytes"
                )

            try:
                body: Any = response.json()
            except ValueError:
                body = response.text

            return {
                "status_code": response.status_code,
                "url": target.logical_url,
                "headers": dict(response.headers),
                "body": body,
            }

    raise SSRFError(f"Exceeded max_redirects={max_redirects}")
