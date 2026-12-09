"""SSRF-safe HTTP client for the http_request workflow step."""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

ResolverFn = Callable[[str, int], list[tuple[Any, ...]]]

_ALLOWED_SCHEMES = frozenset({"http", "https"})
_BLOCKED_HOSTNAMES = frozenset({"localhost", "localhost.localdomain", "ip6-localhost"})
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_METADATA_NET = ipaddress.ip_network("169.254.0.0/16")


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


def validate_http_url(
    url: str,
    *,
    allowed_domains: list[str] | None = None,
    resolver: ResolverFn | None = None,
) -> str:
    """Validate URL scheme, hostname, optional domain allowlist, and resolved IPs."""
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise SSRFError(f"Blocked URL scheme '{scheme or '<empty>'}': only http/https allowed")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise SSRFError("URL must include a valid hostname")

    if hostname in _BLOCKED_HOSTNAMES or hostname.endswith(".localhost"):
        raise SSRFError(f"Blocked loopback/local hostname '{hostname}'")

    if allowed_domains:
        normalized_allow = [d.strip().lower().lstrip(".") for d in allowed_domains if d.strip()]
        if not any(
            hostname == dom or hostname.endswith(f".{dom}") for dom in normalized_allow
        ):
            raise SSRFError(f"Hostname '{hostname}' is not in allowed_domains")

    # Check literal IP first
    try:
        literal_ip = ipaddress.ip_address(hostname)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        if _is_forbidden_ip(literal_ip):
            raise SSRFError(f"Blocked private/reserved IP address '{literal_ip}'")
        return url

    port = parsed.port or (443 if scheme == "https" else 80)
    resolve_fn = resolver or _default_resolver
    try:
        addr_info = resolve_fn(hostname, port)
    except OSError as exc:
        raise SSRFError(f"DNS resolution failed for '{hostname}': {exc}") from exc

    if not addr_info:
        raise SSRFError(f"DNS resolution returned no addresses for '{hostname}'")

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

    return url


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
) -> dict[str, Any]:
    """Perform an SSRF-safe HTTP request, re-validating every redirect target."""
    current_url = validate_http_url(
        url, allowed_domains=allowed_domains, resolver=resolver
    )
    current_method = method.upper()

    with httpx.Client(
        transport=transport,
        timeout=timeout_seconds,
        follow_redirects=False,
    ) as client:
        for _ in range(max_redirects + 1):
            req_kwargs: dict[str, Any] = {"headers": headers or {}}
            if json_body is not None and current_method not in {"GET", "HEAD"}:
                req_kwargs["json"] = json_body

            response = client.request(current_method, current_url, **req_kwargs)
            if response.is_redirect and "location" in response.headers:
                next_url = urljoin(current_url, response.headers["location"])
                current_url = validate_http_url(
                    next_url, allowed_domains=allowed_domains, resolver=resolver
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
                "url": str(response.url),
                "headers": dict(response.headers),
                "body": body,
            }

    raise SSRFError(f"Exceeded max_redirects={max_redirects}")
