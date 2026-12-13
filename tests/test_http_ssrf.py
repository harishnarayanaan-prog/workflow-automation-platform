"""SSRF and HTTP safety tests (100% offline using MockTransport and fake DNS)."""

from __future__ import annotations

import socket

import httpx
import pytest

from flowforge.http_client import ResponseTooLargeError, SSRFError, safe_http_request


def _fake_public_resolver(host: str, port: int) -> list[tuple]:
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]


def _fake_private_resolver(host: str, port: int) -> list[tuple]:
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.20.30.40", port))]


@pytest.mark.parametrize(
    ("url", "resolver"),
    [
        pytest.param("http://localhost/admin", None, id="localhost"),
        pytest.param("http://127.0.0.1:8080/secret", None, id="loopback-127-0-0-1"),
        pytest.param("http://10.0.0.5/internal", None, id="private-10-0-0-5"),
        pytest.param("http://192.168.1.1/router", None, id="private-192-168-1-1"),
        pytest.param(
            "http://169.254.169.254/latest/meta-data/",
            None,
            id="cloud-metadata-169-254-169-254",
        ),
        pytest.param(
            "https://internal.corp.example/api",
            _fake_private_resolver,
            id="hostname-resolving-to-private-ip",
        ),
        pytest.param("file:///etc/passwd", None, id="scheme-file"),
        pytest.param("ftp://example.com/file.txt", None, id="scheme-ftp"),
        pytest.param("http:///no-host", None, id="empty-hostname"),
        pytest.param("http://[::1]/admin", None, id="ipv6-loopback"),
        pytest.param("http://[::ffff:127.0.0.1]/admin", None, id="ipv4-mapped-ipv6-loopback"),
        pytest.param("http://2130706433/admin", None, id="decimal-ip-loopback"),
        pytest.param("http://0177.0.0.1/admin", None, id="octal-ip-loopback"),
        pytest.param("https://user:pass@api.example.com/secret", None, id="userinfo-in-url"),
        pytest.param("https://api.example.com:8443/admin", None, id="nonstandard-port-8443"),
    ],
)
def test_ssrf_targets_rejected(url: str, resolver) -> None:
    def fail_if_called(request: httpx.Request) -> httpx.Response:
        raise AssertionError("HTTP transport must not be called for blocked SSRF URLs")

    with pytest.raises(SSRFError):
        safe_http_request(
            method="GET",
            url=url,
            transport=httpx.MockTransport(fail_if_called),
            resolver=resolver,
        )


def test_ssrf_redirect_to_private_ip_rejected() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.headers.get("host") == "public.example.com" and request.url.path == "/start":
            assert request.url.host == "93.184.216.34"
            return httpx.Response(302, headers={"location": "http://127.0.0.1/admin"})
        raise AssertionError("Redirect target should have been blocked before request")

    with pytest.raises(SSRFError, match="Blocked private/reserved IP"):
        safe_http_request(
            method="GET",
            url="https://public.example.com/start",
            transport=httpx.MockTransport(handler),
            resolver=_fake_public_resolver,
        )


def test_domain_allowlist_and_response_size_limit() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="x" * 200)

    with pytest.raises(SSRFError, match="not in allowed_domains"):
        safe_http_request(
            method="GET",
            url="https://other.example.com/ok",
            allowed_domains=["api.example.com"],
            transport=httpx.MockTransport(handler),
            resolver=_fake_public_resolver,
        )

    with pytest.raises(ResponseTooLargeError):
        safe_http_request(
            method="GET",
            url="https://api.example.com/big",
            allowed_domains=["api.example.com"],
            max_bytes=50,
            transport=httpx.MockTransport(handler),
            resolver=_fake_public_resolver,
        )


def test_safe_http_request_succeeds_with_mock_transport() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"status": "healthy"})

    res = safe_http_request(
        method="GET",
        url="https://api.example.com/health",
        allowed_domains=["api.example.com"],
        transport=httpx.MockTransport(handler),
        resolver=_fake_public_resolver,
    )
    assert res["status_code"] == 200
    assert res["body"] == {"status": "healthy"}


def test_dns_rebinding_ip_pinning_and_redirect_revalidation() -> None:
    """First lookup pins 93.184.216.34 (Host + SNI preserved); redirect re-resolves and blocks."""
    calls = {"n": 0}
    seen_requests: list[tuple[str, str, str | None]] = []

    def rebinding_resolver(host: str, port: int) -> list[tuple]:
        calls["n"] += 1
        ip = "93.184.216.34" if calls["n"] == 1 else "127.0.0.1"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]

    def handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append(
            (
                request.url.host,
                request.headers.get("host", ""),
                request.extensions.get("sni_hostname"),
            )
        )
        return httpx.Response(200, text="plain ok")

    res = safe_http_request(
        method="POST",
        url="https://rebind.example.com/hook",
        json_body={"ok": True},
        transport=httpx.MockTransport(handler),
        resolver=rebinding_resolver,
    )
    assert res["status_code"] == 200
    assert res["body"] == "plain ok"
    assert res["url"] == "https://rebind.example.com/hook"
    assert calls["n"] == 1
    assert seen_requests == [("93.184.216.34", "rebind.example.com", "rebind.example.com")]

    # Redirect triggers fresh DNS lookup and blocks rebind to 127.0.0.1
    calls["n"] = 0

    def redirect_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(303, headers={"location": "https://rebind.example.com/next"})

    with pytest.raises(SSRFError, match="resolved to blocked IP"):
        safe_http_request(
            method="POST",
            url="https://rebind.example.com/start",
            transport=httpx.MockTransport(redirect_handler),
            resolver=rebinding_resolver,
        )


def test_redirect_loop_dns_errors_and_timeout() -> None:
    def loop_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(303, headers={"location": "/loop"})

    with pytest.raises(SSRFError, match="Exceeded max_redirects=2"):
        safe_http_request(
            method="POST",
            url="https://api.example.com/loop",
            max_redirects=2,
            transport=httpx.MockTransport(loop_handler),
            resolver=_fake_public_resolver,
        )

    def dns_fail(_host: str, _port: int) -> list[tuple]:
        raise OSError("DNS down")

    with pytest.raises(SSRFError, match="DNS resolution failed"):
        safe_http_request(method="GET", url="https://api.example.com/", resolver=dns_fail)

    with pytest.raises(SSRFError, match="no addresses"):
        safe_http_request(method="GET", url="https://api.example.com/", resolver=lambda _h, _p: [])

    def bad_ip(_host: str, port: int) -> list[tuple]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("not-an-ip", port))]

    with pytest.raises(SSRFError, match="Invalid resolved IP"):
        safe_http_request(method="GET", url="https://api.example.com/", resolver=bad_ip)

    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    with pytest.raises(httpx.ReadTimeout):
        safe_http_request(
            method="GET",
            url="https://api.example.com/slow",
            transport=httpx.MockTransport(timeout_handler),
            resolver=_fake_public_resolver,
        )
