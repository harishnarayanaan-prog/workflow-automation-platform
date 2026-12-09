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
        if str(request.url) == "https://public.example.com/start":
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
