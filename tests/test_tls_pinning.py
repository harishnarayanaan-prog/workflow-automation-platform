"""Unit and AST guards confirming TLS certificate verification is never disabled in flowforge."""

from __future__ import annotations

import ast
from pathlib import Path
from unittest.mock import MagicMock, patch

import httpx

from flowforge.http_client import safe_http_request


def test_no_verify_false_in_src_flowforge() -> None:
    """Fail if any code path in src/flowforge passes verify=False or disables SSL verification."""
    src_dir = Path(__file__).resolve().parents[1] / "src" / "flowforge"
    py_files = sorted(src_dir.glob("*.py"))
    assert py_files, "Expected Python files in src/flowforge"

    for py_file in py_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                for kw in node.keywords:
                    if (
                        kw.arg == "verify"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is False
                    ):
                        raise AssertionError(
                            f"Found verify=False in {py_file.name}:{node.lineno}"
                        )
            if isinstance(node, ast.Attribute) and node.attr in {
                "_create_unverified_context",
                "CERT_NONE",
            }:
                raise AssertionError(
                    f"Found unverified SSL reference {node.attr} in {py_file.name}:{node.lineno}"
                )


def test_pinned_request_sets_sni_host_and_keeps_verify_enabled() -> None:
    """Confirm safe_http_request never passes verify=False and sets sni_hostname + Host."""
    mock_response = MagicMock(spec=httpx.Response)
    mock_response.is_redirect = False
    mock_response.status_code = 200
    mock_response.content = b'{"ok": true}'
    mock_response.headers = {"content-type": "application/json"}
    mock_response.json.return_value = {"ok": True}

    client_instance = MagicMock()
    client_instance.request.return_value = mock_response
    client_cm = MagicMock()
    client_cm.__enter__.return_value = client_instance

    fake_addr = [(2, 1, 6, "", ("93.184.216.34", 443))]
    with patch("flowforge.http_client.httpx.Client", return_value=client_cm) as client_cls:
        res = safe_http_request(
            method="GET",
            url="https://example.com/status",
            resolver=lambda _h, _p: fake_addr,
        )

    assert res["status_code"] == 200
    _, client_kwargs = client_cls.call_args
    assert client_kwargs.get("verify", True) is True

    req_args, req_kwargs = client_instance.request.call_args
    assert req_args[0] == "GET"
    assert req_args[1] == "https://93.184.216.34/status"
    assert req_kwargs["headers"]["Host"] == "example.com"
    assert req_kwargs["extensions"] == {"sni_hostname": "example.com"}
