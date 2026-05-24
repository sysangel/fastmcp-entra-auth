"""Smoke tests — import, basic config, error semantics.

These tests don't make any HTTP calls and don't exercise real JWT validation
(that requires a JWKS fixture and signed tokens). They cover the cheap-but-
important properties: the public API surface, configuration validation, and
error messages.

For real integration testing, run against a real Entra-issued token —
see README for the pattern.
"""

from __future__ import annotations

import os

import pytest

from fastmcp_entra_auth import (
    AuthError,
    EntraAuth,
    EntraTokenVerifier,
    __version__,
    make_auth_middleware,
)


def test_module_imports() -> None:
    """All public symbols import cleanly."""
    assert __version__
    assert callable(EntraAuth)
    assert callable(EntraTokenVerifier)
    assert callable(make_auth_middleware)
    assert issubclass(AuthError, Exception)


def test_explicit_config_builds() -> None:
    """Explicit config produces a valid EntraAuth instance."""
    # Synthetic test GUIDs — not tied to any real tenant.
    fake_tenant = "11111111-2222-3333-4444-555555555555"
    fake_client = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    auth = EntraAuth(
        tenant_id=fake_tenant,
        client_id=fake_client,
        required_scope="mcp.access",
    )
    assert auth.tenant_id == fake_tenant
    assert auth.client_id == fake_client
    assert auth.issuer == (
        f"https://login.microsoftonline.com/{fake_tenant}/v2.0"
    )
    assert auth.jwks_uri.endswith("/discovery/v2.0/keys")
    # Accepted audiences include both v1 and v2 styles
    assert f"api://{fake_client}" in auth._audiences
    assert fake_client in auth._audiences


def test_missing_tenant_id_rejected() -> None:
    """Empty tenant_id raises immediately."""
    with pytest.raises(ValueError, match="tenant_id"):
        EntraAuth(tenant_id="", client_id="abc")


def test_missing_client_id_rejected() -> None:
    """Empty client_id raises immediately."""
    with pytest.raises(ValueError, match="client_id"):
        EntraAuth(tenant_id="abc", client_id="")


def test_additional_audiences_accepted() -> None:
    """additional_audiences are merged into the accepted set."""
    auth = EntraAuth(
        tenant_id="abc",
        client_id="xyz",
        additional_audiences=["api://legacy-app", "https://example.com"],
    )
    assert "api://legacy-app" in auth._audiences
    assert "https://example.com" in auth._audiences


def test_issuer_override() -> None:
    """Caller-provided issuer is respected (for B2C, AD FS, v1.0 use)."""
    auth = EntraAuth(
        tenant_id="abc",
        client_id="xyz",
        issuer="https://sts.windows.net/abc/",
    )
    assert auth.issuer == "https://sts.windows.net/abc/"


def test_jwks_uri_override() -> None:
    """Caller-provided jwks_uri is respected."""
    auth = EntraAuth(
        tenant_id="abc",
        client_id="xyz",
        jwks_uri="https://example.com/keys",
    )
    assert auth.jwks_uri == "https://example.com/keys"


def test_from_env_loads_config(monkeypatch: pytest.MonkeyPatch) -> None:
    """from_env() pulls config from environment variables."""
    monkeypatch.setenv("ENTRA_TENANT_ID", "tenant-abc")
    monkeypatch.setenv("ENTRA_CLIENT_ID", "client-xyz")
    monkeypatch.setenv("ENTRA_REQUIRED_SCOPE", "mcp.access")
    auth = EntraAuth.from_env()
    assert auth.tenant_id == "tenant-abc"
    assert auth.client_id == "client-xyz"
    assert auth.required_scope == "mcp.access"


def test_from_env_missing_required(monkeypatch: pytest.MonkeyPatch) -> None:
    """from_env() raises KeyError when required env vars are missing."""
    monkeypatch.delenv("ENTRA_TENANT_ID", raising=False)
    monkeypatch.delenv("ENTRA_CLIENT_ID", raising=False)
    with pytest.raises(KeyError):
        EntraAuth.from_env()


def test_validate_rejects_malformed_token() -> None:
    """Malformed tokens raise AuthError without making any HTTP calls."""
    auth = EntraAuth(tenant_id="abc", client_id="xyz")
    with pytest.raises(AuthError, match="Malformed JWT header"):
        auth.validate("not-a-jwt")


def test_validate_rejects_empty_token() -> None:
    """Empty tokens raise AuthError."""
    auth = EntraAuth(tenant_id="abc", client_id="xyz")
    with pytest.raises(AuthError):
        auth.validate("")
