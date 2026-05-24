"""
fastmcp-entra-auth — Microsoft Entra (Azure AD) JWT validation for MCP servers.

Drop-in authentication for FastMCP servers running behind Entra OAuth. Validates
RS256-signed JWTs, caches JWKS with automatic rotation handling, supports
scope-based and role-based authorization.

## Quick start

    from fastmcp.server import FastMCP
    from fastmcp_entra_auth import EntraAuth, EntraTokenVerifier

    auth = EntraAuth.from_env(required_scope="mcp.access")

    mcp = FastMCP(
        "My Service",
        auth=...,  # FastMCP AuthSettings
        token_verifier=EntraTokenVerifier(auth),
    )

## Public API

- `EntraAuth`            — configuration + validator
- `EntraAuth.from_env`   — load config from environment variables
- `EntraTokenVerifier`   — FastMCP TokenVerifier subclass
- `make_auth_middleware` — Starlette middleware factory (for non-FastMCP use)
- `AuthError`            — exception raised on invalid tokens
"""

from __future__ import annotations

import logging
import os
import time
from dataclasses import dataclass, field
from threading import RLock
from typing import Any

import jwt
import requests

__version__ = "0.1.0"

log = logging.getLogger(__name__)


# ============================================================================
# Errors
# ============================================================================


class AuthError(Exception):
    """Raised when a JWT fails validation for any reason.

    Includes the specific failure cause in the message. Treat as
    HTTP 401 in your auth boundary.
    """


# ============================================================================
# JWKS cache (singleton per EntraAuth instance)
# ============================================================================


class _JWKSCache:
    """Thread-safe JWKS cache with automatic refresh on unknown kid.

    Microsoft rotates signing keys periodically. We cache the keys for the
    configured TTL (default 24h), but force a refresh on any token whose
    kid isn't in our cache — this handles rotation without needing a
    separate refresh schedule.
    """

    def __init__(self, jwks_uri: str, ttl_seconds: int) -> None:
        self._jwks_uri = jwks_uri
        self._ttl_seconds = ttl_seconds
        self._keys: dict[str, Any] = {}
        self._fetched_at: float = 0.0
        self._lock = RLock()

    def _fetch(self) -> None:
        log.info("Fetching JWKS from %s", self._jwks_uri)
        resp = requests.get(self._jwks_uri, timeout=10)
        resp.raise_for_status()
        keys = {}
        for jwk_dict in resp.json().get("keys", []):
            kid = jwk_dict.get("kid")
            if kid:
                keys[kid] = jwt.algorithms.RSAAlgorithm.from_jwk(jwk_dict)
        with self._lock:
            self._keys = keys
            self._fetched_at = time.time()
        log.info("JWKS loaded: %d keys", len(keys))

    def get_key(self, kid: str) -> Any:
        with self._lock:
            stale = (time.time() - self._fetched_at) > self._ttl_seconds
            if stale or not self._keys:
                self._fetch()
            key = self._keys.get(kid)

        if key is None:
            # Force refresh once on unknown kid — handles key rotation
            self._fetch()
            with self._lock:
                key = self._keys.get(kid)
        if key is None:
            raise AuthError(f"Unknown signing key: {kid}")
        return key


# ============================================================================
# EntraAuth — main configuration + validator class
# ============================================================================


@dataclass
class EntraAuth:
    """Entra (Azure AD) JWT validation configuration.

    Construct explicitly:

        auth = EntraAuth(
            tenant_id="11111111-2222-...",
            client_id="abcd1234-...",
            required_scope="mcp.access",
        )

    Or load from environment:

        auth = EntraAuth.from_env()
        # Reads: ENTRA_TENANT_ID, ENTRA_CLIENT_ID, ENTRA_REQUIRED_SCOPE

    For Azure AD B2C, AD FS, or v1.0 endpoints, override `issuer` and
    `jwks_uri` directly:

        auth = EntraAuth(
            tenant_id=...,
            client_id=...,
            issuer="https://login.microsoftonline.com/{tenant_id}/v2.0",
            jwks_uri="https://login.microsoftonline.com/{tenant_id}/discovery/v2.0/keys",
        )
    """

    tenant_id: str
    client_id: str
    additional_audiences: list[str] = field(default_factory=list)
    required_scope: str | None = None
    required_role: str | None = None
    jwks_ttl_seconds: int = 86400  # 24 hours
    clock_skew_seconds: int = 30
    issuer: str | None = None       # auto-derived from tenant_id if not set
    jwks_uri: str | None = None     # auto-derived from tenant_id if not set

    def __post_init__(self) -> None:
        if not self.tenant_id:
            raise ValueError("tenant_id is required")
        if not self.client_id:
            raise ValueError("client_id is required")
        if self.issuer is None:
            self.issuer = (
                f"https://login.microsoftonline.com/{self.tenant_id}/v2.0"
            )
        if self.jwks_uri is None:
            self.jwks_uri = (
                f"https://login.microsoftonline.com/{self.tenant_id}/"
                f"discovery/v2.0/keys"
            )
        self._jwks = _JWKSCache(self.jwks_uri, self.jwks_ttl_seconds)
        # Acceptable audiences: api://{client_id} and the bare client_id, plus
        # any caller-supplied additional audiences.
        self._audiences: set[str] = {
            f"api://{self.client_id}",
            self.client_id,
            *self.additional_audiences,
        }

    @classmethod
    def from_env(
        cls,
        *,
        required_scope: str | None = None,
        required_role: str | None = None,
    ) -> "EntraAuth":
        """Load configuration from environment variables.

        Env vars read:
          ENTRA_TENANT_ID       — required
          ENTRA_CLIENT_ID       — required
          ENTRA_REQUIRED_SCOPE  — optional, overrides the `required_scope` arg
          ENTRA_REQUIRED_ROLE   — optional, overrides the `required_role` arg

        Raises KeyError if required env vars are missing.
        """
        env_scope = os.environ.get("ENTRA_REQUIRED_SCOPE")
        env_role = os.environ.get("ENTRA_REQUIRED_ROLE")
        return cls(
            tenant_id=os.environ["ENTRA_TENANT_ID"],
            client_id=os.environ["ENTRA_CLIENT_ID"],
            required_scope=env_scope or required_scope,
            required_role=env_role or required_role,
        )

    def validate(self, token: str) -> dict:
        """Validate a JWT and return its claims dict.

        Raises AuthError on any validation failure with a descriptive message.
        Successful return guarantees:
          - Signature verified against Entra's JWKS
          - exp / iss / aud claims all present and valid
          - If `required_scope` was set, the `scp` claim contains it
          - If `required_role` was set, the `roles` claim contains it
        """
        try:
            header = jwt.get_unverified_header(token)
        except jwt.DecodeError as exc:
            raise AuthError("Malformed JWT header") from exc

        if header.get("alg") != "RS256":
            raise AuthError(f"Unsupported algorithm: {header.get('alg')}")

        kid = header.get("kid")
        if not kid:
            raise AuthError("Missing kid in JWT header")

        pub_key = self._jwks.get_key(kid)

        try:
            claims = jwt.decode(
                token,
                pub_key,
                algorithms=["RS256"],
                audience=list(self._audiences),
                issuer=self.issuer,
                leeway=self.clock_skew_seconds,
                options={"require": ["exp", "iss", "aud"]},
            )
        except jwt.ExpiredSignatureError as exc:
            raise AuthError("Token expired") from exc
        except jwt.InvalidAudienceError as exc:
            raise AuthError("Invalid audience") from exc
        except jwt.InvalidIssuerError as exc:
            raise AuthError("Invalid issuer") from exc
        except jwt.PyJWTError as exc:
            raise AuthError(f"JWT validation failed: {exc}") from exc

        if self.required_scope:
            scopes = set(str(claims.get("scp", "")).split())
            if self.required_scope not in scopes:
                raise AuthError(
                    f"Missing required scope: {self.required_scope}"
                )

        if self.required_role:
            roles = claims.get("roles", []) or []
            if self.required_role not in roles:
                raise AuthError(
                    f"Missing required role: {self.required_role}"
                )

        return claims


# ============================================================================
# FastMCP integration — TokenVerifier subclass
# ============================================================================


def _import_fastmcp_token_verifier():
    """Import the FastMCP TokenVerifier types lazily.

    Kept as a function call so this module can be imported even when
    FastMCP isn't installed (e.g., when only the middleware is used).
    """
    try:
        from mcp.server.auth.provider import AccessToken, TokenVerifier
    except ImportError as exc:
        raise ImportError(
            "FastMCP integration requires the `mcp` package. "
            "Install with: pip install mcp"
        ) from exc
    return AccessToken, TokenVerifier


class EntraTokenVerifier:
    """FastMCP TokenVerifier that validates tokens via an EntraAuth instance.

    Usage:

        from fastmcp.server import FastMCP
        from mcp.server.auth.settings import AuthSettings
        from fastmcp_entra_auth import EntraAuth, EntraTokenVerifier

        auth = EntraAuth.from_env(required_scope="mcp.access")

        mcp = FastMCP(
            "My Service",
            auth=AuthSettings(
                issuer_url="https://mcp.example.com",
                resource_server_url="https://mcp.example.com/mcp",
            ),
            token_verifier=EntraTokenVerifier(auth),
        )

    On a validated token, returns an AccessToken with:
      - `client_id`: from the `appid` or `azp` claim (caller's app id)
      - `scopes`: from the `scp` claim, space-split
      - `expires_at`: from the `exp` claim
    """

    def __init__(self, auth: EntraAuth) -> None:
        AccessToken, TokenVerifier = _import_fastmcp_token_verifier()
        self._auth = auth
        self._AccessToken = AccessToken
        # Inherit from TokenVerifier at the instance level to keep import lazy
        self.__class__.__bases__ = (TokenVerifier, *self.__class__.__bases__)

    async def verify_token(self, token: str):
        try:
            claims = self._auth.validate(token)
            scp = set(str(claims.get("scp", "")).split())
            return self._AccessToken(
                token=token,
                client_id=claims.get("appid", claims.get("azp", "unknown")),
                scopes=list(scp),
                expires_at=claims.get("exp", int(time.time()) + 3600),
            )
        except AuthError as exc:
            log.warning("Token rejected: %s", exc)
            return None


# ============================================================================
# Starlette middleware factory (for non-FastMCP servers)
# ============================================================================


def make_auth_middleware(
    auth: EntraAuth,
    *,
    skip_paths: tuple[str, ...] = ("/health",),
):
    """Create a Starlette middleware class that enforces Entra auth.

    Usage with FastAPI / Starlette:

        from starlette.applications import Starlette
        from fastmcp_entra_auth import EntraAuth, make_auth_middleware

        auth = EntraAuth.from_env(required_scope="api.access")
        app = Starlette(middleware=[
            Middleware(make_auth_middleware(auth)),
        ])

    `skip_paths` lets specific paths (like `/health`) bypass auth.
    On a validated request, sets:
      - `request.state.claims` — full claims dict
      - `request.state.sub`    — subject claim
      - `request.state.roles`  — roles list
    """
    try:
        from starlette.middleware.base import BaseHTTPMiddleware
        from starlette.requests import Request
        from starlette.responses import JSONResponse
    except ImportError as exc:
        raise ImportError(
            "make_auth_middleware requires `starlette`. "
            "Install with: pip install starlette"
        ) from exc

    class _AuthMiddleware(BaseHTTPMiddleware):
        async def dispatch(self, request, call_next):
            if request.url.path in skip_paths:
                return await call_next(request)

            auth_header = request.headers.get("Authorization", "")
            if not auth_header.startswith("Bearer "):
                return JSONResponse(
                    {"error": "Missing Bearer token"}, status_code=401
                )

            token = auth_header.removeprefix("Bearer ").strip()
            try:
                claims = auth.validate(token)
            except AuthError as exc:
                log.warning("Auth rejected: %s", exc)
                return JSONResponse({"error": str(exc)}, status_code=401)

            request.state.claims = claims
            request.state.sub = claims.get("sub")
            request.state.roles = claims.get("roles", [])
            return await call_next(request)

    return _AuthMiddleware


__all__ = [
    "AuthError",
    "EntraAuth",
    "EntraTokenVerifier",
    "make_auth_middleware",
    "__version__",
]
