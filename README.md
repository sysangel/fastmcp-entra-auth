# fastmcp-entra-auth

Microsoft Entra (Azure AD) JWT validation for [FastMCP](https://github.com/modelcontextprotocol/python-sdk) servers. RS256 signature verification, JWKS caching with automatic key rotation, scope-based and role-based authorization. ~200 lines.

Built for the common case: you want to put OAuth in front of an MCP server, you're on Microsoft's identity stack, and you don't want to reinvent JWT validation from scratch.

---

## Install

```bash
pip install fastmcp-entra-auth
# or, with the FastMCP integration extras:
pip install fastmcp-entra-auth[fastmcp]
```

Python 3.10+.

---

## FastMCP quick start

```python
from mcp.server.auth.settings import AuthSettings
from mcp.server.fastmcp import FastMCP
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

if __name__ == "__main__":
    mcp.run(transport="streamable-http")
```

Set these environment variables before running:

```bash
export ENTRA_TENANT_ID=11111111-2222-...    # your Entra tenant guid
export ENTRA_CLIENT_ID=abcd1234-...         # your app registration's client id
export ENTRA_REQUIRED_SCOPE=mcp.access      # optional — required scope
```

That's the whole integration. Every incoming MCP request is now validated against Entra. Invalid tokens get rejected before any tool runs.

---

## What it does

For each incoming token:

1. **Parse the JWT header** and verify it's RS256 with a `kid` claim
2. **Look up the signing key** from Entra's JWKS endpoint (cached with automatic rotation handling)
3. **Verify the signature**, expiration, audience, and issuer
4. **Optionally enforce a scope** (from the `scp` claim) or role (from the `roles` claim)
5. **Return the claims dict** for downstream use, or raise `AuthError`

On success, FastMCP populates `AccessToken` with the caller's app ID and scopes — available to your tools via the FastMCP context.

---

## Explicit configuration

If env vars aren't your style:

```python
from fastmcp_entra_auth import EntraAuth

auth = EntraAuth(
    tenant_id="11111111-2222-...",
    client_id="abcd1234-...",
    required_scope="mcp.access",        # optional
    required_role=None,                 # alternative authorization check
    additional_audiences=[              # accept extra audiences
        "api://legacy-app-id",
    ],
    jwks_ttl_seconds=86400,             # JWKS cache TTL — default 24h
    clock_skew_seconds=30,              # leeway on exp validation
)

# Use it directly to validate any token:
claims = auth.validate(some_jwt_string)
print(claims["sub"], claims.get("scp"))
```

For **Azure AD B2C**, **AD FS**, or **v1.0 endpoints**, override `issuer` and `jwks_uri`:

```python
auth = EntraAuth(
    tenant_id="...",
    client_id="...",
    issuer="https://sts.windows.net/{tenant}/",
    jwks_uri="https://login.microsoftonline.com/{tenant}/discovery/keys",
)
```

---

## Use with Starlette / FastAPI (no FastMCP)

If you're not using FastMCP but want the same validation for a Starlette or FastAPI service:

```python
from starlette.applications import Starlette
from starlette.middleware import Middleware
from fastmcp_entra_auth import EntraAuth, make_auth_middleware

auth = EntraAuth.from_env(required_scope="api.access")

app = Starlette(middleware=[
    Middleware(make_auth_middleware(auth, skip_paths=("/health",))),
])
```

On validated requests, the middleware populates:

- `request.state.claims` — full claims dict
- `request.state.sub` — subject claim
- `request.state.roles` — roles list

`skip_paths` is `("/health",)` by default — health-check endpoints bypass auth.

---

## Key rotation handling

Microsoft rotates Entra signing keys periodically. The JWKS cache handles rotation automatically:

- Keys are cached for `jwks_ttl_seconds` (default 24h)
- If an incoming token references a `kid` we don't have cached, we force-refresh the JWKS once and retry
- Only if the kid is still unknown after refresh do we reject the token

You don't need a separate refresh schedule or background job.

---

## Authorization patterns

**Scope-based** (typical OAuth resource server pattern):

```python
auth = EntraAuth.from_env(required_scope="mcp.access")
```

The `scp` claim is space-split and checked for membership.

**Role-based** (typical app role / AD group pattern):

```python
auth = EntraAuth.from_env(required_role="MCP.Admin")
```

The `roles` claim (a JSON array) is checked for membership.

**Both at once** are supported — set both `required_scope` and `required_role`. Both must pass.

**Neither** (just authentication, no authorization layer):

```python
auth = EntraAuth.from_env()
# Any valid Entra token for your tenant + app passes
```

For fine-grained authorization beyond simple scope/role checks, do the authorization inside your tool functions using the claims dict.

---

## Error handling

All validation failures raise `AuthError` with a descriptive message:

```python
from fastmcp_entra_auth import AuthError

try:
    claims = auth.validate(token)
except AuthError as exc:
    # Treat as HTTP 401
    print(f"Auth failed: {exc}")
```

Possible failure modes:

- Malformed JWT header
- Unsupported algorithm (only RS256 is accepted)
- Missing `kid` claim
- Unknown signing key (after JWKS refresh)
- Expired token
- Invalid audience
- Invalid issuer
- Missing required scope or role

The `EntraTokenVerifier` (FastMCP integration) catches `AuthError` and returns `None`, which FastMCP treats as authentication failure. No need to catch it yourself when using the verifier.

---

## What it doesn't do

Honest about scope:

- **No token issuance.** This is a resource-server validator, not an authorization server. Get tokens via your normal Entra OAuth flow.
- **No refresh-token grant.** Same reason. If you need refresh tokens, that's the job of an OAuth proxy in front of this library.
- **No HS256 / EC support.** RS256 only — that's what Entra uses.
- **No mTLS, no API keys, no Basic auth.** This library is one thing.

---

## Production deployment notes

A few things worth knowing if you're running this in production:

1. **The JWKS endpoint is HTTPS-only and rate-limited by Microsoft.** With the default 24h TTL, you'll make at most one request per day per process. Don't lower the TTL aggressively.

2. **The cache is per-process.** Multiple workers each maintain their own cache. This is usually fine since the cache is tiny (a few keys), but if you have many workers and care about Microsoft's rate limits, consider sharing a cache via Redis or similar.

3. **Clock skew matters.** The default `clock_skew_seconds=30` covers most cases. If your servers' clocks drift more than that, fix the clocks before raising the leeway.

4. **The `appid` vs `azp` claim.** v1.0 Entra tokens use `appid` for the caller's app id; v2.0 tokens use `azp`. The integration handles both transparently.

---

## License

MIT. See [LICENSE](LICENSE).

---

## Background

This library was extracted from a production MCP server stack. The original implementation runs in front of MCP services that talk to ConnectWise PSA, IT Glue, and Datto RMM — auth is the boring-but-critical layer that needs to just work.

If you're building something MCP-shaped on Azure, the auth concern is identical: validate Entra-issued tokens, enforce a scope, integrate cleanly with FastMCP. This library is what falls out when you do that work and decide to make the result reusable.
