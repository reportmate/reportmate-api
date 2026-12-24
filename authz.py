"""Authorization rules that sit on top of authentication.

``dependencies.verify_authentication`` says who is calling and with which
scopes, and enforces the scope each request needs (writes other than ingest
need ``admin``). This module holds the rest, so that routers call one place.
"""

from fastapi import Depends, HTTPException

from dependencies import verify_authentication

# The dashboard proxy, which checks the admin role itself, and local development.
_TRUSTED_METHODS = frozenset({"internal_secret", "auth_disabled"})

# Credentials that name their holder and carry only the scopes granted to it.
_SCOPED_METHODS = frozenset({"oidc", "api_key"})


def require_admin_principal(auth: dict = Depends(verify_authentication)) -> dict:
    """Allow an admin sign-in token, an admin API key or the dashboard proxy.

    For control-plane routes. The client passphrase and the platform principal
    header are refused whatever their scopes.
    """
    method = (auth or {}).get("method")
    if method in _TRUSTED_METHODS:
        return auth
    if method in _SCOPED_METHODS and "admin" in auth.get("scopes", []):
        return auth
    raise HTTPException(
        status_code=403,
        detail="This endpoint requires an admin sign-in or an admin API key",
    )
