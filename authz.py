"""Authorization rules that sit on top of authentication.

``dependencies.verify_authentication`` says who is calling and with which
scopes, and enforces the scope each request needs (writes other than ingest
need ``admin``). This module holds the rest, so that routers call one place:

  * ``require_admin_principal`` -- control-plane routes
  * ``actor_for`` -- who to name as the author of a change
  * ``audit_admin_writes`` -- records every admin write
"""

from typing import Optional

from fastapi import Depends, HTTPException, Request
from starlette.concurrency import run_in_threadpool

import dependencies
from dependencies import logger, verify_authentication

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


def _clean(value: Optional[str], limit: int = 255) -> Optional[str]:
    """Strip CR/LF (log injection), trim and bound a value before storing it."""
    if not value:
        return None
    return value.replace("\r", "").replace("\n", "").strip()[:limit] or None


def actor_for(auth: dict, claimed: Optional[str] = None) -> Optional[str]:
    """Who is making a change.

    A token or API key names its own holder, and ``claimed`` is ignored. The
    proxy and local development have no identity of their own, so there
    ``claimed`` (the proxy's ``X-Updated-By``) is all there is.
    """
    method = auth.get("method")
    if method == "oidc":
        return _clean(auth.get("username") or auth.get("principal"))
    if method == "api_key":
        return _clean(auth.get("client_id"))
    return _clean(claimed)


def _write_audit_row(row: tuple) -> None:
    """Best effort: a failed audit write is logged and never fails the request."""
    try:
        conn = dependencies.get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO admin_audit (actor, actor_id, auth_method, method, path, "
            "query, status_code) VALUES (%s, %s, %s, %s, %s, %s, %s)",
            row,
        )
        conn.commit()
        conn.close()
    except Exception as e:
        logger.error(f"[AUDIT] could not store the record {row}: {e}")


async def audit_admin_writes(request: Request, call_next):
    """Record who made each admin write and how it ended, refusals included.

    Applies to every authenticated request that needs the admin scope and is not
    a read, so a new admin route is covered without further code. Device
    reporting needs only the ingest scope and is not recorded.
    """
    status_code = 500
    try:
        response = await call_next(request)
        status_code = response.status_code
        return response
    finally:
        auth = getattr(request.state, "principal", None)
        method, path = request.method, request.scope["path"]
        if (
            auth
            and method in ("POST", "PUT", "PATCH", "DELETE")
            and dependencies._required_scope(method, path) == "admin"
        ):
            actor = actor_for(auth, request.headers.get("X-Updated-By"))
            row = (
                actor or auth.get("method"),
                _clean(auth.get("principal") or auth.get("key_id")),
                auth.get("method"),
                method,
                _clean(path, 500),
                _clean(request.url.query, 500),
                status_code,
            )
            logger.info(
                "[AUDIT] %s (%s) %s %s -> %s", row[0], row[2], method, row[4], status_code
            )
            await run_in_threadpool(_write_audit_row, row)
