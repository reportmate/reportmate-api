# API Production Readiness

Status of the FastAPI tier against production hardening, and what remains.

## Done

- **Schema migrations are versioned.** Alembic owns the schema: migrations live in `alembic/versions` (`0001_baseline.py` onward) and are recorded in the `alembic_version` table. `run_migrations()` in `migrations.py` upgrades to head from the application lifespan in `main.py` before the app serves traffic, replacing the old ad-hoc startup DDL and the hand-maintained migration runner. The `app_settings` table is created idempotently by `0001_baseline.py`, so no manual step is required for it to exist on a running container. When an upgrade fails, the API still starts and `/api/v1/health` answers `degraded` with `migrations: failed`.
- **Connection pooling.** `dependencies.py` builds a bounded DBUtils `PooledDB` over pg8000 (`DB_POOL_MIN`, default 2; `DB_POOL_MAX`, default 40, sized to the request threadpool). Connections are returned with a rollback (`reset=True`), and dropped sockets, including a bare `OSError` from a NAT idle drop, are reconnected on borrow through the `failures` list rather than a `SELECT 1` ping, which pg8000 does not support. TCP keepalive holds idle sockets open. `tests/test_db_pool.py` covers it.
- **Disable-auth is guarded.** When `DISABLE_AUTH` is set, the API logs a prominent security warning at startup, and `assert_auth_enabled_for_prod` refuses to start when `APP_ENV` names a production or staging environment or real auth secrets are configured. It must never be set in production.
- **Rate limiting, in-memory caching, parameterized SQL, CORS, request validation** are in place. Queries live as `.sql` files under `sql/`.
- **Live updates use polling.** The dashboard polls for events. The Web PubSub infrastructure has been removed; `/negotiate` remains and only works where `EVENTS_CONNECTION` is set.

## Remaining

### The internal secret still has full access

`verify_authentication` in `dependencies.py` resolves every request to a principal with a list of scopes. Per-client API keys (`X-API-Key`, managed under `/admin` in `routers/api_keys.py`) and OIDC bearer tokens (`oidc_auth.py`, inert until `ENABLE_OIDC_AUTH` and its issuers and audience are configured) are scope-limited. The client passphrase reads and sends, plus the scheduled-job requests listed in `PASSPHRASE_JOB_REQUESTS`. `X-Internal-Secret` still receives every scope, so anything holding it is fully authorized.

Writing org settings with `PUT /api/v1/settings` accepts only the internal secret (`require_internal_secret` in `routers/settings.py`); the admin-role check itself is enforced **upstream** in the Next.js proxy. Treat this as a known v1 constraint. Moving callers onto scoped API keys or OIDC, then narrowing the legacy credentials, closes it.
