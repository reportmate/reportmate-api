# reportmate-api

The server side of [ReportMate](https://reportmate.app). Mac and Windows agents post fleet telemetry to this. The dashboard reads from it. You host the whole stack — no SaaS vendor sitting in the middle of your fleet's data, no per-device fees.

If you're trying to see your whole fleet across both platforms without paying Jamf + Intune + Kandji to do it for you, this is the thing.

## What it does

Agents on each device collect their state (hardware specs, installed apps, network config, security posture, MDM enrollment, etc.) and POST it here every check-in. The API writes each module's payload to its own Postgres JSONB column so schemas can evolve without forcing client updates. The Next.js dashboard reads back through the same REST surface.

Same image runs on Azure Container Apps, AWS ECS, or your laptop:

```
docker run --rm -p 8000:8000 \
  -e DATABASE_URL=postgresql://reportmate:password@host.docker.internal:5432/reportmate \
  -e REPORTMATE_PASSPHRASE=changeme \
  ghcr.io/reportmate/reportmate-api:latest
```

OpenAPI is at `http://localhost:8000/docs`.

## How the pieces fit

```
clients (macOS, Windows)  ──submit──>  reportmate-api  ──reads/writes──>  PostgreSQL
                                            ▲
                                            │
                                         dashboard (apps/www, Next.js)
```

Module payloads are stored verbatim as JSONB, one column per module. The client decides what to send; the server doesn't try to be smart about it. That means you can change what a client collects without writing a migration.

## Authentication

Every request is authorized against one of these credentials, then gated by a least-privilege scope (`read` for GETs, `ingest` for telemetry POSTs, `admin` for mutations and admin endpoints):

- **`X-Client-Passphrase`** — the shared fleet passphrase the device agents send. It reads and sends reports. It cannot delete devices, manage API keys or change settings, except for the scheduled-job requests listed in `PASSPHRASE_JOB_REQUESTS`.
- **`X-Internal-Secret`** — the dashboard's own credential (`API_INTERNAL_SECRET`). Full access; use it to make the first API key. Keep it on the server. It can be turned off, see below.
- **`X-API-Key`** — per-client keys (`rm_<id>_<secret>`), scope-limited and audited. Mint these for individual integrations and retire the shared passphrase over time.

For aggregate exports, grant a key only `usage_aggregate` and call
`GET /api/v1/applications/usage/aggregate?day=YYYY-MM-DD`. The response covers one completed
reported day and groups by room, area and platform from current inventory. Rows with an application
contain active seconds, launches and active-device counts. Rows with a null application contain the
number of eligible devices and the number reporting any application history that day. A zero active
count means zero for the observed rows. Missing observation coverage makes usage unknown.
- **`Authorization: Bearer <jwt>`** — a federated OIDC token, described below.

### OIDC bearer tokens (SSO)

The API can accept short-lived JWTs issued by any OpenID Connect provider — Microsoft Entra, Okta, Auth0, Keycloak, Google — so an operator's own SSO session becomes their API credential, scoped to the roles their IdP grants them. The API stores no secret for this path: identity is proven by the provider's signature, so there is nothing to rotate and nothing to leak.

It is inert until you configure it. Enable it by pointing the API at one or more trusted issuers and the audience your tokens are minted for:

```
ENABLE_OIDC_AUTH=true
OIDC_ISSUERS=https://login.microsoftonline.com/<tenant-id>/v2.0
OIDC_AUDIENCE=api://reportmate
```

`OIDC_ISSUERS` and `OIDC_AUDIENCE` are comma-separated, so multiple providers or audiences can be trusted at once. Signing keys are discovered from each issuer's `/.well-known/openid-configuration`; set `OIDC_JWKS_URI` to pin a JWKS endpoint for providers without a discovery document.

The token's IdP roles or scopes are mapped to ReportMate scopes. By default the app roles `ReportMate.Read`, `ReportMate.Ingest`, and `ReportMate.Admin` (and the bare names `read` / `ingest` / `admin`) are recognized; override the mapping — for example to grant scopes by group id — with `OIDC_ROLE_SCOPE_MAP` (JSON). A valid token that maps to no scope is rejected.

With that configured, a caller in the tenant gets a token the way they get one for any other resource and sends it as a bearer — the Entra example mirrors the Azure CLI exactly:

```
az account get-access-token --resource api://reportmate --query accessToken -o tsv
```

Only asymmetric signatures (`RS*`/`ES*`) are accepted; `none` and `HS*` are refused to prevent algorithm-confusion attacks. Full env reference: `ENABLE_OIDC_AUTH`, `OIDC_ISSUERS`, `OIDC_AUDIENCE`, `OIDC_JWKS_URI`, `OIDC_ALGORITHMS`, `OIDC_ROLE_SCOPE_MAP`, `OIDC_DEFAULT_SCOPES`, `OIDC_LEEWAY`.

### Admin rights and who made a change

Every write except device reporting needs the `admin` scope, checked by the API itself. A request that carries a verifiable bearer token is judged on that token, even if the internal secret or a platform principal header is sent with it. Each admin write, refused ones included, adds a row to the `admin_audit` table naming the person or key; with the internal secret, the name is whatever the dashboard sends in `X-Updated-By`.

### Retiring the internal secret

The secret stays accepted by default. To replace it:

1. Configure OIDC above with the audience of the access token your dashboard requests. In Entra, expose a scope such as `access_as_user` on the dashboard's app registration with `requestedAccessTokenVersion` set to 2 (the token's audience is then the client ID, and its issuer the v2.0 one above), define an app role with the value `admin` and assign it to your administrators. Set `OIDC_DEFAULT_SCOPES=read` so signed-in people without a role can still read, and require assignment on the enterprise application if not everyone in the tenant should.
2. On the dashboard, set `AZURE_AD_API_SCOPE` to that scope, sign in again, and check that a change made as an administrator shows your name in `admin_audit`.
3. Create a key with only the `read` scope (`POST /api/v1/admin/api-keys`) and give it to the dashboard as `REPORTMATE_API_KEY`. Requests with a key count against the per-address rate limit, which the secret did not; raise `RATE_LIMIT_IP_PER_MINUTE` if a busy dashboard reaches it.
4. Move any scheduled job that uses the secret to its own API key, then set `ALLOW_INTERNAL_SECRET=false` on the API.

To go back, set `ALLOW_INTERNAL_SECRET=true` (or remove it) and remove `AZURE_AD_API_SCOPE` from the dashboard.

## Signed reports

Optional and off by default: each device signs its reports with its own key, so the shared passphrase alone no longer says which device is reporting. See [Signed reports](wiki/Device-Credentials.md) for the stages, settings and admin calls.

Limits:

- With `DEVICE_SERVER_NAMES` unset, a signed report can be passed on to another server.
- A trust entry without a tenant requirement accepts any tenant of a shared CA.
- Only reports are signed; other writes the passphrase allows are not.
- Nothing is protected under `off` or `record`.

## Dashboard insights

The dashboard's insight cards come from small cached endpoints, one per card, so a client can request them all at once and draw each card as soon as it arrives. Each card answers one question with a few counts and short top-N lists, so no client downloads a bulk report to draw one. The cards are `installHealth`, `managementToolLogs`, `checkinGaps`, `rebootDebt`, `protectionGaps`, `storage`, `updateDebt`, `softwareRisk`, `expiringCertificates`, `directoryServices`, `userAccounts`, `connectivityProblems` and `appUsage`. The old names `managementToolErrors` (for `managementToolLogs`) and `osCurrency` (for `updateDebt`) still answer for one release. Update Debt is OS Currency plus the devices with pending and deferred updates; Reboot Debt counts uptime only. Request one card for one platform:

```
curl -H "X-API-Key: $REPORTMATE_KEY" "http://localhost:8000/api/v1/dashboard/insights/storage?platform=macOS"
```

`platform` is `all` (the default), `macOS` or `Windows`, and `includeArchived=true` counts archived devices too. The response is `{card, platform, includeArchived, generatedAt, data}`. `data` is the card itself, with its own `generatedAt`. A card that fails server-side has `data` set to `{"error": "..."}`, and the other cards are unaffected.

App Usage takes its own filters: comma-separated inventory `usages` and `catalogs`, and `days` (30 by default). It returns the ten most-used apps and the usage and catalog values available to filter by:

```
curl -H "X-API-Key: $REPORTMATE_KEY" "http://localhost:8000/api/v1/dashboard/insights/appUsage?usages=Shared&catalogs=Lab"
```

`GET /api/v1/dashboard/insights` returns every card except App Usage in one document, `{generatedAt, platform, includeArchived, cards}`, built from the same per-card cache.

Every number and list item the apps can click carries a `link` with the report path and the full filter it opens, for example:

```
{"count": 42, "link": {"path": "/hardware", "params": {"storage": "low", "platform": "macOS"}}}
```

Each card is aggregate SQL over the module tables, run under a 20-second statement timeout. A background refresher recomputes every card, App Usage included, for `all`, `macOS` and `Windows` every four minutes. It runs one card at a time with a short pause between cards, so requests are answered from the cache. A cached value lasts five minutes, or one minute for a card that failed. A value past that is still served while a single background refresh replaces it. Only a combination nobody has asked for yet is computed on request, and concurrent requests for it share one computation.

The `X-Insights-Cache` response header says `fresh`, `stale` or `miss`, and `Age` gives the value's age in seconds. Every response carries an ETag, so a client that polls with `If-None-Match` gets a 304 with no body until the card changes.

Management Tools Logs counts the error and warning lines in each management tool's log tails over the last 24 hours. The MDM agent is not one of those tools, so a log root the client tags as the MDM or enrollment agent, or one named after the MDM the device is enrolled in, is left out. Ingest parses the tails once, as they arrive, and stores a small `levelSummary` on each log root: error and warning counts per UTC hour, and the most frequent error messages with the leading timestamp and level, numbers, paths and GUIDs stripped. The card groups messages by tool and message text. The card is SQL over those summaries, so it never reads the tails themselves.

The devices behind a tool's row come from the same summaries. This lists the devices with error lines in the Munki or Cimian log over the last 24 hours, most lines first:

```
curl -H "X-API-Key: $REPORTMATE_KEY" "http://localhost:8000/api/v1/dashboard/insights/managementToolLogs/devices?tool=installs&level=error&hours=24&platform=macOS"
```

`tool` is the log root key from the card's link, `level` is `error` or `warning`, and `hours` is 1 to 168. The response is `{tool, level, hours, platform, generatedAt, devices}`. Each device has `serialNumber`, `deviceName`, `platform`, `count`, `lastAt` (the start of the latest UTC hour with such a line) and a `link` to its log viewer. It is cached like the cards.

User Accounts is built from the Identity report's own rules. Authentication is Modern (Platform SSO registered, or Windows Hello not disabled), Legacy (bound to Active Directory or LDAP) or Standard, each linking to `/identity?auth=<key>`. It lists the five administrator account names on the most devices, each linking to `/identity?admin=<name>`, and counts the devices with more than one local admin (`/identity?admins=extra`).

The fleet Management Tools Logs report reads the same summaries, over 24 hours or 7 days. This lists the tools, the common error messages and the devices behind them, here narrowed to errors in Munki and Cimian over 7 days:

```
curl -H "X-API-Key: $REPORTMATE_KEY" "http://localhost:8000/api/v1/management/logs/fleet?hours=168&tool=installs&level=error"
```

The response is `{hours, platform, filters, generatedAt, tools, messages, devices, devicesTruncated}`. Each tool has its device and line counts, `lastAt` and an hourly `trend`. Each message has a stable `id`, which `message=` takes to list only the devices that logged it. The card's links open this report at `/management/logs`. `GET /api/v1/management/logs/{tool}` still returns one tool's raw lines.

The Directory Services card uses the Identity report's Directory Services classification and names: Cloud Joined, Domain Joined (split into Trusted, Unconfirmed and Broken by domain trust), Standard and Unjoined. The card is `{total, segments, shared, assigned}`. Its segments are `cloud`, `domain` (with `children` `trusted`, `unconfirmed` and `broken`), `standard` and `unjoined`, each with the report's label, and each links to `/identity?directory=<key>`.

These environment variables tune it: `INSIGHTS_CACHE_TTL_SECONDS` (300), `INSIGHTS_ERROR_TTL_SECONDS` (60), `INSIGHTS_REFRESH_INTERVAL_SECONDS` (240), `INSIGHTS_REFRESH_STAGGER_SECONDS` (1), `INSIGHTS_BACKGROUND_REFRESH` (true), `INSIGHTS_WARM_DELAY_SECONDS` (15), `INSIGHTS_STATEMENT_TIMEOUT_SECONDS` (20), `INSIGHTS_CONCURRENCY` (3, capped at a quarter of `DB_POOL_MAX`, which bounds on-demand computations) and `INSIGHTS_CACHE_MAX_ENTRIES` (256).

## Change stream

Off by default. With `EVENT_STREAM_ENABLED=true`, `GET /api/v1/events/stream` is a server-sent events stream that says when a device report has been stored. It needs the same sign-in as the other read routes and carries no data: `hello` on connect, `change` when there is something new, `ping` as a heartbeat. A client fetches what changed from the normal endpoints and should keep polling as a fallback.

Ingest sends a PostgreSQL `NOTIFY` in its own transaction, and each API process holds one extra database connection, outside the pool, to `LISTEN`. A viewer on one worker or container therefore hears about reports stored by another. `LISTEN` needs a direct or session-mode connection; it does not work through a transaction-mode connection pooler.

| Variable | Default | Meaning |
| --- | --- | --- |
| `EVENT_STREAM_ENABLED` | `false` | Turn the stream on |
| `EVENT_STREAM_MAX_CONNECTIONS` | 200 | Open streams per process |
| `EVENT_STREAM_MAX_PER_VIEWER` | 5 | Open streams per person or key, per process |
| `EVENT_STREAM_HEARTBEAT_SECONDS` | 15 | Keeps idle connections from being cut |
| `EVENT_STREAM_MAX_SECONDS` | 600 | A stream ends and the client reconnects |
| `EVENT_STREAM_MIN_INTERVAL_SECONDS` | 10 | Least time between two `change` messages |

## Database TLS

Connections to the database use TLS. The API reads three settings for both its own connections and the schema migrations it applies when it starts:

| Variable | Effect |
| --- | --- |
| `DB_SSL_ROOT_CERT=/path/to/ca.pem` | Checks the server certificate and host name against that CA bundle |
| `DB_SSL_VERIFY=false` | Keeps the connection encrypted without checking the certificate |
| `DB_SSL=false` | Turns TLS off, for a local database without it |

With none of them set, both connections check the certificate and host name against the system trust store and the Amazon RDS global bundle that the image ships. Amazon RDS in the commercial regions and Azure Database for PostgreSQL need no setting; RDS in the GovCloud regions uses a separate bundle, given with `DB_SSL_ROOT_CERT`. Any value of `DB_SSL_VERIFY` other than `false`, `0`, `no` or `disable` leaves the check on. A deployment that sets one of those values stays unverified until it removes it.

A database with a private or self-signed certificate needs `DB_SSL_ROOT_CERT` set to the CA bundle that signed it, mounted into the container. That bundle replaces the default trust, so it must hold every authority the server may chain to. The host in `DATABASE_URL` must be a name the certificate covers; a custom DNS alias for the database fails that check even with `DB_SSL_ROOT_CERT`, so use the name on the certificate or set `DB_SSL_VERIFY=false`.

When the migration connection fails, the API still starts, `/api/v1/health` reports `degraded` with `migrations: failed`, and the log has a `[STARTUP] Migrations failed` line with the reason.

## License

AGPL-3.0. If you self-host this for your own fleet, you're done — use it, change it, run it, that's the whole point.

If you're planning to take this code, run it as a hosted service for other people, and not share your changes back — the AGPL says you have to share. That's the deal. If your legal team can't live with that, [a commercial license](./COMMERCIAL-LICENSE.md) is available; email `hello@reportmate.app`.

The client agents and Terraform modules live in separate repos and are Apache-2.0, so you can embed them in your own tooling without copyleft pulling on the rest of your codebase.

## Trademark

The name "ReportMate" and the logo are not part of the license grant. Fork the code freely, but rename your fork.

## Contributing

PRs are welcome. First-time contributors get pinged by the CLA Assistant bot to sign a one-page CLA — this is what makes the dual-license model legally work. Sign it once and you're set for all future PRs.

Development guide: [wiki](wiki/README.md)

The [wiki](https://github.com/reportmate/reportmate-api/wiki) is published from the [`wiki/`](wiki) folder. Change a page there by pull request; edits made directly on the wiki are overwritten.

## The rest of the project

- [`reportmate-app-web`](https://github.com/reportmate/reportmate-app-web) — Next.js dashboard (AGPL-3.0)
- [`reportmate-client-mac`](https://github.com/reportmate/reportmate-client-mac) — macOS agent (Apache-2.0)
- [`reportmate-client-win`](https://github.com/reportmate/reportmate-client-win) — Windows agent (Apache-2.0)
- [`terraform-azurerm-reportmate`](https://github.com/reportmate/terraform-azurerm-reportmate) — Azure deploy module (Apache-2.0)
- [`terraform-aws-reportmate`](https://github.com/reportmate/terraform-aws-reportmate) — AWS deploy module (Apache-2.0)
- [`reportmate-website`](https://github.com/reportmate/reportmate-website) — Marketing site (Apache-2.0)
