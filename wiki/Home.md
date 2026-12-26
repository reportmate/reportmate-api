# reportmate-api

`reportmate-api` is the server side of ReportMate: a FastAPI application that
accepts telemetry from the macOS and Windows agents, stores each collection
module as JSONB in PostgreSQL, and serves it back over a versioned REST API.
It is the only component that talks to the database.

Everything ships as one container image. The same image runs on a laptop, on
Azure Container Apps, or on ECS — the only required configuration is a
database URL and a credential.

## Where it sits

```
macOS agent ──┐
              ├── POST /api/v1/events ──> reportmate-api ──> PostgreSQL
Windows agent ┘                               ▲
                                              │
                          dashboard, CLI, MCP server (GET /api/v1/...)
```

Agents post a full collection payload on each check-in. The API upserts the
device row, writes one JSONB row per module, records events, and accumulates
application usage. Readers — the dashboard, the CLI, anything else holding a
credential — query the same surface.

## Contents

| Page | What it covers |
|---|---|
| [[Getting-Started]] | Run the API against a local Postgres and make a first authenticated call |
| [[Architecture]] | Process layout, middleware stack, routers, caching, connection pool |
| [[API-Reference]] | Every route, its parameters, and its response shape |
| [[Configuration]] | Every environment variable, its default, and what it does |
| [[Data-Model]] | Tables, columns, indexes, and which component owns each one |
| [[Ingest-Pipeline]] | How a device payload becomes rows, and every way it can be rejected |
| [[Deployment]] | Container image, migrations on startup, probes, scaling notes |
| [[Development]] | Clone, run the tests, add a migration, regenerate the OpenAPI spec |
| [[Troubleshooting]] | Failure modes with their actual error text |
| [[Security]] | Credentials, scopes, OIDC, rate limiting, error masking |

## The rest of ReportMate

| Repo | What it is | Wiki |
|---|---|---|
| [reportmate-app-web](https://github.com/reportmate/reportmate-app-web) | Next.js dashboard | [wiki](https://github.com/reportmate/reportmate-app-web/wiki) |
| [reportmate-app-swift](https://github.com/reportmate/reportmate-app-swift) | Native macOS dashboard (SwiftUI) | [wiki](https://github.com/reportmate/reportmate-app-swift/wiki) |
| [reportmate-app-csharp](https://github.com/reportmate/reportmate-app-csharp) | Native Windows dashboard | [wiki](https://github.com/reportmate/reportmate-app-csharp/wiki) |
| [reportmate-client-win](https://github.com/reportmate/reportmate-client-win) | Windows agent (C# / .NET), `managedreportsrunner` | [wiki](https://github.com/reportmate/reportmate-client-win/wiki) |
| [reportmate-client-mac](https://github.com/reportmate/reportmate-client-mac) | macOS agent | [wiki](https://github.com/reportmate/reportmate-client-mac/wiki) |
| [reportmate-cli](https://github.com/reportmate/reportmate-cli) | Admin CLI, `reportmateutil` | [wiki](https://github.com/reportmate/reportmate-cli/wiki) |
| [reportmate-mcp](https://github.com/reportmate/reportmate-mcp) | MCP server exposing the fleet to AI agents | [wiki](https://github.com/reportmate/reportmate-mcp/wiki) |
| [terraform-azurerm-reportmate](https://github.com/reportmate/terraform-azurerm-reportmate) | Azure deployment module | [wiki](https://github.com/reportmate/terraform-azurerm-reportmate/wiki) |
| [terraform-aws-reportmate](https://github.com/reportmate/terraform-aws-reportmate) | AWS deployment module | [wiki](https://github.com/reportmate/terraform-aws-reportmate/wiki) |
| [selfhosted-docker-reportmate](https://github.com/reportmate/selfhosted-docker-reportmate) | Docker Compose stack + Packer appliance | [wiki](https://github.com/reportmate/selfhosted-docker-reportmate/wiki) |
| [reportmate-website](https://github.com/reportmate/reportmate-website) | Marketing site, reportmate.app | [wiki](https://github.com/reportmate/reportmate-website/wiki) |
