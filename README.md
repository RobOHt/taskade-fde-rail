# Taskade FDE Rail

**Live interactive workbench:** [https://roboht.github.io/taskade-fde-rail/](https://roboht.github.io/taskade-fde-rail/)

A forward-deployed engineering (FDE) verification workbench, live bug reproducer, upstream patch suite, WSGI JSON API, read-only stdio MCP server, and 60-case TypeScript/Python SHA-256 parity harness built directly from hands-on testing of [Taskade](https://www.taskade.com/) (Taskade Genesis, App Factory, REST API v1, Action API v2, and Hosted MCP Server at `https://www.taskade.com/mcp`) and source audits of 7 official `github.com/taskade` repositories (`app-kit-template`, `mcp`, `cli`, `skills`, `temporal-parser`, `integrations`, and `docs`).

![Taskade FDE Rail — App Kit Round-Trip Reproducer](docs/uat/01-app-kit-roundtrip.png)

## What It Does

1. **App Kit Round-Trip & `SpaceBundleData` Compiler (`taskade/app-kit-template@503e574` Issue #9)**
   - Reproduces open issue `taskade/app-kit-template#9` side-by-side (`HEAD 503e574` vs `Patched`) on multi-item Workspace DNA bundles (`projects`, `templates`, `agents`, `agent-teams`, `automations`, Format 1.1 `apps/<id>/`, and `media`).
   - Demonstrates `HEAD` double-prefixing IDs (`AGsales` → `agent-AGsales`) while breaking downstream references, silently dropping `space-bundle-template-item` / `space-bundle-agent-team-item` / Format 1.1 apps, stripping `dependsOn` and `preferences`, merging 7 starter demo files into customer workspaces, inverting lexicographic ranks past `a9` (`"a10" < "a2"`), and `validate.ts` falsely reporting pass.
   - Patched compiler preserves exact IDs, validates Kahn's topological `dependsOn` DAG and cycle absence, enforces 60-char single-line agent-team roles, flags HTTP 400 media-in-JSON uploads and HTTP 402 plan limits (`Free / Starter / Pro / Business`), and catches real free-mail PII leaked into sample rows.

2. **Genesis Pre-Flight: GDF Static Analyzer + `taskade-check-app` / `taskade-secure-app` / `taskade-publish-app` Gate**
   - Automates Taskade's **Genesis Debugging Framework (GDF)** across app source files and Workspace Project schemas to catch all four chronic failure classes before client launch: *Import Graph* (`<Loader2 />` missing import), *Router Registry Drift*, *UI-to-API Schema Drift* (including cross-project sample entity desyncs observed live on `invoice-flow-studio-6752.taskade.app`: `Active Clients: 3` vs 8 distinct clients invoiced), and *Namespace Collisions* (`Zap`).
   - Evaluates the full `taskade-secure-app`, `taskade-check-app`, and `taskade-publish-app` launch checklist: `signupMode` (`open` vs `invite`), cross-app `openSignupApps` space-level account bleed, Private Entries owner fields + two-account verification, `<RequireRole role="admin">`, public-list automation approval gates, first-screen manual `createNode` actions (for 0-credit Free workspaces), and `.tsk` backup readiness.

3. **OpenAPI v1/v2, Hosted MCP & `@taskade/mcp-openapi-codegen` X-Ray (`taskade/mcp@07eb164` Issue #186)**
   - Reproduces `taskade/mcp#186` items and a newly discovered sub-schema `$ref` pruning bug in `packages/server/scripts/gen-taskade-mcp-tools-v2.ts` (`/#/components/schemas/(.+)$/` capturing `"Project/properties/icon"` instead of `"Project"` on live v2 `/getProject` and `/listProjects`).
   - Audits `nullable: true` + `allOf` (found in **25** live v1 schemas and **7** live v2 schemas), self-referential schema stack overflows, literal `"$ref"` keys inside `example`/`examples`/`default`, unvalidated `exportName` interpolation, and `HEAD` method parity.
   - Includes a live **REST v1 (64 ops) / Action v2 (67 ops) / Hosted MCP (73 tools) Surface Router & Quota Planner**, incorporating live `2026-12-22` probe findings (`LIVE-01`: shared 40 req/60s per-IP rate-limit bucket across v1, v2, and 401 responses; `LIVE-02`: `/setField` live in v2 but missing from `taskade/mcp@07eb164`'s bundled `taskade-public.v2.json`).

4. **Signed Webhook (`X-Taskade-Signature-V2`) Verifier & ISO-8601 Temporal Duration Lab (`temporal-parser#23`)**
   - Implements Taskade's exact `sha256=HMAC-SHA256(secret, "${timestamp}.${rawBody}")` verifier (`MAX_SIGNATURE_AGE_SECONDS = 300`), reproduces the empty-secret acceptance gap in `n8n-nodes-taskade`'s `TaskadeTrigger.node.ts`, enforces `https://` / loopback `baseUrl` and `redirect: 'manual'` credential protection for `mastra-taskade` and `langchain-taskade`, and computes `DELETE /api/v2/webhooks/{encodeURIComponent(targetUrl)}`.
   - Reproduces `taskade/temporal-parser#23` side-by-side (`HEAD` silently truncating `PT0.5H` → `PT0H` / `0s` and `PT1.5M` → `PT1M` vs `Patched` exact integer decomposition `PT0H30M` / `1800s`, `PT1M30S` / `90s`, and explicit rejection of fractional date units like `P1.5D`).

5. **4 `git apply --check`-Verified Upstream Patches & 60-Case TS/Python SHA-256 Parity Harness**
   - All 4 unified diffs live in `patches/` and passed `git apply --check` (exit 0) against fresh upstream HEAD checkouts:
     - `patches/01-app-kit-template-503e574.patch` (`taskade/app-kit-template@503e574`, Issue #9)
     - `patches/02-taskade-mcp-07eb164.patch` (`taskade/mcp@07eb164`, Issue #186 + `gen-taskade-mcp-tools-v2.ts` sub-schema `$ref` fix)
     - `patches/03-temporal-parser-c2d4075.patch` (`taskade/temporal-parser@c2d4075`, Issue #23)
     - `patches/04-taskade-integrations-be3d6c9.patch` (`taskade/integrations@be3d6c9`, `n8n` / `mastra-taskade` / `langchain-taskade` hardening)
   - Zero-dependency TypeScript (`src/engine/taskadeFdeEngine.ts`) and Python (`python/taskade_fde_engine.py`) engines produce **byte-for-byte identical canonical JSON and SHA-256 digest** across all 60 cases in `evals/cases.json`:
     `b3221b7963f6c8c05e755429a134e4b0bf2dfd32303cafd4592a13b482d8ce38`.

## Additional Workbench Screenshots (Live GitHub Pages UAT)

| Genesis Pre-Flight (GDF + Security Gate) | OpenAPI v1/v2 & Hosted MCP X-Ray |
| --- | --- |
| ![Genesis Pre-Flight](docs/uat/02-genesis-preflight.png) | ![OpenAPI & MCP X-Ray](docs/uat/03-openapi-mcp-xray.png) |

| Signed Webhooks & Temporal Parser Lab | 4 Verified Patches & 60-Case Parity Evals |
| --- | --- |
| ![Webhooks & Temporal](docs/uat/04-webhooks-temporal.png) | ![Patches & 60 Evals](docs/uat/05-patches-evals.png) |

## Running Locally & Verification

```bash
# Install dependencies & run TypeScript 60-case SHA-256 parity + unit suite (65 tests)
npm ci
npm test

# Type-check and build production bundle
npm run build

# Run Python 60-case SHA-256 parity + WSGI HTTP API + stdio MCP server suite (72 tests)
python -m pytest python/test_parity.py -v

# Start local stdlib WSGI JSON API server (default http://127.0.0.1:8787)
python python/server.py

# Run read-only stdio JSON-RPC 2.0 MCP server (7 Taskade FDE verification tools)
python python/mcp_server.py
```

### How It Was Tested

1. **Cross-Language Parity & Protocol Tests:** `npm test` (65 Vitest checks) and `python -m pytest python/test_parity.py -v` (72 Pytest checks) verify all 60 deterministic cases, exact cross-runtime SHA-256 parity (`b3221b7963f6c8c05e755429a134e4b0bf2dfd32303cafd4592a13b482d8ce38`), every WSGI HTTP endpoint + CORS/error paths, and end-to-end subprocess JSON-RPC 2.0 execution of all 7 read-only MCP tools (`protocolVersion: "2025-06-18"`).
2. **Upstream Patch Verification:** Every `.patch` file under `patches/` passed `git apply --check` (exit 0) against fresh upstream HEAD checkouts (`app-kit-template@503e574`, `mcp@07eb164`, `temporal-parser@c2d4075`, and `integrations@be3d6c9`).
3. **Live Browser UAT:** Every tab, preset, interactive toggle, diff viewer, and live browser-computed SHA-256 parity badge was driven end-to-end on the deployed GitHub Pages URL (`https://roboht.github.io/taskade-fde-rail/`), with screenshots archived under `docs/uat/`.
