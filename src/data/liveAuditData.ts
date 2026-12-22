import patch01 from '../../patches/01-app-kit-template-503e574.patch?raw';
import patch02 from '../../patches/02-taskade-mcp-07eb164.patch?raw';
import patch03 from '../../patches/03-temporal-parser-c2d4075.patch?raw';
import patch04 from '../../patches/04-taskade-integrations-be3d6c9.patch?raw';
import type {
  ApiSurfacePlanInput,
  BundleRoundtripInput,
  GenesisPreflightInput,
  OpenApiCodegenAuditInput,
  WebhookVerifyInput,
} from '../engine/taskadeFdeEngine.ts';
import { hmacSha256Hex } from '../engine/sha256.ts';

export interface LiveProbeRecord {
  id: string;
  target: string;
  method: string;
  status: number;
  observed: string;
  impact: string;
  verifiedAt: string;
}

export interface UpstreamPatchMeta {
  id: string;
  fileName: string;
  repo: string;
  headSha: string;
  issueRef: string;
  title: string;
  summary: string;
  verification: string;
  diff: string;
}

export const LIVE_AUDIT_DATE = '2026-12-22';

export const LIVE_HTTP_PROBES: LiveProbeRecord[] = [
  {
    id: 'LIVE-01',
    target: 'GET /api/v1/workspaces -> POST /api/v2/listSpaces',
    method: 'GET / POST',
    status: 401,
    observed: 'X-Rate-Limit-Remaining decremented 39 -> 38 -> 37 out of 40 req/60s across v1 and v2, even on 401 UNAUTHORIZED responses.',
    impact: 'Multi-tenant FDE sync services and multi-agent fan-out from one egress IP share a single 40 req/60s ceiling across v1, v2, and failed auth retries.',
    verifiedAt: LIVE_AUDIT_DATE,
  },
  {
    id: 'LIVE-02',
    target: 'https://www.taskade.com/api/documentation/v2/json vs taskade/mcp@07eb164',
    method: 'GET',
    status: 200,
    observed: 'Live v2 OpenAPI 3.0.3 exposes 65 paths / 67 ops (including POST /setField), while taskade/mcp@07eb164 bundled taskade-public.v2.json has 64 paths (missing /setField).',
    impact: 'Local legacy MCP builds lag live Action API v2 custom field mutation operations until taskade-public.v2.json is refreshed.',
    verifiedAt: LIVE_AUDIT_DATE,
  },
  {
    id: 'LIVE-03',
    target: 'api/documentation/v1/json (64 ops) & v2/json (67 ops)',
    method: 'GET',
    status: 200,
    observed: 'Live v1 contains 25 nullable:true + allOf schemas and live v2 contains 7 (including /getAgent, /updateAgent, /listProjects, /getProject, /listMedia).',
    impact: 'Directly triggers taskade/mcp#186 item #6: normalizeAllOf overwrites type:"null" with type:"object", erasing nullability in generated Zod schemas.',
    verifiedAt: LIVE_AUDIT_DATE,
  },
  {
    id: 'LIVE-04',
    target: 'POST https://www.taskade.com/mcp & /.well-known/mcp/tools.json',
    method: 'POST / GET',
    status: 401,
    observed: 'Unauthenticated POST /mcp returns 401 with WWW-Authenticate resource_metadata="https://www.taskade.com/mcp/.well-known/oauth-protected-resource"; /.well-known/mcp/tools.json lists 73 live tools matching hosted-snapshot.json.',
    impact: 'Confirmed taskade/cli@1641254 doctor passes live OAuth 2.0 + PKCE + DCR discovery, while CLI client detection covers 5 clients (not yet Antigravity CLI added in mcp#236).',
    verifiedAt: LIVE_AUDIT_DATE,
  },
  {
    id: 'LIVE-05',
    target: 'https://invoice-flow-studio-6752.taskade.app/ (App Factory v41)',
    method: 'BROWSER',
    status: 200,
    observed: 'Stats tab shows Active Clients: 3 while Top Clients by Amount Invoiced and Invoices list display 8 distinct organizations across $29,350 total ($13,950 paid); Collection Rate 38% is count-based (3/8) vs 47.5% dollar-weighted.',
    impact: 'Real cross-project sample desync between Clients and Invoices projects inside an official 1,761-clone App Kit.',
    verifiedAt: LIVE_AUDIT_DATE,
  },
  {
    id: 'LIVE-06',
    target: 'GET https://www.taskade.com/jobs/ai-forward-deployed-engineer (Accept: text/markdown)',
    method: 'GET',
    status: 200,
    observed: 'Returns clean text/markdown with YAML frontmatter; RFC 9727 /.well-known/api-catalog links v1, v2, and hosted MCP server card.',
    impact: 'Agent-first web surface works reliably for automated documentation ingestion and FDE pre-flight tooling.',
    verifiedAt: LIVE_AUDIT_DATE,
  },
];

export const UPSTREAM_PATCHES: UpstreamPatchMeta[] = [
  {
    id: 'PATCH-01',
    fileName: '01-app-kit-template-503e574.patch',
    repo: 'taskade/app-kit-template',
    headSha: '503e574',
    issueRef: 'Issue #9',
    title: 'Fix App Kit export -> assemble -> validate round-trip ID corruption, silent item loss, demo pollution & cross-ref validation',
    summary:
      'Preserves exact item IDs, ranks (zero-padded a0000), dependsOn, preferences, pinnedAt, branding, templates, and agent teams via .bundle-meta.json; cleans stale demo JSON on export; reads Format 1.1 apps/<id>/ directories; catches dangling dependsOn, cycles, invalid agent-team roles (>60 chars or multiline), and HTTP-400 JSON media items.',
    verification: 'git apply --check exit 0 against taskade/app-kit-template@503e57445cf28c27ecdbdd36c7b4a97e3e8531ed',
    diff: patch01,
  },
  {
    id: 'PATCH-02',
    fileName: '02-taskade-mcp-07eb164.patch',
    repo: 'taskade/mcp',
    headSha: '07eb164',
    issueRef: 'Issue #186 + v2 pruner bug',
    title: 'Fix nullable+allOf, self-referential schema stack overflow, literal example $ref false positives, exportName guard, HEAD method & v2 sub-schema $ref pruning',
    summary:
      'Wraps nullable+allOf into anyOf:[{allOf}, {type:"null"}] (affecting 25 live v1 + 7 live v2 Taskade schemas), adds WeakSet cycle protection in openapi.ts, validates exportName as a JS identifier, ignores literal $ref keys inside example/examples/default, adds HEAD to runtime method union, and fixes gen-taskade-mcp-tools-v2.ts regex to capture root schema name on #/components/schemas/Project/properties/icon.',
    verification: 'git apply --check exit 0 against taskade/mcp@07eb164d879b2c1e3c6952a22ee6598084ef689c',
    diff: patch02,
  },
  {
    id: 'PATCH-03',
    fileName: '03-temporal-parser-c2d4075.patch',
    repo: 'taskade/temporal-parser',
    headSha: 'c2d4075',
    issueRef: 'Issue #23',
    title: 'Stop silently truncating fractional non-second ISO-8601 duration units (PT0.5H -> PT30M)',
    summary:
      'Rejects fractional date units (P1.5D) and non-lowest-order fractional units (PT0.5H10M) with ParseError, and converts fractional hours/minutes (PT0.5H, PT1.5M, PT0,25H) into exact minutes/seconds/secondsFraction via BigInt nanosecond math with zero IEEE-754 precision loss.',
    verification: 'git apply --check exit 0 against taskade/temporal-parser@c2d407541e5270a8a6c0736b31611cd61b993974',
    diff: patch03,
  },
  {
    id: 'PATCH-04',
    fileName: '04-taskade-integrations-be3d6c9.patch',
    repo: 'taskade/integrations',
    headSha: 'be3d6c9',
    issueRef: 'Security hardening',
    title: 'Fix n8n empty webhook secret bypass, block Mastra Bearer redirect forwarding & normalize LangChain base_url',
    summary:
      'Rejects empty secret in n8n TaskadeTrigger.node.ts (matching examples/starter/trigger.mjs), enforces https:// (or loopback) baseUrl and redirect:"manual" in mastra-taskade/src/client.ts, and strips trailing slashes + validates scheme with follow_redirects=False in langchain-taskade/api_wrapper.py.',
    verification: 'git apply --check exit 0 against taskade/integrations@be3d6c90d6abdded711016b3948634dbc6fbe101',
    diff: patch04,
  },
];

export const BUNDLE_PRESETS: Record<string, { label: string; description: string; input: BundleRoundtripInput }> = {
  issue9Repro: {
    label: 'Issue #9: 6-Item Workspace Round-Trip',
    description: 'Reproduces app-kit-template#9 with real project, template, agent (AGsales), agent team, automation referencing AGsales, and Format 1.1 Genesis app.',
    input: {
      mode: 'head',
      targetPlan: 'pro',
      transport: 'json',
      exportFromPlan: 'pro',
      keepDemoFiles: true,
      bundleName: 'Agency Revenue Portal',
      items: {
        PjDeals: {
          type: 'space-bundle-project-item',
          rank: 'a0000',
          preferences: { defaultView: 'board' },
          sampleEmails: ['lead@example.com'],
        },
        TmplIntake: {
          type: 'space-bundle-template-item',
          rank: 'a0001',
        },
        AGsales: {
          type: 'space-bundle-agent-item',
          rank: 'a0002',
          dependsOn: ['PjDeals'],
          references: ['PjDeals'],
        },
        TeamRevOps: {
          type: 'space-bundle-agent-team-item',
          rank: 'a0003',
          dependsOn: ['AGsales'],
          agentIds: ['AGsales'],
          memberRoles: { AGsales: 'Inbound deal qualification analyst' },
        },
        FlNotify: {
          type: 'space-bundle-flow-item',
          rank: 'a0004',
          dependsOn: ['PjDeals', 'AGsales'],
          references: ['PjDeals', 'AGsales'],
        },
        AppPortal: {
          type: 'space-bundle-app-item',
          rank: 'a0005',
          appFormat: '1.1',
          dependsOn: ['PjDeals', 'AGsales', 'FlNotify'],
          references: ['PjDeals', 'AGsales'],
        },
      },
    },
  },
  freePlanMediaGate: {
    label: 'Free Plan + JSON Media 400/402 Gate',
    description: 'Shows patched pre-flight catching HTTP 400 media-in-JSON, HTTP 402 Free plan automation/team limits, and PII email leaks before hitting Taskade API.',
    input: {
      mode: 'patched',
      targetPlan: 'free',
      transport: 'json',
      exportFromPlan: 'starter',
      keepDemoFiles: false,
      bundleName: 'Client Onboarding Starter',
      items: {
        PjClients: {
          type: 'space-bundle-project-item',
          sampleEmails: ['real.customer@gmail.com'],
        },
        AgTriage: {
          type: 'space-bundle-agent-item',
          dependsOn: ['PjClients'],
        },
        AgWriter: {
          type: 'space-bundle-agent-item',
        },
        FlWelcome: {
          type: 'space-bundle-flow-item',
          dependsOn: ['PjClients'],
        },
        MediaLogo: {
          type: 'space-bundle-media-item',
        },
      },
    },
  },
  cycleAndBadRole: {
    label: 'Cycle + Oversized Agent Team Role',
    description: 'Catches circular dependsOn cycle and agent-team role exceeding Taskade 60-char single-line limit.',
    input: {
      mode: 'patched',
      targetPlan: 'business',
      transport: 'tsk',
      exportFromPlan: 'business',
      keepDemoFiles: false,
      bundleName: 'Broken DAG Workspace',
      items: {
        AgAlpha: { type: 'space-bundle-agent-item', dependsOn: ['AgBeta'] },
        AgBeta: { type: 'space-bundle-agent-item', dependsOn: ['AgAlpha'] },
        TeamOps: {
          type: 'space-bundle-agent-team-item',
          agentIds: ['AgAlpha', 'AgMissing'],
          memberRoles: {
            AgAlpha: 'This role description is intentionally far longer than sixty characters and gets dropped',
          },
        },
      },
    },
  },
};

export const GENESIS_PRESETS: Record<string, { label: string; input: GenesisPreflightInput }> = {
  leakyPortal: {
    label: 'Leaky Client Portal (GDF + Security Failures)',
    input: {
      appName: 'Agency Client Portal',
      audience: 'client_portal',
      signupMode: 'open',
      openSignupOtherApps: [],
      privateEntriesEnabled: false,
      twoAccountTested: false,
      hasTskBackup: false,
      hasManualFirstScreenAction: false,
      todayIso: '2026-12-22',
      files: [
        {
          path: 'app/src/App.tsx',
          imports: ['DashboardView', 'ContactsView', 'Zap'],
          usedComponents: ['DashboardView', 'Loader2'],
          localDecls: ['Zap'],
          routes: [
            { key: 'dashboard', component: 'DashboardView' },
            { key: 'billing', component: 'BillingView' },
          ],
          navKeys: ['dashboard', 'forms'],
          readFields: [{ project: 'Projects', field: 'Due' }],
          filterValues: [{ project: 'Leads', field: 'Source', values: ['manual', 'webform'] }],
          isStaffPage: false,
          hasRequireAdminRole: false,
          isPublicRoute: true,
          writesProjects: ['Clients'],
        },
        {
          path: 'app/src/pages/StaffBoard.tsx',
          imports: ['React'],
          usedComponents: [],
          localDecls: ['StaffBoard'],
          routes: [],
          navKeys: [],
          readFields: [{ project: 'Clients', field: 'Email' }],
          filterValues: [],
          isStaffPage: true,
          hasRequireAdminRole: false,
          isPublicRoute: false,
          writesProjects: [],
        },
      ],
      projects: [
        {
          name: 'Clients',
          hasPrivateData: true,
          accessSetting: 'anyone_view_change',
          ownerField: null,
          fields: [{ name: 'Email' }, { name: 'Company' }],
          sampleRows: [{ markedSample: false, emails: ['founder@gmail.com'], dueDateIso: '2026-11-01' }],
          distinctReferencedEntities: 8,
        },
        {
          name: 'Projects',
          hasPrivateData: true,
          accessSetting: 'signed_in_only',
          ownerField: 'ClientEmail',
          fields: [{ name: 'Due date' }],
          sampleRows: [{ markedSample: true, emails: ['ops@example.com'], dueDateIso: '2027-01-15' }],
        },
        {
          name: 'Leads',
          hasPrivateData: false,
          accessSetting: 'anyone_submit',
          ownerField: null,
          fields: [{ name: 'Source', enumValues: ['src-inb', 'src-web', 'src-csv'] }],
          sampleRows: [{ markedSample: true, emails: ['lead@example.com'], dueDateIso: '2027-01-10' }],
        },
      ],
      automations: [
        {
          name: 'New Request Mailer',
          triggeredByPublicList: true,
          sendsExternal: true,
          hasApprovalStep: false,
          usesBuiltInEmailToClient: true,
          scheduleCadence: 'hourly',
          hasAiStep: true,
          enabled: true,
        },
      ],
    },
  },
  hardenedPortal: {
    label: 'Launch-Ready Hardened Client Portal',
    input: {
      appName: 'Enterprise Client Portal v2',
      audience: 'client_portal',
      signupMode: 'invite',
      openSignupOtherApps: [],
      privateEntriesEnabled: true,
      twoAccountTested: true,
      hasTskBackup: true,
      hasManualFirstScreenAction: true,
      todayIso: '2026-12-22',
      files: [
        {
          path: 'app/src/App.tsx',
          imports: ['DashboardView', 'FormsView', 'Loader2'],
          usedComponents: ['DashboardView', 'Loader2'],
          localDecls: ['AppShell'],
          routes: [
            { key: 'dashboard', component: 'DashboardView' },
            { key: 'forms', component: 'FormsView' },
          ],
          navKeys: ['dashboard', 'forms'],
          readFields: [{ project: 'Projects', field: 'Due date' }],
          filterValues: [{ project: 'Leads', field: 'Source', values: ['src-inb', 'src-web'] }],
          isStaffPage: false,
          hasRequireAdminRole: false,
          isPublicRoute: false,
          writesProjects: ['Leads'],
        },
        {
          path: 'app/src/pages/StaffBoard.tsx',
          imports: ['RequireRole'],
          usedComponents: ['RequireRole'],
          localDecls: ['StaffBoard'],
          routes: [],
          navKeys: [],
          readFields: [{ project: 'Clients', field: 'Company' }],
          filterValues: [],
          isStaffPage: true,
          hasRequireAdminRole: true,
          isPublicRoute: false,
          writesProjects: [],
        },
      ],
      projects: [
        {
          name: 'Clients',
          hasPrivateData: true,
          accessSetting: 'signed_in_only',
          ownerField: 'OwnerEmail',
          fields: [{ name: 'Company' }, { name: 'OwnerEmail' }],
          sampleRows: [
            { markedSample: true, emails: ['client1@example.com'], dueDateIso: '2027-01-12' },
            { markedSample: true, emails: ['client2@example.com'], dueDateIso: '2027-01-20' },
          ],
          distinctReferencedEntities: 2,
        },
        {
          name: 'Projects',
          hasPrivateData: true,
          accessSetting: 'signed_in_only',
          ownerField: 'ClientEmail',
          fields: [{ name: 'Due date' }, { name: 'ClientEmail' }],
          sampleRows: [{ markedSample: true, emails: ['pm@example.com'], dueDateIso: '2027-02-01' }],
        },
        {
          name: 'Leads',
          hasPrivateData: false,
          accessSetting: 'anyone_submit',
          ownerField: null,
          fields: [{ name: 'Source', enumValues: ['src-inb', 'src-web', 'src-csv'] }],
          sampleRows: [{ markedSample: true, emails: ['lead@example.com'], dueDateIso: '2027-01-15' }],
        },
      ],
      automations: [
        {
          name: 'Weekly Client Digest',
          triggeredByPublicList: false,
          sendsExternal: true,
          hasApprovalStep: true,
          usesBuiltInEmailToClient: false,
          scheduleCadence: 'weekly',
          hasAiStep: false,
          enabled: true,
        },
      ],
    },
  },
};

export const DEFAULT_CODEGEN_INPUT: OpenApiCodegenAuditInput = {
  mode: 'head',
  exportName: 'registerTools; process.exit(1)',
  method: 'HEAD',
  hasNullableAllOf: true,
  isSelfReferential: true,
  exampleHasLiteralRef: true,
  schemaHasRealExternalRef: false,
  refPointer: '#/components/schemas/Project/properties/icon',
};

const SAMPLE_WEBHOOK_BODY = '{"event":"task.due","projectId":"Pj8sK2nV4wQx6ZbE","taskId":"Tk9mP1"}';
const SAMPLE_WEBHOOK_TS = '1797954000';
const SAMPLE_WEBHOOK_SECRET = 'whsec_taskade_live_demo_99';

export const DEFAULT_WEBHOOK_INPUT: WebhookVerifyInput = {
  mode: 'patched',
  secret: SAMPLE_WEBHOOK_SECRET,
  timestamp: SAMPLE_WEBHOOK_TS,
  rawBody: SAMPLE_WEBHOOK_BODY,
  signatureHeader: `sha256=${hmacSha256Hex(SAMPLE_WEBHOOK_SECRET, `${SAMPLE_WEBHOOK_TS}.${SAMPLE_WEBHOOK_BODY}`)}`,
  nowSeconds: 1797954120,
  targetUrl: 'https://ops.example.com/hooks/taskade',
  baseUrl: 'https://www.taskade.com/api/v2/',
};

export const DEFAULT_API_PLAN_INPUT: ApiSurfacePlanInput = {
  plan: 'pro',
  needsCapabilities: [
    'prompt_agent',
    'read_task_dates_notes_assignees',
    'set_field',
    'signed_webhooks',
    'export_bundle',
    'app_access_audit',
  ],
  requestsPerMinutePerIp: 32,
  dailyMcpCallsPerUser: 1400,
  usesByok: true,
  automationAiStepsUseAuto: true,
  freeEmailVerified: true,
};

export const MCP_SERVER_TOOLS = [
  {
    name: 'audit_bundle_roundtrip',
    readOnly: true,
    description: 'Simulate HEAD vs Patched app-kit-template export/assemble/validate round-trip and check SpaceBundleData DAG + plan limits.',
  },
  {
    name: 'preflight_genesis_app',
    readOnly: true,
    description: 'Run GDF static checks (Import Graph, Registry Drift, Schema Drift, Namespace Collision) plus taskade-check-app, taskade-secure-app, and taskade-publish-app launch gates.',
  },
  {
    name: 'audit_openapi_codegen',
    readOnly: true,
    description: 'Compare HEAD vs Patched @taskade/mcp-openapi-codegen on nullable+allOf, self-referential schemas, example $ref, exportName, HEAD method, and v2 sub-schema $ref pruning.',
  },
  {
    name: 'verify_webhook_delivery',
    readOnly: true,
    description: 'Verify X-Taskade-Signature-V2 HMAC-SHA256 deliveries, replay windows, n8n empty-secret bypass, redirect blocking, and client base_url rules.',
  },
  {
    name: 'parse_temporal_duration',
    readOnly: true,
    description: 'Compare HEAD vs Patched @taskade/temporal-parser ISO-8601 duration parsing for fractional units (PT0.5H, PT1.5M, P1.5D).',
  },
  {
    name: 'plan_api_surface_and_quotas',
    readOnly: true,
    description: 'Route capabilities across REST v1 (64 ops), Action v2 (67 ops), and Hosted MCP (73 tools) with 40 req/60s IP rate limits and plan quotas.',
  },
  {
    name: 'run_eval_suite',
    readOnly: true,
    description: 'Execute all 60 deterministic cases in evals/cases.json and return canonical SHA-256 parity digest.',
  },
];
