import { useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Code2,
  Cpu,
  Globe,
  XCircle,
} from 'lucide-react';
import {
  DEFAULT_API_PLAN_INPUT,
  DEFAULT_CODEGEN_INPUT,
  LIVE_HTTP_PROBES,
} from '../data/liveAuditData.ts';
import {
  auditOpenApiCodegen,
  planApiSurfaceAndQuotas,
  type OpenApiCodegenAuditResult,
  type TaskadePlan,
} from '../engine/taskadeFdeEngine.ts';

const HTTP_METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'DELETE', 'PATCH'] as const;

const REF_POINTER_PRESETS = [
  '#/components/schemas/Project/properties/icon',
  '#/components/schemas/SpaceAgent/properties/data/properties/avatar/anyOf/0',
  '#/components/schemas/Project',
];

const PLANS: TaskadePlan[] = ['free', 'starter', 'pro', 'business', 'max', 'enterprise'];

const ALL_CAPABILITIES: Array<{ id: string; label: string }> = [
  { id: 'prompt_agent', label: 'prompt_agent' },
  { id: 'read_task_dates_notes_assignees', label: 'read_task_dates_notes_assignees' },
  { id: 'set_field', label: 'set_field' },
  { id: 'signed_webhooks', label: 'signed_webhooks' },
  { id: 'export_bundle', label: 'export_bundle' },
  { id: 'build_app_eve', label: 'build_app_eve' },
  { id: 'app_access_audit', label: 'app_access_audit' },
  { id: 'delete_project', label: 'delete_project' },
  { id: 'read_agent_private_memory', label: 'read_agent_private_memory' },
];

function surfaceBadge(surface: string) {
  switch (surface) {
    case 'rest_v1':
      return 'border-sky-500/40 bg-sky-500/15 text-sky-300';
    case 'action_v2':
      return 'border-indigo-500/40 bg-indigo-500/15 text-indigo-300';
    case 'hosted_mcp':
      return 'border-violet-500/40 bg-violet-500/15 text-violet-300';
    case 'v1_and_v2':
      return 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300';
    default:
      return 'border-rose-500/40 bg-rose-500/15 text-rose-300';
  }
}

function CodegenVerdictCard({
  title,
  subtitle,
  result,
  isHead,
}: {
  title: string;
  subtitle: string;
  result: OpenApiCodegenAuditResult;
  isHead: boolean;
}) {
  return (
    <div
      className={`rounded-xl border p-4 ${
        result.ok
          ? 'border-emerald-500/35 bg-slate-950/70'
          : isHead
            ? 'border-rose-500/35 bg-slate-950/70'
            : 'border-amber-500/35 bg-slate-950/70'
      }`}
    >
      <div className="flex items-center justify-between gap-2 border-b border-slate-800 pb-3">
        <div>
          <h4 className="text-sm font-semibold text-slate-100">{title}</h4>
          <p className="text-[11px] text-slate-400">{subtitle}</p>
        </div>
        <span
          className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 font-mono text-xs font-semibold ${
            result.ok
              ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
              : isHead
                ? 'border-rose-500/40 bg-rose-500/15 text-rose-300'
                : 'border-amber-500/40 bg-amber-500/15 text-amber-300'
          }`}
        >
          {result.ok ? <CheckCircle2 className="h-3.5 w-3.5" /> : <XCircle className="h-3.5 w-3.5" />}
          {result.ok ? 'SAFE / PASS' : isHead ? 'BUG TRIGGERED' : 'GUARD REJECTED'}
        </span>
      </div>

      <div className="mt-3 space-y-2.5 text-xs">
        <div className="rounded-lg border border-slate-800 bg-slate-900/90 p-2.5">
          <div className="text-[10px] uppercase tracking-wider text-slate-400">
            Emitted Zod Shape
          </div>
          <code
            className={`mt-1 block break-all text-xs ${
              result.nullPreserved ? 'text-emerald-300' : 'text-rose-300'
            }`}
          >
            {result.emittedSchemaShape}
          </code>
        </div>

        <div className="grid grid-cols-2 gap-2">
          <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-2">
            <div className="text-[10px] text-slate-400">Captured Schema Root</div>
            <div
              className={`mt-0.5 truncate font-mono text-xs font-semibold ${
                result.schemaPruneBug ? 'text-rose-300' : 'text-emerald-300'
              }`}
              title={result.capturedSchemaName ?? 'none'}
            >
              {result.capturedSchemaName ?? '—'}
            </div>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-2">
            <div className="text-[10px] text-slate-400">Method / Export Guard</div>
            <div className="mt-0.5 font-mono text-xs">
              <span className={result.methodSupported ? 'text-emerald-300' : 'text-rose-300'}>
                {result.methodSupported ? 'method:OK' : 'method:ERR'}
              </span>
              <span className="mx-1 text-slate-600">·</span>
              <span className={result.exportNameValid ? 'text-emerald-300' : 'text-rose-300'}>
                {result.exportNameValid ? 'ident:OK' : 'ident:BAD'}
              </span>
            </div>
          </div>
        </div>

        <div className="flex flex-wrap gap-1.5">
          <span
            className={`rounded border px-2 py-0.5 font-mono text-[10px] ${
              result.nullPreserved
                ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                : 'border-rose-500/30 bg-rose-500/10 text-rose-300'
            }`}
          >
            nullPreserved: {String(result.nullPreserved)}
          </span>
          <span
            className={`rounded border px-2 py-0.5 font-mono text-[10px] ${
              result.stackOverflowRisk
                ? 'border-rose-500/30 bg-rose-500/10 text-rose-300'
                : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
            }`}
          >
            cycleOverflow: {String(result.stackOverflowRisk)}
          </span>
          <span
            className={`rounded border px-2 py-0.5 font-mono text-[10px] ${
              result.falseRefRejection
                ? 'border-rose-500/30 bg-rose-500/10 text-rose-300'
                : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
            }`}
          >
            falseExampleRef: {String(result.falseRefRejection)}
          </span>
          <span
            className={`rounded border px-2 py-0.5 font-mono text-[10px] ${
              result.schemaPruneBug
                ? 'border-rose-500/30 bg-rose-500/10 text-rose-300'
                : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
            }`}
          >
            pruneBug: {String(result.schemaPruneBug)}
          </span>
        </div>

        {result.issues.length > 0 ? (
          <ul className="space-y-1.5 pt-1">
            {result.issues.map((issue) => (
              <li
                key={issue}
                className={`rounded border px-2.5 py-1.5 font-mono text-[11px] leading-snug ${
                  isHead
                    ? 'border-rose-500/30 bg-rose-500/10 text-rose-200'
                    : 'border-amber-500/30 bg-amber-500/10 text-amber-200'
                }`}
              >
                {issue}
              </li>
            ))}
          </ul>
        ) : (
          <div className="rounded border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-2 text-[11px] text-emerald-200">
            Zero codegen or pruner defects detected on these inputs.
          </div>
        )}
      </div>
    </div>
  );
}

export function OpenApiMcpTab() {
  // Section A: Codegen state
  const [exportName, setExportName] = useState(DEFAULT_CODEGEN_INPUT.exportName);
  const [method, setMethod] = useState<string>(DEFAULT_CODEGEN_INPUT.method);
  const [refPointer, setRefPointer] = useState<string>(
    DEFAULT_CODEGEN_INPUT.refPointer ?? REF_POINTER_PRESETS[0],
  );
  const [hasNullableAllOf, setHasNullableAllOf] = useState(DEFAULT_CODEGEN_INPUT.hasNullableAllOf);
  const [isSelfReferential, setIsSelfReferential] = useState(
    DEFAULT_CODEGEN_INPUT.isSelfReferential,
  );
  const [exampleHasLiteralRef, setExampleHasLiteralRef] = useState(
    DEFAULT_CODEGEN_INPUT.exampleHasLiteralRef,
  );
  const [schemaHasRealExternalRef, setSchemaHasRealExternalRef] = useState(
    DEFAULT_CODEGEN_INPUT.schemaHasRealExternalRef,
  );

  const headCodegen = useMemo(
    () =>
      auditOpenApiCodegen({
        mode: 'head',
        exportName,
        method,
        refPointer,
        hasNullableAllOf,
        isSelfReferential,
        exampleHasLiteralRef,
        schemaHasRealExternalRef,
      }),
    [
      exportName,
      method,
      refPointer,
      hasNullableAllOf,
      isSelfReferential,
      exampleHasLiteralRef,
      schemaHasRealExternalRef,
    ],
  );

  const patchedCodegen = useMemo(
    () =>
      auditOpenApiCodegen({
        mode: 'patched',
        exportName,
        method,
        refPointer,
        hasNullableAllOf,
        isSelfReferential,
        exampleHasLiteralRef,
        schemaHasRealExternalRef,
      }),
    [
      exportName,
      method,
      refPointer,
      hasNullableAllOf,
      isSelfReferential,
      exampleHasLiteralRef,
      schemaHasRealExternalRef,
    ],
  );

  // Section B: API Surface & Quota Planner state
  const [plan, setPlan] = useState<TaskadePlan>(DEFAULT_API_PLAN_INPUT.plan);
  const [capabilities, setCapabilities] = useState<string[]>(
    DEFAULT_API_PLAN_INPUT.needsCapabilities,
  );
  const [rpm, setRpm] = useState<number>(DEFAULT_API_PLAN_INPUT.requestsPerMinutePerIp);
  const [dailyMcp, setDailyMcp] = useState<number>(DEFAULT_API_PLAN_INPUT.dailyMcpCallsPerUser);
  const [usesByok, setUsesByok] = useState<boolean>(DEFAULT_API_PLAN_INPUT.usesByok);
  const [autoUsesTskAuto, setAutoUsesTskAuto] = useState<boolean>(
    DEFAULT_API_PLAN_INPUT.automationAiStepsUseAuto,
  );
  const [freeEmailVerified, setFreeEmailVerified] = useState<boolean>(
    DEFAULT_API_PLAN_INPUT.freeEmailVerified,
  );

  const toggleCapability = (cap: string) => {
    setCapabilities((prev) =>
      prev.includes(cap) ? prev.filter((item) => item !== cap) : [...prev, cap],
    );
  };

  const apiPlan = useMemo(
    () =>
      planApiSurfaceAndQuotas({
        plan,
        needsCapabilities: capabilities,
        requestsPerMinutePerIp: rpm,
        dailyMcpCallsPerUser: dailyMcp,
        usesByok,
        automationAiStepsUseAuto: autoUsesTskAuto,
        freeEmailVerified,
      }),
    [plan, capabilities, rpm, dailyMcp, usesByok, autoUsesTskAuto, freeEmailVerified],
  );

  return (
    <div className="space-y-6">
      {/* Section A: @taskade/mcp-openapi-codegen HEAD vs Patched */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/80 p-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <Code2 className="h-5 w-5 text-indigo-400" />
              <h2 className="text-lg font-semibold text-slate-100">
                <code>@taskade/mcp-openapi-codegen</code> HEAD vs Patched Reproducer
              </h2>
            </div>
            <p className="mt-1 text-xs text-slate-400">
              Reproduces <code>taskade/mcp#186</code> (25 live v1 + 7 live v2 nullable+allOf
              schemas, recursive stack overflow, example literal <code>$ref</code>, exportName
              injection, HEAD method) + <code>gen-taskade-mcp-tools-v2.ts</code> sub-schema pruner
              bug.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => setExportName('registerTaskadeTools')}
              className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-300 hover:border-indigo-500 hover:text-indigo-200"
            >
              Valid exportName
            </button>
            <button
              type="button"
              onClick={() => setExportName('registerTools; process.exit(1)')}
              className="rounded-md border border-rose-500/40 bg-rose-500/10 px-2.5 py-1.5 text-xs text-rose-200 hover:bg-rose-500/20"
            >
              Inject Invalid exportName
            </button>
          </div>
        </div>

        <div className="mt-4 grid grid-cols-1 gap-4 border-t border-slate-800 pt-4 lg:grid-cols-3">
          <div>
            <label
              htmlFor="codegen-export-name"
              className="block text-xs font-medium uppercase tracking-wider text-slate-400"
            >
              exportName
            </label>
            <input
              id="codegen-export-name"
              type="text"
              value={exportName}
              onChange={(e) => setExportName(e.target.value)}
              className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-indigo-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-medium uppercase tracking-wider text-slate-400">
              HTTP Method
            </label>
            <div className="mt-1.5 grid grid-cols-6 gap-1">
              {HTTP_METHODS.map((m) => (
                <button
                  key={m}
                  type="button"
                  onClick={() => setMethod(m)}
                  className={`rounded-md border py-2 font-mono text-[11px] font-semibold transition ${
                    method === m
                      ? 'border-indigo-500 bg-indigo-500/20 text-indigo-200'
                      : 'border-slate-800 bg-slate-950 text-slate-400 hover:border-slate-700'
                  }`}
                >
                  {m}
                </button>
              ))}
            </div>
          </div>

          <div>
            <label
              htmlFor="codegen-ref-pointer"
              className="block text-xs font-medium uppercase tracking-wider text-slate-400"
            >
              v2 Pruner <code>$ref</code> Pointer
            </label>
            <input
              id="codegen-ref-pointer"
              type="text"
              value={refPointer}
              onChange={(e) => setRefPointer(e.target.value)}
              className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-indigo-500 focus:outline-none"
            />
            <div className="mt-1.5 flex flex-wrap gap-1.5">
              {REF_POINTER_PRESETS.map((ptr) => (
                <button
                  key={ptr}
                  type="button"
                  onClick={() => setRefPointer(ptr)}
                  className={`rounded border px-2 py-0.5 font-mono text-[10px] transition ${
                    refPointer === ptr
                      ? 'border-indigo-500/60 bg-indigo-500/15 text-indigo-200'
                      : 'border-slate-800 bg-slate-950 text-slate-400 hover:border-slate-700'
                  }`}
                >
                  {ptr.replace('#/components/schemas/', '')}
                </button>
              ))}
            </div>
          </div>
        </div>

        {/* Edge-case checkboxes */}
        <div className="mt-4 grid grid-cols-1 gap-2.5 sm:grid-cols-2 xl:grid-cols-4">
          {[
            {
              label: 'nullable:true + allOf',
              checked: hasNullableAllOf,
              onChange: setHasNullableAllOf,
            },
            {
              label: 'Self-referential schema',
              checked: isSelfReferential,
              onChange: setIsSelfReferential,
            },
            {
              label: 'Literal "$ref" in example',
              checked: exampleHasLiteralRef,
              onChange: setExampleHasLiteralRef,
            },
            {
              label: 'Real external $ref',
              checked: schemaHasRealExternalRef,
              onChange: setSchemaHasRealExternalRef,
            },
          ].map((cb) => (
            <label
              key={cb.label}
              className="flex cursor-pointer items-center gap-2.5 rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2 text-xs text-slate-200 hover:border-slate-700"
            >
              <input
                type="checkbox"
                checked={cb.checked}
                onChange={(e) => cb.onChange(e.target.checked)}
                className="h-4 w-4 rounded border-slate-700 bg-slate-900 accent-indigo-500"
              />
              <span>{cb.label}</span>
            </label>
          ))}
        </div>

        <div className="mt-5 grid grid-cols-1 gap-4 xl:grid-cols-2">
          <CodegenVerdictCard
            title="HEAD (taskade/mcp@07eb164)"
            subtitle="Upstream OpenAPI codegen + v2 pruner regex"
            result={headCodegen}
            isHead
          />
          <CodegenVerdictCard
            title="Patched (PATCH-02)"
            subtitle="anyOf nullability + WeakSet cycle guard + safe sub-schema capture"
            result={patchedCodegen}
            isHead={false}
          />
        </div>
      </section>

      {/* Section B: Live API Surface Router & Rate-Limit / Plan Quota Planner */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/80 p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Cpu className="h-5 w-5 text-indigo-400" />
            <div>
              <h2 className="text-lg font-semibold text-slate-100">
                Live API Surface Router &amp; Rate-Limit / Plan Quota Planner
              </h2>
              <p className="text-xs text-slate-400">
                Routes capabilities across REST v1 (64 ops), Action v2 (67 ops), and Hosted MCP (73
                tools) against shared 40 req/60s IP buckets and daily MCP caps.
              </p>
            </div>
          </div>
          <span
            className={`inline-flex items-center gap-1.5 rounded-full border px-3.5 py-1.5 font-mono text-xs font-semibold ${
              apiPlan.feasible
                ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                : 'border-rose-500/40 bg-rose-500/15 text-rose-300'
            }`}
          >
            {apiPlan.feasible ? (
              <CheckCircle2 className="h-4 w-4" />
            ) : (
              <XCircle className="h-4 w-4" />
            )}
            {apiPlan.feasible ? 'ARCHITECTURE FEASIBLE' : `${apiPlan.blockers.length} BLOCKER(S)`}
          </span>
        </div>

        <div className="mt-4 grid grid-cols-1 gap-5 border-t border-slate-800 pt-4 xl:grid-cols-12">
          {/* Controls Column */}
          <div className="space-y-4 xl:col-span-5">
            <div>
              <label className="block text-xs font-medium uppercase tracking-wider text-slate-400">
                Workspace Plan
              </label>
              <div className="mt-1.5 grid grid-cols-3 gap-1.5 sm:grid-cols-6">
                {PLANS.map((p) => (
                  <button
                    key={p}
                    type="button"
                    onClick={() => setPlan(p)}
                    className={`rounded-md border py-1.5 text-xs font-medium capitalize transition ${
                      plan === p
                        ? 'border-indigo-500 bg-indigo-500/20 text-indigo-200'
                        : 'border-slate-800 bg-slate-950 text-slate-400 hover:border-slate-700'
                    }`}
                  >
                    {p}
                  </button>
                ))}
              </div>
            </div>

            {/* Sliders */}
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
                <div className="flex items-center justify-between text-xs">
                  <label htmlFor="rpm-input" className="text-slate-300">
                    Requests/min per IP
                  </label>
                  <span
                    className={`font-mono font-semibold ${
                      rpm > 40 ? 'text-rose-400' : 'text-emerald-300'
                    }`}
                  >
                    {rpm} / 40
                  </span>
                </div>
                <input
                  id="rpm-input"
                  type="range"
                  min={1}
                  max={80}
                  value={rpm}
                  onChange={(e) => setRpm(Number(e.target.value))}
                  className="mt-2 w-full accent-indigo-500"
                />
                <input
                  type="number"
                  min={0}
                  max={500}
                  value={rpm}
                  onChange={(e) => setRpm(Math.max(0, Number(e.target.value)))}
                  aria-label="Requests per minute per IP numeric value"
                  className="mt-2 w-full rounded border border-slate-700 bg-slate-900 px-2 py-1 font-mono text-xs text-slate-100"
                />
              </div>

              <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
                <div className="flex items-center justify-between text-xs">
                  <label htmlFor="daily-mcp-input" className="text-slate-300">
                    Daily MCP calls/user
                  </label>
                  <span
                    className={`font-mono font-semibold ${
                      dailyMcp > apiPlan.dailyMcpLimit ? 'text-rose-400' : 'text-emerald-300'
                    }`}
                  >
                    {dailyMcp.toLocaleString()} / {apiPlan.dailyMcpLimit.toLocaleString()}
                  </span>
                </div>
                <input
                  id="daily-mcp-input"
                  type="range"
                  min={0}
                  max={12000}
                  step={50}
                  value={Math.min(dailyMcp, 12000)}
                  onChange={(e) => setDailyMcp(Number(e.target.value))}
                  className="mt-2 w-full accent-indigo-500"
                />
                <input
                  type="number"
                  min={0}
                  max={50000}
                  value={dailyMcp}
                  onChange={(e) => setDailyMcp(Math.max(0, Number(e.target.value)))}
                  aria-label="Daily MCP calls per user numeric value"
                  className="mt-2 w-full rounded border border-slate-700 bg-slate-900 px-2 py-1 font-mono text-xs text-slate-100"
                />
              </div>
            </div>

            {/* Toggles */}
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              <label className="flex cursor-pointer items-center gap-2 rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2 text-xs text-slate-200">
                <input
                  type="checkbox"
                  checked={usesByok}
                  onChange={(e) => setUsesByok(e.target.checked)}
                  className="h-4 w-4 accent-indigo-500"
                />
                <span>BYOK Enabled</span>
              </label>
              <label className="flex cursor-pointer items-center gap-2 rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2 text-xs text-slate-200">
                <input
                  type="checkbox"
                  checked={autoUsesTskAuto}
                  onChange={(e) => setAutoUsesTskAuto(e.target.checked)}
                  className="h-4 w-4 accent-indigo-500"
                />
                <span>TSK-Auto AI Steps</span>
              </label>
              <label className="flex cursor-pointer items-center gap-2 rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2 text-xs text-slate-200">
                <input
                  type="checkbox"
                  checked={freeEmailVerified}
                  onChange={(e) => setFreeEmailVerified(e.target.checked)}
                  className="h-4 w-4 accent-indigo-500"
                />
                <span>Free Email Verified</span>
              </label>
            </div>

            {/* Capabilities Checkboxes */}
            <div>
              <label className="block text-xs font-medium uppercase tracking-wider text-slate-400">
                Required Workflow Capabilities ({capabilities.length} selected)
              </label>
              <div className="mt-2 grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                {ALL_CAPABILITIES.map((cap) => {
                  const checked = capabilities.includes(cap.id);
                  return (
                    <label
                      key={cap.id}
                      className={`flex cursor-pointer items-center gap-2 rounded-md border px-2.5 py-1.5 font-mono text-[11px] transition ${
                        checked
                          ? 'border-indigo-500/50 bg-indigo-500/15 text-indigo-200'
                          : 'border-slate-800 bg-slate-950/60 text-slate-400 hover:border-slate-700'
                      }`}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleCapability(cap.id)}
                        className="h-3.5 w-3.5 accent-indigo-500"
                      />
                      <span className="truncate">{cap.label}</span>
                    </label>
                  );
                })}
              </div>
            </div>
          </div>

          {/* Routed Surface Table + Blockers/Warnings */}
          <div className="space-y-4 xl:col-span-7">
            {apiPlan.blockers.length > 0 && (
              <div className="space-y-1.5 rounded-lg border border-rose-500/35 bg-rose-500/10 p-3.5">
                <div className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-rose-300">
                  <XCircle className="h-4 w-4" /> Blockers ({apiPlan.blockers.length})
                </div>
                {apiPlan.blockers.map((b) => (
                  <p key={b} className="font-mono text-xs leading-relaxed text-rose-200">
                    • {b}
                  </p>
                ))}
              </div>
            )}

            {apiPlan.warnings.length > 0 && (
              <div className="space-y-1.5 rounded-lg border border-amber-500/35 bg-amber-500/10 p-3.5">
                <div className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-amber-300">
                  <AlertTriangle className="h-4 w-4" /> Operational Warnings ({apiPlan.warnings.length})
                </div>
                {apiPlan.warnings.map((w) => (
                  <p key={w} className="font-mono text-xs leading-relaxed text-amber-200">
                    • {w}
                  </p>
                ))}
              </div>
            )}

            <div className="overflow-x-auto rounded-lg border border-slate-800">
              <table className="w-full min-w-[560px] text-left text-xs">
                <thead className="bg-slate-950 text-slate-400">
                  <tr>
                    <th className="px-3 py-2 font-medium">Capability</th>
                    <th className="px-3 py-2 font-medium">Surface</th>
                    <th className="px-3 py-2 font-medium">Min Plan</th>
                    <th className="px-3 py-2 font-medium">Endpoint &amp; Caveat</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80 bg-slate-950/40">
                  {apiPlan.surfaceRouting.map((route) => (
                    <tr key={route.capability}>
                      <td className="px-3 py-2.5 align-top font-mono text-[11px] text-slate-200">
                        {route.capability}
                      </td>
                      <td className="px-3 py-2.5 align-top">
                        <span
                          className={`inline-block whitespace-nowrap rounded border px-2 py-0.5 font-mono text-[10px] font-semibold ${surfaceBadge(
                            route.surface,
                          )}`}
                        >
                          {route.surface}
                        </span>
                      </td>
                      <td className="px-3 py-2.5 align-top font-mono text-[11px] capitalize text-slate-300">
                        {route.planRequired}
                      </td>
                      <td className="px-3 py-2.5 align-top">
                        <div className="font-mono text-[11px] text-indigo-200">{route.endpoint}</div>
                        <div className="mt-1 text-[11px] leading-snug text-slate-400">
                          {route.note}
                        </div>
                      </td>
                    </tr>
                  ))}
                  {apiPlan.surfaceRouting.length === 0 && (
                    <tr>
                      <td colSpan={4} className="px-3 py-6 text-center text-slate-400">
                        Select one or more capabilities to inspect Taskade surface routing.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </section>

      {/* Section C: Captured Live Probes Table (LIVE-01..LIVE-06) */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/80 p-5">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Globe className="h-5 w-5 text-indigo-400" />
            <h3 className="text-base font-semibold text-slate-100">
              Captured Live Probes (
              <code className="text-sm text-indigo-300">LIVE-01</code>–
              <code className="text-sm text-indigo-300">LIVE-06</code> · Verified 2026-12-22)
            </h3>
          </div>
          <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 font-mono text-[11px] text-emerald-300">
            <Activity className="h-3 w-3" /> Live Production Telemetry
          </span>
        </div>

        <div className="mt-4 overflow-x-auto rounded-lg border border-slate-800">
          <table className="w-full min-w-[760px] text-left text-xs">
            <thead className="bg-slate-950 text-slate-400">
              <tr>
                <th className="px-3 py-2.5 font-medium">Probe</th>
                <th className="px-3 py-2.5 font-medium">Status</th>
                <th className="px-3 py-2.5 font-medium">Target</th>
                <th className="px-3 py-2.5 font-medium">Observed</th>
                <th className="px-3 py-2.5 font-medium">FDE Impact</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80 bg-slate-950/40">
              {LIVE_HTTP_PROBES.map((probe) => (
                <tr key={probe.id} className="hover:bg-slate-900/60">
                  <td className="px-3 py-3 align-top font-mono font-semibold text-indigo-300">
                    {probe.id}
                    <div className="mt-0.5 text-[10px] font-normal text-slate-500">
                      {probe.method}
                    </div>
                  </td>
                  <td className="px-3 py-3 align-top">
                    <span
                      className={`rounded border px-2 py-0.5 font-mono text-[11px] font-semibold ${
                        probe.status === 200
                          ? 'border-emerald-500/35 bg-emerald-500/15 text-emerald-300'
                          : 'border-amber-500/35 bg-amber-500/15 text-amber-300'
                      }`}
                    >
                      {probe.status}
                    </span>
                  </td>
                  <td className="px-3 py-3 align-top font-mono text-[11px] text-slate-200">
                    {probe.target}
                  </td>
                  <td className="px-3 py-3 align-top leading-relaxed text-slate-300">
                    {probe.observed}
                  </td>
                  <td className="px-3 py-3 align-top leading-relaxed text-slate-400">
                    {probe.impact}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
