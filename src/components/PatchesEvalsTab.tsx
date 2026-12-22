import { useMemo, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  FileDiff,
  Filter,
  Fingerprint,
  Server,
  Terminal,
  XCircle,
} from 'lucide-react';
import { MCP_SERVER_TOOLS, UPSTREAM_PATCHES } from '../data/liveAuditData.ts';
import type {
  EvalCase,
  EvalOperation,
  EvalSuiteResult,
} from '../engine/taskadeFdeEngine.ts';

interface PatchesEvalsTabProps {
  evalSuite: EvalSuiteResult;
  evalCases: EvalCase[];
}

const OPERATIONS: Array<{ value: 'all' | EvalOperation; label: string }> = [
  { value: 'all', label: 'All Operations (60)' },
  { value: 'audit_bundle_roundtrip', label: 'audit_bundle_roundtrip' },
  { value: 'preflight_genesis_app', label: 'preflight_genesis_app' },
  { value: 'audit_openapi_codegen', label: 'audit_openapi_codegen' },
  { value: 'verify_webhook_delivery', label: 'verify_webhook_delivery' },
  { value: 'parse_temporal_duration', label: 'parse_temporal_duration' },
  { value: 'plan_api_surface_and_quotas', label: 'plan_api_surface_and_quotas' },
];

function diffLineStyle(line: string): string {
  if (line.startsWith('diff --git') || line.startsWith('index ') || line.startsWith('--- ') || line.startsWith('+++ ')) {
    return 'bg-slate-900 text-sky-300 font-semibold';
  }
  if (line.startsWith('@@')) {
    return 'bg-indigo-500/15 text-indigo-300 font-semibold';
  }
  if (line.startsWith('+')) {
    return 'bg-emerald-500/10 text-emerald-300';
  }
  if (line.startsWith('-')) {
    return 'bg-rose-500/10 text-rose-300';
  }
  return 'text-slate-300';
}

export function PatchesEvalsTab({ evalSuite, evalCases }: PatchesEvalsTabProps) {
  const [selectedPatchId, setSelectedPatchId] = useState<string>(UPSTREAM_PATCHES[0].id);
  const [opFilter, setOpFilter] = useState<'all' | EvalOperation>('all');
  const [copiedDiff, setCopiedDiff] = useState(false);
  const [copiedHash, setCopiedHash] = useState(false);
  const [expandedCaseId, setExpandedCaseId] = useState<string | null>(null);

  const selectedPatch = useMemo(
    () => UPSTREAM_PATCHES.find((p) => p.id === selectedPatchId) ?? UPSTREAM_PATCHES[0],
    [selectedPatchId],
  );

  const diffLines = useMemo(() => selectedPatch.diff.replace(/\r\n/g, '\n').split('\n'), [selectedPatch]);

  const caseById = useMemo(() => {
    const map = new Map<string, EvalCase>();
    for (const c of evalCases) map.set(c.id, c);
    return map;
  }, [evalCases]);

  const filteredOutcomes = useMemo(
    () =>
      opFilter === 'all'
        ? evalSuite.outcomes
        : evalSuite.outcomes.filter((o) => o.operation === opFilter),
    [evalSuite, opFilter],
  );

  const copyText = (text: string, onDone: (v: boolean) => void) => {
    navigator.clipboard?.writeText(text).then(() => {
      onDone(true);
      setTimeout(() => onDone(false), 1800);
    });
  };

  return (
    <div className="space-y-6">
      {/* Section A: 4 Verified Upstream Patches */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/80 p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <FileDiff className="h-5 w-5 text-indigo-400" />
            <div>
              <h2 className="text-lg font-semibold text-slate-100">
                4 Verified Upstream Patches (
                <code className="text-sm text-emerald-300">git apply --check</code> Clean)
              </h2>
              <p className="text-xs text-slate-400">
                Every unified diff below applies cleanly against live upstream Taskade repository
                HEAD commits.
              </p>
            </div>
          </div>
        </div>

        {/* Patch Selector Cards */}
        <div className="mt-4 grid grid-cols-1 gap-2.5 md:grid-cols-2 xl:grid-cols-4">
          {UPSTREAM_PATCHES.map((patch) => {
            const active = patch.id === selectedPatch.id;
            return (
              <button
                key={patch.id}
                type="button"
                onClick={() => setSelectedPatchId(patch.id)}
                className={`rounded-xl border p-3.5 text-left transition ${
                  active
                    ? 'border-indigo-500 bg-indigo-500/15 shadow-sm shadow-indigo-500/15'
                    : 'border-slate-800 bg-slate-950/70 hover:border-slate-700'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-xs font-bold text-indigo-300">{patch.id}</span>
                  <span className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                    @{patch.headSha}
                  </span>
                </div>
                <div className="mt-1.5 font-mono text-xs font-semibold text-slate-100">
                  {patch.repo}
                </div>
                <div className="mt-1 text-[11px] text-slate-400">{patch.issueRef}</div>
              </button>
            );
          })}
        </div>

        {/* Active Patch Details & Diff Viewer */}
        <div className="mt-4 rounded-xl border border-slate-800 bg-slate-950/80 p-4">
          <div className="flex flex-col gap-3 lg:flex-row lg:items-start lg:justify-between">
            <div className="space-y-1.5">
              <div className="flex flex-wrap items-center gap-2">
                <span className="rounded border border-indigo-500/40 bg-indigo-500/15 px-2 py-0.5 font-mono text-xs font-semibold text-indigo-300">
                  {selectedPatch.repo}@{selectedPatch.headSha}
                </span>
                <span className="rounded border border-violet-500/40 bg-violet-500/15 px-2 py-0.5 font-mono text-xs text-violet-300">
                  {selectedPatch.issueRef}
                </span>
                <span className="font-mono text-xs text-slate-400">{selectedPatch.fileName}</span>
              </div>
              <h3 className="text-sm font-semibold text-slate-100">{selectedPatch.title}</h3>
              <p className="text-xs leading-relaxed text-slate-300">{selectedPatch.summary}</p>
            </div>
            <button
              type="button"
              onClick={() => copyText(selectedPatch.diff, setCopiedDiff)}
              className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-indigo-500 hover:text-indigo-200"
            >
              {copiedDiff ? (
                <>
                  <Check className="h-3.5 w-3.5 text-emerald-400" /> Copied Diff
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" /> Copy Patch
                </>
              )}
            </button>
          </div>

          <div className="mt-3 flex items-center gap-2 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-3 py-2 font-mono text-xs text-emerald-300">
            <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
            <span className="break-all">{selectedPatch.verification}</span>
          </div>

          <div className="mt-3 max-h-[420px] overflow-auto rounded-lg border border-slate-800 bg-slate-950 font-mono text-[11px] leading-5">
            {diffLines.map((line, idx) => (
              <div key={idx} className={`flex px-3 ${diffLineStyle(line)}`}>
                <span className="mr-3 w-8 shrink-0 select-none text-right text-slate-600">
                  {idx + 1}
                </span>
                <span className="whitespace-pre">{line || ' '}</span>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Section B: Read-Only Stdio MCP Server Tool Catalog (7 Tools) */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/80 p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Server className="h-5 w-5 text-indigo-400" />
            <div>
              <h2 className="text-lg font-semibold text-slate-100">
                Read-Only Stdio MCP Server Tool Catalog ({MCP_SERVER_TOOLS.length} Tools)
              </h2>
              <p className="text-xs text-slate-400">
                Zero-dependency Python stdio MCP server (
                <code className="text-slate-300">python/mcp_server.py</code>) mirroring the
                in-browser TypeScript engine byte-for-byte.
              </p>
            </div>
          </div>
          <span className="inline-flex items-center gap-1.5 rounded-full border border-indigo-500/35 bg-indigo-500/10 px-3 py-1 font-mono text-xs text-indigo-300">
            <Terminal className="h-3.5 w-3.5" /> readOnlyHint: true
          </span>
        </div>

        <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
          {MCP_SERVER_TOOLS.map((tool) => (
            <div
              key={tool.name}
              className="rounded-lg border border-slate-800 bg-slate-950/75 p-3.5"
            >
              <div className="flex items-center justify-between gap-2">
                <code className="text-xs font-semibold text-indigo-300">{tool.name}</code>
                <span className="rounded border border-emerald-500/35 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-emerald-300">
                  READ-ONLY
                </span>
              </div>
              <p className="mt-2 text-xs leading-relaxed text-slate-400">{tool.description}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Section C: Live 60-Case Parity Evals */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/80 p-5">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <div className="flex items-center gap-2">
              <Fingerprint className="h-5 w-5 text-emerald-400" />
              <h2 className="text-lg font-semibold text-slate-100">
                Live 60-Case Browser Parity Evaluation Suite (
                <code className="text-sm text-indigo-300">evals/cases.json</code>)
              </h2>
            </div>
            <p className="mt-1 text-xs text-slate-400">
              Executed live in-browser via synchronous TypeScript SHA-256 &amp; canonical JSON;
              identical digest to <code className="text-slate-300">python/taskade_fde_engine.py</code>.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <span className="rounded-lg border border-emerald-500/35 bg-emerald-500/15 px-3 py-1.5 font-mono text-xs font-semibold text-emerald-300">
              {evalSuite.passed}/{evalSuite.total} PASSED · {evalSuite.failed} FAILED
            </span>
            <div className="flex items-center gap-2">
              <Filter className="h-4 w-4 text-slate-400" />
              <select
                aria-label="Filter evaluations by operation"
                value={opFilter}
                onChange={(e) => setOpFilter(e.target.value as 'all' | EvalOperation)}
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-200 focus:border-indigo-500 focus:outline-none"
              >
                {OPERATIONS.map((op) => (
                  <option key={op.value} value={op.value}>
                    {op.label}
                  </option>
                ))}
              </select>
            </div>
          </div>
        </div>

        {/* Full 64-char SHA-256 Parity Box */}
        <div className="mt-4 flex flex-col gap-2 rounded-lg border border-emerald-500/30 bg-slate-950/90 p-3.5 sm:flex-row sm:items-center sm:justify-between">
          <div className="min-w-0">
            <div className="text-[10px] font-semibold uppercase tracking-wider text-emerald-400">
              Canonical 60-Case Parity SHA-256 Digest (TS ↔ Python Byte-Identical)
            </div>
            <code className="mt-1 block break-all text-xs font-semibold text-emerald-200">
              {evalSuite.sha256}
            </code>
          </div>
          <button
            type="button"
            onClick={() => copyText(evalSuite.sha256, setCopiedHash)}
            className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-emerald-500 hover:text-emerald-200"
          >
            {copiedHash ? (
              <>
                <Check className="h-3.5 w-3.5 text-emerald-400" /> Copied Hash
              </>
            ) : (
              <>
                <Copy className="h-3.5 w-3.5" /> Copy SHA-256
              </>
            )}
          </button>
        </div>

        {/* 60-Case Table */}
        <div className="mt-4 max-h-[520px] overflow-auto rounded-lg border border-slate-800">
          <table className="w-full min-w-[700px] text-left text-xs">
            <thead className="sticky top-0 z-10 bg-slate-950 text-slate-400">
              <tr>
                <th className="px-3 py-2.5 font-medium">ID</th>
                <th className="px-3 py-2.5 font-medium">Operation</th>
                <th className="px-3 py-2.5 font-medium">Case Description</th>
                <th className="px-3 py-2.5 text-right font-medium">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80 bg-slate-950/40">
              {filteredOutcomes.map((outcome) => {
                const c = caseById.get(outcome.id);
                const expanded = expandedCaseId === outcome.id;
                return (
                  <tr
                    key={outcome.id}
                    onClick={() => setExpandedCaseId(expanded ? null : outcome.id)}
                    className="cursor-pointer transition hover:bg-slate-900/70"
                  >
                    <td className="px-3 py-2.5 align-top font-mono font-semibold text-indigo-300">
                      {outcome.id}
                    </td>
                    <td className="px-3 py-2.5 align-top">
                      <span className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-slate-300">
                        {outcome.operation}
                      </span>
                    </td>
                    <td className="px-3 py-2.5 align-top text-slate-200">
                      <div>{c?.description}</div>
                      {expanded && (
                        <div className="mt-2 grid grid-cols-1 gap-2 rounded-lg border border-slate-800 bg-slate-950 p-2.5 md:grid-cols-2">
                          <div>
                            <div className="text-[10px] font-semibold uppercase text-slate-400">
                              Expected Subset
                            </div>
                            <pre className="mt-1 max-h-40 overflow-auto text-[11px] text-emerald-300">
                              {JSON.stringify(c?.expect, null, 2)}
                            </pre>
                          </div>
                          <div>
                            <div className="text-[10px] font-semibold uppercase text-slate-400">
                              Live Engine Output
                            </div>
                            <pre className="mt-1 max-h-40 overflow-auto text-[11px] text-indigo-200">
                              {JSON.stringify(outcome.output, null, 2)}
                            </pre>
                          </div>
                        </div>
                      )}
                    </td>
                    <td className="px-3 py-2.5 text-right align-top">
                      {outcome.passed ? (
                        <span className="inline-flex items-center gap-1 rounded border border-emerald-500/35 bg-emerald-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-emerald-300">
                          <CheckCircle2 className="h-3 w-3" /> PASS
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 rounded border border-rose-500/35 bg-rose-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-rose-300">
                          <XCircle className="h-3 w-3" /> FAIL
                        </span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
