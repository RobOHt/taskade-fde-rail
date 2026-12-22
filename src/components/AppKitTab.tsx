import { useMemo, useState } from 'react';
import {
  AlertOctagon,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  GitCompare,
  Layers,
  ShieldAlert,
  Sparkles,
  XCircle,
} from 'lucide-react';
import { BUNDLE_PRESETS } from '../data/liveAuditData.ts';
import {
  auditBundleRoundtrip,
  type BundleRoundtripFinding,
  type TaskadePlan,
} from '../engine/taskadeFdeEngine.ts';

type PresetKey = keyof typeof BUNDLE_PRESETS;

const PLANS: Array<{ id: TaskadePlan; label: string }> = [
  { id: 'free', label: 'Free' },
  { id: 'starter', label: 'Starter' },
  { id: 'pro', label: 'Pro' },
  { id: 'business', label: 'Business' },
];

const PRESET_BUTTONS: Array<{ key: PresetKey; shortLabel: string }> = [
  { key: 'issue9Repro', shortLabel: 'Issue #9: 6-Item Workspace' },
  { key: 'freePlanMediaGate', shortLabel: 'Free Plan + JSON Media 400/402' },
  { key: 'cycleAndBadRole', shortLabel: 'Cycle + Oversized Role' },
];

function FindingRow({ finding }: { finding: BundleRoundtripFinding }) {
  const styles =
    finding.severity === 'error'
      ? 'border-rose-500/30 bg-rose-500/10 text-rose-200'
      : finding.severity === 'warning'
        ? 'border-amber-500/30 bg-amber-500/10 text-amber-200'
        : 'border-slate-700 bg-slate-800/60 text-slate-300';

  const badge =
    finding.severity === 'error'
      ? 'bg-rose-500/20 text-rose-300 border-rose-500/40'
      : finding.severity === 'warning'
        ? 'bg-amber-500/20 text-amber-300 border-amber-500/40'
        : 'bg-slate-700 text-slate-300 border-slate-600';

  return (
    <div className={`rounded-lg border px-3 py-2.5 text-xs ${styles}`}>
      <div className="flex flex-wrap items-center gap-2">
        <span className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase ${badge}`}>
          {finding.code}
        </span>
        <span className="font-mono text-[11px] text-slate-300">item: {finding.itemId}</span>
      </div>
      <p className="mt-1.5 leading-relaxed">{finding.message}</p>
    </div>
  );
}

export function AppKitTab() {
  const [presetKey, setPresetKey] = useState<PresetKey>('issue9Repro');
  const initial = BUNDLE_PRESETS.issue9Repro.input;

  const [targetPlan, setTargetPlan] = useState<TaskadePlan>(initial.targetPlan);
  const [exportFromPlan, setExportFromPlan] = useState<TaskadePlan>(
    initial.exportFromPlan ?? 'pro',
  );
  const [transport, setTransport] = useState<'json' | 'tsk'>(initial.transport);
  const [keepDemoFiles, setKeepDemoFiles] = useState<boolean>(
    initial.keepDemoFiles !== false,
  );

  const preset = BUNDLE_PRESETS[presetKey];

  const handleSelectPreset = (key: PresetKey) => {
    const next = BUNDLE_PRESETS[key].input;
    setPresetKey(key);
    setTargetPlan(next.targetPlan);
    setExportFromPlan(next.exportFromPlan ?? 'pro');
    setTransport(next.transport);
    setKeepDemoFiles(next.keepDemoFiles !== false);
  };

  const headResult = useMemo(
    () =>
      auditBundleRoundtrip({
        ...preset.input,
        mode: 'head',
        targetPlan,
        exportFromPlan,
        transport,
        keepDemoFiles,
      }),
    [preset, targetPlan, exportFromPlan, transport, keepDemoFiles],
  );

  const patchedResult = useMemo(
    () =>
      auditBundleRoundtrip({
        ...preset.input,
        mode: 'patched',
        targetPlan,
        exportFromPlan,
        transport,
        keepDemoFiles,
      }),
    [preset, targetPlan, exportFromPlan, transport, keepDemoFiles],
  );

  const itemIds = useMemo(() => Object.keys(preset.input.items).sort(), [preset]);

  return (
    <div className="space-y-6">
      {/* Control Strip */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/80 p-5">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
          <div>
            <div className="flex items-center gap-2">
              <GitCompare className="h-5 w-5 text-indigo-400" />
              <h2 className="text-lg font-semibold text-slate-100">
                App Kit Round-Trip Compiler{' '}
                <code className="rounded bg-slate-800 px-1.5 py-0.5 text-sm font-medium text-indigo-300">
                  taskade/app-kit-template#9
                </code>
              </h2>
            </div>
            <p className="mt-1 text-sm text-slate-400">{preset.description}</p>
          </div>
          <div className="flex flex-wrap gap-2">
            {PRESET_BUTTONS.map((btn) => {
              const active = presetKey === btn.key;
              return (
                <button
                  key={btn.key}
                  type="button"
                  onClick={() => handleSelectPreset(btn.key)}
                  className={`rounded-lg border px-3.5 py-2 text-xs font-medium transition ${
                    active
                      ? 'border-indigo-500 bg-indigo-500/20 text-indigo-200 shadow-sm shadow-indigo-500/20'
                      : 'border-slate-700 bg-slate-950/60 text-slate-300 hover:border-slate-600 hover:text-slate-100'
                  }`}
                >
                  {btn.shortLabel}
                </button>
              );
            })}
          </div>
        </div>

        {/* Interactive Parameters */}
        <div className="mt-5 grid grid-cols-1 gap-4 border-t border-slate-800 pt-5 md:grid-cols-2 xl:grid-cols-4">
          {/* Target Plan */}
          <div>
            <label className="block text-xs font-medium uppercase tracking-wider text-slate-400">
              Target Import Plan
            </label>
            <div className="mt-2 grid grid-cols-4 gap-1.5">
              {PLANS.map((p) => (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => setTargetPlan(p.id)}
                  className={`rounded-md border px-2 py-1.5 text-xs font-medium transition ${
                    targetPlan === p.id
                      ? 'border-indigo-500 bg-indigo-500/20 text-indigo-200'
                      : 'border-slate-800 bg-slate-950 text-slate-400 hover:border-slate-700 hover:text-slate-200'
                  }`}
                >
                  {p.label}
                </button>
              ))}
            </div>
          </div>

          {/* Export-From Plan */}
          <div>
            <label className="block text-xs font-medium uppercase tracking-wider text-slate-400">
              Export-From Plan
            </label>
            <div className="mt-2 grid grid-cols-4 gap-1.5">
              {PLANS.map((p) => (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => setExportFromPlan(p.id)}
                  className={`rounded-md border px-2 py-1.5 text-xs font-medium transition ${
                    exportFromPlan === p.id
                      ? 'border-indigo-500 bg-indigo-500/20 text-indigo-200'
                      : 'border-slate-800 bg-slate-950 text-slate-400 hover:border-slate-700 hover:text-slate-200'
                  }`}
                >
                  {p.label}
                </button>
              ))}
            </div>
          </div>

          {/* Transport Toggle */}
          <div>
            <label className="block text-xs font-medium uppercase tracking-wider text-slate-400">
              Bundle Transport
            </label>
            <div className="mt-2 grid grid-cols-2 gap-1.5">
              {(['json', 'tsk'] as const).map((t) => (
                <button
                  key={t}
                  type="button"
                  onClick={() => setTransport(t)}
                  className={`rounded-md border px-3 py-1.5 font-mono text-xs font-semibold uppercase transition ${
                    transport === t
                      ? 'border-indigo-500 bg-indigo-500/20 text-indigo-200'
                      : 'border-slate-800 bg-slate-950 text-slate-400 hover:border-slate-700 hover:text-slate-200'
                  }`}
                >
                  {t === 'json' ? 'JSON API' : '.tsk / ZIP'}
                </button>
              ))}
            </div>
          </div>

          {/* Demo Files Checkbox */}
          <div className="flex flex-col justify-center">
            <label className="block text-xs font-medium uppercase tracking-wider text-slate-400">
              Template Workspace Hygiene
            </label>
            <label className="mt-2 flex cursor-pointer items-center gap-2.5 rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2 text-xs text-slate-200 hover:border-slate-700">
              <input
                type="checkbox"
                checked={keepDemoFiles}
                onChange={(e) => setKeepDemoFiles(e.target.checked)}
                className="h-4 w-4 rounded border-slate-700 bg-slate-900 accent-indigo-500"
              />
              <span>Keep 7 template demo files</span>
            </label>
          </div>
        </div>
      </section>

      {/* Side-by-Side HEAD vs Patched Cards */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        {/* HEAD (503e574) */}
        <article className="flex flex-col rounded-xl border border-rose-500/30 bg-slate-900/80 p-5">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-4">
            <div>
              <div className="flex items-center gap-2">
                <XCircle className="h-5 w-5 text-rose-400" />
                <h3 className="text-base font-semibold text-slate-100">
                  HEAD (<code className="text-rose-300">503e574</code>) — Upstream Unpatched
                </h3>
              </div>
              <p className="mt-1 text-xs text-slate-400">
                Simulates <code className="text-slate-300">export.ts → assemble.ts → validate.ts</code>{' '}
                on unmodified <code className="text-slate-300">app-kit-template</code>.
              </p>
            </div>
            <span className="rounded-full border border-rose-500/40 bg-rose-500/15 px-3 py-1 font-mono text-xs font-semibold text-rose-300">
              CORRUPTED ROUND-TRIP
            </span>
          </div>

          {/* False-Positive Callout */}
          {headResult.headValidatorClaimedPass && (
            <div className="mt-4 flex items-start gap-3 rounded-lg border border-amber-500/40 bg-amber-500/10 p-3.5">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
              <div className="text-xs leading-relaxed text-amber-100">
                <span className="font-semibold text-amber-300">
                  HEAD validate.ts claimed PASS!
                </span>{' '}
                Upstream <code className="text-amber-200">validate.ts</code> inspects only surface
                JSON shape and returns exit code 0 even while IDs are mutated,{' '}
                {headResult.droppedItems.length} item(s) vanish, and {headResult.demoItemsInjected}{' '}
                stale template demo items pollute the output.
              </div>
            </div>
          )}

          {/* Metrics Grid */}
          <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className="rounded-lg border border-slate-800 bg-slate-950/80 p-3">
              <div className="text-[11px] text-slate-400">ID Drift Count</div>
              <div className="mt-1 font-mono text-xl font-bold text-rose-400">
                {headResult.idDriftCount}
              </div>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/80 p-3">
              <div className="text-[11px] text-slate-400">Items In → Out</div>
              <div className="mt-1 font-mono text-xl font-bold text-slate-100">
                {headResult.itemCountIn} <span className="text-slate-500">→</span>{' '}
                <span className="text-rose-300">{headResult.itemCountOut}</span>
              </div>
              {headResult.demoItemsInjected > 0 && (
                <div className="mt-0.5 text-[10px] text-amber-300">
                  +{headResult.demoItemsInjected} demo files
                </div>
              )}
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/80 p-3">
              <div className="text-[11px] text-slate-400">Dropped Items</div>
              <div className="mt-1 font-mono text-xl font-bold text-rose-400">
                {headResult.droppedItems.length}
              </div>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/80 p-3">
              <div className="text-[11px] text-slate-400">Broken Links</div>
              <div className="mt-1 font-mono text-xl font-bold text-rose-400">
                {headResult.brokenLinks.length}
              </div>
            </div>
          </div>

          {/* Rank Order Indicator */}
          <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs">
            <span className="text-slate-400">Lexicographic Rank Stability:</span>
            {headResult.rankOrderValid ? (
              <span className="font-mono text-slate-300">OK (&le;10 items emitted)</span>
            ) : (
              <span className="font-mono font-semibold text-amber-300">
                INVERTED (&quot;a10&quot; sorts before &quot;a2&quot;)
              </span>
            )}
          </div>

          {/* ID Mutation Table */}
          <div className="mt-4">
            <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              ID Mutation &amp; Preservation Map
            </h4>
            <div className="mt-2 overflow-hidden rounded-lg border border-slate-800">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-950 text-slate-400">
                  <tr>
                    <th className="px-3 py-2 font-medium">Original ID</th>
                    <th className="px-3 py-2 font-medium">Type</th>
                    <th className="px-3 py-2 font-medium">HEAD Output</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80 bg-slate-950/40 font-mono">
                  {itemIds.map((id) => {
                    const item = preset.input.items[id];
                    const mapped = headResult.idMap[id];
                    const dropped = !mapped;
                    return (
                      <tr key={id}>
                        <td className="px-3 py-2 text-slate-200">{id}</td>
                        <td className="px-3 py-2 text-[11px] text-slate-400">
                          {item.type.replace('space-bundle-', '').replace('-item', '')}
                          {item.appFormat ? ` (${item.appFormat})` : ''}
                        </td>
                        <td className="px-3 py-2">
                          {dropped ? (
                            <span className="rounded bg-rose-500/20 px-1.5 py-0.5 text-[11px] font-semibold text-rose-300">
                              SILENTLY DROPPED
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1.5 text-rose-300">
                              <span className="text-slate-500">{id}</span>
                              <ArrowRight className="h-3 w-3 text-rose-400" />
                              <span className="font-semibold">{mapped}</span>
                            </span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>

          {/* HEAD Findings */}
          <div className="mt-4 flex-1">
            <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              HEAD Failure Diagnostics ({headResult.findings.length})
            </h4>
            <div className="mt-2 max-h-72 space-y-2 overflow-y-auto pr-1">
              {headResult.findings.map((f, idx) => (
                <FindingRow key={`${f.code}-${f.itemId}-${idx}`} finding={f} />
              ))}
            </div>
          </div>
        </article>

        {/* Patched Mode */}
        <article
          className={`flex flex-col rounded-xl border bg-slate-900/80 p-5 ${
            patchedResult.ok ? 'border-emerald-500/30' : 'border-amber-500/40'
          }`}
        >
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-4">
            <div>
              <div className="flex items-center gap-2">
                {patchedResult.ok ? (
                  <CheckCircle2 className="h-5 w-5 text-emerald-400" />
                ) : (
                  <ShieldAlert className="h-5 w-5 text-amber-400" />
                )}
                <h3 className="text-base font-semibold text-slate-100">
                  Patched (<code className="text-emerald-300">PATCH-01</code>) — Lossless Pre-Flight
                </h3>
              </div>
              <p className="mt-1 text-xs text-slate-400">
                Preserves exact IDs, ranks, Format 1.1 apps, teams, DAG order &amp; blocks 400/402
                pre-deploy.
              </p>
            </div>
            <span
              className={`rounded-full border px-3 py-1 font-mono text-xs font-semibold ${
                patchedResult.ok
                  ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                  : 'border-amber-500/40 bg-amber-500/15 text-amber-300'
              }`}
            >
              {patchedResult.ok ? 'ROUND-TRIP VERIFIED' : 'PRE-FLIGHT BLOCKED'}
            </span>
          </div>

          {/* Metrics Grid */}
          <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className="rounded-lg border border-slate-800 bg-slate-950/80 p-3">
              <div className="text-[11px] text-slate-400">ID Drift Count</div>
              <div className="mt-1 font-mono text-xl font-bold text-emerald-400">
                {patchedResult.idDriftCount}
              </div>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/80 p-3">
              <div className="text-[11px] text-slate-400">Items In → Out</div>
              <div className="mt-1 font-mono text-xl font-bold text-slate-100">
                {patchedResult.itemCountIn} <span className="text-slate-500">→</span>{' '}
                <span
                  className={
                    patchedResult.itemCountOut === patchedResult.itemCountIn
                      ? 'text-emerald-400'
                      : 'text-amber-300'
                  }
                >
                  {patchedResult.itemCountOut}
                </span>
              </div>
              <div className="mt-0.5 text-[10px] text-emerald-300">0 demo files leaked</div>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/80 p-3">
              <div className="text-[11px] text-slate-400">Dropped Items</div>
              <div
                className={`mt-1 font-mono text-xl font-bold ${
                  patchedResult.droppedItems.length === 0 ? 'text-emerald-400' : 'text-rose-400'
                }`}
              >
                {patchedResult.droppedItems.length}
              </div>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/80 p-3">
              <div className="text-[11px] text-slate-400">Broken Links</div>
              <div
                className={`mt-1 font-mono text-xl font-bold ${
                  patchedResult.brokenLinks.length === 0 ? 'text-emerald-400' : 'text-rose-400'
                }`}
              >
                {patchedResult.brokenLinks.length}
              </div>
            </div>
          </div>

          {/* Patched Topological Import Order DAG */}
          <div className="mt-4 rounded-lg border border-slate-800 bg-slate-950/80 p-3.5">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-indigo-300">
                <Layers className="h-3.5 w-3.5" />
                Patched Topological Import Order (Kahn&apos;s DAG)
              </div>
              <span className="font-mono text-[11px] text-slate-400">
                {patchedResult.topologicalOrder.length}/{patchedResult.itemCountOut} resolved
              </span>
            </div>
            {patchedResult.topologicalOrder.length === patchedResult.itemCountOut &&
            patchedResult.topologicalOrder.length > 0 ? (
              <div className="mt-3 flex flex-wrap items-center gap-1.5">
                {patchedResult.topologicalOrder.map((nodeId, idx) => (
                  <div key={nodeId} className="inline-flex items-center gap-1.5">
                    <span className="inline-flex items-center gap-1.5 rounded-md border border-indigo-500/35 bg-indigo-500/15 px-2.5 py-1 font-mono text-xs text-indigo-200">
                      <span className="text-[10px] text-indigo-400">{idx + 1}.</span>
                      {nodeId}
                    </span>
                    {idx < patchedResult.topologicalOrder.length - 1 && (
                      <ArrowRight className="h-3.5 w-3.5 text-slate-600" />
                    )}
                  </div>
                ))}
              </div>
            ) : (
              <div className="mt-2.5 flex items-center gap-2 rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
                <AlertOctagon className="h-4 w-4 shrink-0 text-rose-400" />
                <span>
                  Cycle detected in <code>dependsOn</code> — topological import order halted before
                  deploy.
                </span>
              </div>
            )}
          </div>

          {/* Exact ID Preservation Summary */}
          <div className="mt-4">
            <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Patched ID Fidelity (Zero Drift)
            </h4>
            <div className="mt-2 flex flex-wrap gap-1.5">
              {itemIds.map((id) => {
                const kept = Boolean(patchedResult.idMap[id]);
                return (
                  <span
                    key={id}
                    className={`rounded-md border px-2 py-1 font-mono text-xs ${
                      kept
                        ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                        : 'border-rose-500/30 bg-rose-500/10 text-rose-300 line-through'
                    }`}
                  >
                    {id}
                  </span>
                );
              })}
            </div>
          </div>

          {/* Patched Findings */}
          <div className="mt-4 flex-1">
            <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Patched Pre-Flight Findings ({patchedResult.findings.length})
            </h4>
            {patchedResult.findings.length === 0 ? (
              <div className="mt-2 flex items-center gap-3 rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-4 text-xs text-emerald-200">
                <Sparkles className="h-4 w-4 shrink-0 text-emerald-400" />
                <span>
                  Zero errors or warnings. All {patchedResult.itemCountOut} items preserve exact IDs,
                  zero-padded ranks, Format 1.1 apps, agent team roles, and pass {targetPlan} plan
                  quotas via <code className="font-semibold">{transport}</code> transport.
                </span>
              </div>
            ) : (
              <div className="mt-2 max-h-72 space-y-2 overflow-y-auto pr-1">
                {patchedResult.findings.map((f, idx) => (
                  <FindingRow key={`${f.code}-${f.itemId}-${idx}`} finding={f} />
                ))}
              </div>
            )}
          </div>
        </article>
      </div>
    </div>
  );
}
