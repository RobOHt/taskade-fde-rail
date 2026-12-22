import { useMemo, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Clock,
  Copy,
  FileDiff,
  Fingerprint,
  GitCompare,
  Layers,
  Radar,
  ShieldCheck,
} from 'lucide-react';
import rawCases from '../evals/cases.json';
import { LIVE_AUDIT_DATE } from './data/liveAuditData.ts';
import { runEvalSuite, type EvalCase } from './engine/taskadeFdeEngine.ts';
import { AppKitTab } from './components/AppKitTab.tsx';
import { GenesisPreflightTab } from './components/GenesisPreflightTab.tsx';
import { OpenApiMcpTab } from './components/OpenApiMcpTab.tsx';
import { PatchesEvalsTab } from './components/PatchesEvalsTab.tsx';
import { WebhooksTemporalTab } from './components/WebhooksTemporalTab.tsx';

type TabId = 'app-kit' | 'genesis' | 'openapi-mcp' | 'webhooks-temporal' | 'patches-evals';

const TABS: Array<{ id: TabId; label: string; icon: typeof GitCompare }> = [
  { id: 'app-kit', label: 'App Kit Round-Trip', icon: GitCompare },
  { id: 'genesis', label: 'Genesis Pre-Flight', icon: ShieldCheck },
  { id: 'openapi-mcp', label: 'OpenAPI & MCP X-Ray', icon: Radar },
  { id: 'webhooks-temporal', label: 'Webhooks & Temporal', icon: Clock },
  { id: 'patches-evals', label: 'Patches & 60 Evals', icon: FileDiff },
];

const EVAL_CASES = rawCases as unknown as EvalCase[];

export function App() {
  const [activeTab, setActiveTab] = useState<TabId>('app-kit');
  const [showFullHash, setShowFullHash] = useState(false);
  const [copiedHash, setCopiedHash] = useState(false);

  const evalSuite = useMemo(() => runEvalSuite(EVAL_CASES), []);

  const handleCopyHash = () => {
    navigator.clipboard?.writeText(evalSuite.sha256).then(() => {
      setCopiedHash(true);
      setTimeout(() => setCopiedHash(false), 1800);
    });
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      {/* Sticky Header & KPI Strip */}
      <header className="sticky top-0 z-30 border-b border-slate-800/90 bg-slate-950/95 backdrop-blur-md">
        <div className="mx-auto max-w-7xl px-4 pt-4 sm:px-6 lg:px-8">
          <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
            {/* Brand & Subtitle */}
            <div className="flex items-start gap-3">
              <div className="mt-0.5 flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-indigo-500/40 bg-indigo-500/15 text-indigo-400 shadow-sm shadow-indigo-500/20">
                <Layers className="h-5 w-5" />
              </div>
              <div>
                <h1 className="text-xl font-bold tracking-tight text-slate-50">
                  Taskade FDE Rail
                </h1>
                <p className="text-xs text-slate-400">
                  Forward-Deployed Verification Workbench · Live Taskade Genesis, App Kit, OpenAPI
                  v1/v2 &amp; MCP Audit ({LIVE_AUDIT_DATE})
                </p>
              </div>
            </div>

            {/* Live KPI Pills */}
            <div className="flex flex-wrap items-center gap-2">
              <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/40 bg-emerald-500/15 px-3 py-1 font-mono text-xs font-semibold text-emerald-300">
                <CheckCircle2 className="h-3.5 w-3.5" />
                {evalSuite.passed}/{evalSuite.total} Evals Passing
              </span>

              <div className="relative">
                <button
                  type="button"
                  onClick={() => setShowFullHash((prev) => !prev)}
                  title={`Full 64-char SHA-256 parity digest: ${evalSuite.sha256}`}
                  className="inline-flex items-center gap-1.5 rounded-full border border-indigo-500/40 bg-indigo-500/15 px-3 py-1 font-mono text-xs font-medium text-indigo-200 transition hover:bg-indigo-500/25"
                >
                  <Fingerprint className="h-3.5 w-3.5 text-indigo-400" />
                  <span>SHA-256: {evalSuite.sha256.slice(0, 12)}…</span>
                </button>

                {showFullHash && (
                  <div className="absolute right-0 mt-2 w-80 rounded-xl border border-slate-700 bg-slate-900 p-3 shadow-2xl sm:w-96">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[10px] font-semibold uppercase tracking-wider text-indigo-300">
                        60-Case Canonical Parity SHA-256
                      </span>
                      <button
                        type="button"
                        onClick={handleCopyHash}
                        className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-950 px-2 py-0.5 text-[11px] text-slate-200 hover:border-indigo-500"
                      >
                        {copiedHash ? (
                          <>
                            <Check className="h-3 w-3 text-emerald-400" /> Copied
                          </>
                        ) : (
                          <>
                            <Copy className="h-3 w-3" /> Copy
                          </>
                        )}
                      </button>
                    </div>
                    <code className="mt-1.5 block break-all rounded-md border border-slate-800 bg-slate-950 p-2 text-[11px] text-emerald-300">
                      {evalSuite.sha256}
                    </code>
                  </div>
                )}
              </div>

              <span className="inline-flex items-center gap-1.5 rounded-full border border-violet-500/35 bg-violet-500/15 px-3 py-1 font-mono text-xs font-medium text-violet-200">
                4 Verified Upstream Patches
              </span>

              <span className="inline-flex items-center gap-1.5 rounded-full border border-slate-700 bg-slate-900 px-3 py-1 font-mono text-xs text-slate-300">
                64 v1 · 67 v2 · 73 MCP Tools
              </span>
            </div>
          </div>

          {/* 5-Tab Top Navigation Bar */}
          <nav
            aria-label="Workbench Views"
            role="tablist"
            className="mt-4 flex gap-1.5 overflow-x-auto pb-3"
          >
            {TABS.map((tab) => {
              const Icon = tab.icon;
              const active = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  data-testid={`tab-${tab.id}`}
                  onClick={() => setActiveTab(tab.id)}
                  className={`inline-flex shrink-0 items-center gap-2 rounded-lg border px-4 py-2 text-sm font-medium transition ${
                    active
                      ? 'border-indigo-500/70 bg-indigo-500/20 text-indigo-100 shadow-sm shadow-indigo-500/20'
                      : 'border-transparent bg-slate-900/50 text-slate-400 hover:border-slate-800 hover:bg-slate-900 hover:text-slate-200'
                  }`}
                >
                  <Icon className={`h-4 w-4 ${active ? 'text-indigo-300' : 'text-slate-500'}`} />
                  <span>{tab.label}</span>
                </button>
              );
            })}
          </nav>
        </div>
      </header>

      {/* Main Content */}
      <main className="mx-auto max-w-7xl px-4 py-6 sm:px-6 lg:px-8">
        {activeTab === 'app-kit' && <AppKitTab />}
        {activeTab === 'genesis' && <GenesisPreflightTab />}
        {activeTab === 'openapi-mcp' && <OpenApiMcpTab />}
        {activeTab === 'webhooks-temporal' && <WebhooksTemporalTab />}
        {activeTab === 'patches-evals' && (
          <PatchesEvalsTab evalSuite={evalSuite} evalCases={EVAL_CASES} />
        )}
      </main>

      {/* Subtle Footer */}
      <footer className="border-t border-slate-900 py-5 text-center text-xs text-slate-500">
        Taskade FDE Rail · Deterministic TS/Python Dual-Runtime Verification Workbench · Zero
        External Runtime Calls
      </footer>
    </div>
  );
}

export default App;
