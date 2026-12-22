import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Eye,
  Lock,
  ShieldAlert,
  ShieldCheck,
  Wrench,
} from 'lucide-react';
import { GENESIS_PRESETS } from '../data/liveAuditData.ts';
import {
  preflightGenesisApp,
  type GenesisPreflightInput,
  type PreflightFinding,
} from '../engine/taskadeFdeEngine.ts';

type GenesisPresetKey = keyof typeof GENESIS_PRESETS;

const AUDIENCES: Array<{
  id: GenesisPreflightInput['audience'];
  label: string;
}> = [
  { id: 'client_portal', label: 'Client Portal' },
  { id: 'internal_staff', label: 'Internal Staff' },
  { id: 'public_community', label: 'Public Community' },
];

function severityBadge(sev: PreflightFinding['severity']) {
  switch (sev) {
    case 'critical':
      return 'border-rose-500/40 bg-rose-500/15 text-rose-300';
    case 'high':
      return 'border-amber-500/40 bg-amber-500/15 text-amber-300';
    case 'medium':
      return 'border-indigo-500/40 bg-indigo-500/15 text-indigo-300';
    case 'low':
      return 'border-slate-700 bg-slate-800 text-slate-300';
  }
}

function skillBadgeStyle(skill: string) {
  switch (skill) {
    case 'taskade-secure-app':
      return 'border-rose-500/35 bg-rose-500/10 text-rose-300';
    case 'taskade-fix-app':
      return 'border-indigo-500/35 bg-indigo-500/10 text-indigo-300';
    case 'taskade-fix-flows':
      return 'border-amber-500/35 bg-amber-500/10 text-amber-300';
    case 'taskade-publish-app':
      return 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300';
    default:
      return 'border-violet-500/35 bg-violet-500/10 text-violet-300';
  }
}

export function GenesisPreflightTab() {
  const [presetKey, setPresetKey] = useState<GenesisPresetKey>('leakyPortal');
  const initial = GENESIS_PRESETS.leakyPortal.input;

  const [audience, setAudience] = useState<GenesisPreflightInput['audience']>(initial.audience);
  const [signupMode, setSignupMode] = useState<'open' | 'invite'>(initial.signupMode);
  const [privateEntriesEnabled, setPrivateEntriesEnabled] = useState<boolean>(
    initial.privateEntriesEnabled,
  );
  const [twoAccountTested, setTwoAccountTested] = useState<boolean>(initial.twoAccountTested);
  const [hasTskBackup, setHasTskBackup] = useState<boolean>(initial.hasTskBackup);
  const [hasManualFirstScreenAction, setHasManualFirstScreenAction] = useState<boolean>(
    initial.hasManualFirstScreenAction,
  );
  const [crossAppBleed, setCrossAppBleed] = useState<boolean>(
    initial.openSignupOtherApps.length > 0,
  );

  const preset = GENESIS_PRESETS[presetKey];

  const handleSelectPreset = (key: GenesisPresetKey) => {
    const next = GENESIS_PRESETS[key].input;
    setPresetKey(key);
    setAudience(next.audience);
    setSignupMode(next.signupMode);
    setPrivateEntriesEnabled(next.privateEntriesEnabled);
    setTwoAccountTested(next.twoAccountTested);
    setHasTskBackup(next.hasTskBackup);
    setHasManualFirstScreenAction(next.hasManualFirstScreenAction);
    setCrossAppBleed(next.openSignupOtherApps.length > 0);
  };

  const result = useMemo(
    () =>
      preflightGenesisApp({
        ...preset.input,
        audience,
        signupMode,
        privateEntriesEnabled,
        twoAccountTested,
        hasTskBackup,
        hasManualFirstScreenAction,
        openSignupOtherApps: crossAppBleed ? ['BookingApp'] : [],
      }),
    [
      preset,
      audience,
      signupMode,
      privateEntriesEnabled,
      twoAccountTested,
      hasTskBackup,
      hasManualFirstScreenAction,
      crossAppBleed,
    ],
  );

  const gdfLayers = [
    { label: 'Import Graph', sub: 'Missing JSX imports', count: result.gdfCounts.importGraph },
    { label: 'Registry Drift', sub: 'Nav / route mismatches', count: result.gdfCounts.registryDrift },
    { label: 'Schema Drift', sub: 'Field / enum / desync', count: result.gdfCounts.schemaDrift },
    {
      label: 'Namespace Collision',
      sub: 'Local shadows import',
      count: result.gdfCounts.namespaceCollision,
    },
  ];

  return (
    <div className="space-y-6">
      {/* Big Status Banner */}
      <section
        className={`flex flex-col gap-4 rounded-xl border p-5 lg:flex-row lg:items-center lg:justify-between ${
          result.launchReady
            ? 'border-emerald-500/40 bg-emerald-500/10'
            : 'border-rose-500/40 bg-rose-500/10'
        }`}
      >
        <div className="flex items-start gap-3.5">
          {result.launchReady ? (
            <ShieldCheck className="mt-0.5 h-8 w-8 shrink-0 text-emerald-400" />
          ) : (
            <ShieldAlert className="mt-0.5 h-8 w-8 shrink-0 text-rose-400" />
          )}
          <div>
            <div className="flex flex-wrap items-center gap-2.5">
              <span
                className={`font-mono text-xl font-bold tracking-tight ${
                  result.launchReady ? 'text-emerald-300' : 'text-rose-300'
                }`}
              >
                {result.launchReady ? 'LAUNCH READY' : 'LAUNCH BLOCKED'}
              </span>
              <span className="rounded-md border border-slate-700 bg-slate-950/70 px-2.5 py-0.5 font-mono text-xs text-slate-300">
                {result.appName}
              </span>
            </div>
            <p className="mt-1 text-sm text-slate-300">
              {result.launchReady
                ? 'Zero critical or high blockers across GDF static layers, access isolation, sample hygiene, and .tsk backup gates.'
                : `${result.severityCounts.critical} critical and ${result.severityCounts.high} high findings must be resolved before publishing.`}
            </p>
          </div>
        </div>

        {/* Severity Breakdown */}
        <div className="grid grid-cols-4 gap-2">
          <div className="rounded-lg border border-rose-500/30 bg-slate-950/80 px-3 py-2 text-center">
            <div className="text-[10px] font-semibold uppercase text-rose-300">Critical</div>
            <div className="mt-0.5 font-mono text-lg font-bold text-rose-400">
              {result.severityCounts.critical}
            </div>
          </div>
          <div className="rounded-lg border border-amber-500/30 bg-slate-950/80 px-3 py-2 text-center">
            <div className="text-[10px] font-semibold uppercase text-amber-300">High</div>
            <div className="mt-0.5 font-mono text-lg font-bold text-amber-400">
              {result.severityCounts.high}
            </div>
          </div>
          <div className="rounded-lg border border-indigo-500/30 bg-slate-950/80 px-3 py-2 text-center">
            <div className="text-[10px] font-semibold uppercase text-indigo-300">Medium</div>
            <div className="mt-0.5 font-mono text-lg font-bold text-indigo-300">
              {result.severityCounts.medium}
            </div>
          </div>
          <div className="rounded-lg border border-slate-700 bg-slate-950/80 px-3 py-2 text-center">
            <div className="text-[10px] font-semibold uppercase text-slate-400">Low</div>
            <div className="mt-0.5 font-mono text-lg font-bold text-slate-300">
              {result.severityCounts.low}
            </div>
          </div>
        </div>
      </section>

      {/* Preset Switcher & Interactive Launch-Gate Controls */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/80 p-5">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-center gap-2">
            <Lock className="h-5 w-5 text-indigo-400" />
            <h2 className="text-base font-semibold text-slate-100">
              Genesis Pre-Flight Controls (GDF + Security + Publish Gate)
            </h2>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => handleSelectPreset('leakyPortal')}
              className={`rounded-lg border px-3.5 py-2 text-xs font-medium transition ${
                presetKey === 'leakyPortal'
                  ? 'border-rose-500/70 bg-rose-500/15 text-rose-200'
                  : 'border-slate-700 bg-slate-950 text-slate-300 hover:border-slate-600'
              }`}
            >
              Leaky Client Portal
            </button>
            <button
              type="button"
              onClick={() => handleSelectPreset('hardenedPortal')}
              className={`rounded-lg border px-3.5 py-2 text-xs font-medium transition ${
                presetKey === 'hardenedPortal'
                  ? 'border-emerald-500/70 bg-emerald-500/15 text-emerald-200'
                  : 'border-slate-700 bg-slate-950 text-slate-300 hover:border-slate-600'
              }`}
            >
              Launch-Ready Hardened Portal
            </button>
          </div>
        </div>

        <div className="mt-5 grid grid-cols-1 gap-4 border-t border-slate-800 pt-5 lg:grid-cols-2">
          {/* Audience */}
          <div>
            <label className="block text-xs font-medium uppercase tracking-wider text-slate-400">
              App Audience
            </label>
            <div className="mt-2 grid grid-cols-3 gap-2">
              {AUDIENCES.map((aud) => (
                <button
                  key={aud.id}
                  type="button"
                  onClick={() => setAudience(aud.id)}
                  className={`rounded-lg border px-3 py-2 text-xs font-medium transition ${
                    audience === aud.id
                      ? 'border-indigo-500 bg-indigo-500/20 text-indigo-200'
                      : 'border-slate-800 bg-slate-950 text-slate-400 hover:border-slate-700 hover:text-slate-200'
                  }`}
                >
                  {aud.label}
                </button>
              ))}
            </div>
          </div>

          {/* Sign-up Mode */}
          <div>
            <label className="block text-xs font-medium uppercase tracking-wider text-slate-400">
              Publish &gt; Who Can Open It (Sign-up Mode)
            </label>
            <div className="mt-2 grid grid-cols-2 gap-2">
              <button
                type="button"
                onClick={() => setSignupMode('open')}
                className={`rounded-lg border px-3 py-2 text-xs font-medium transition ${
                  signupMode === 'open'
                    ? 'border-rose-500/60 bg-rose-500/15 text-rose-200'
                    : 'border-slate-800 bg-slate-950 text-slate-400 hover:border-slate-700 hover:text-slate-200'
                }`}
              >
                Open Sign-up (<code className="font-mono">open</code>)
              </button>
              <button
                type="button"
                onClick={() => setSignupMode('invite')}
                className={`rounded-lg border px-3 py-2 text-xs font-medium transition ${
                  signupMode === 'invite'
                    ? 'border-emerald-500/60 bg-emerald-500/15 text-emerald-200'
                    : 'border-slate-800 bg-slate-950 text-slate-400 hover:border-slate-700 hover:text-slate-200'
                }`}
              >
                Invite Only (<code className="font-mono">invite</code>)
              </button>
            </div>
          </div>
        </div>

        {/* Boolean Launch-Gate Toggles */}
        <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-5">
          {[
            {
              label: 'Private Entries Enabled',
              checked: privateEntriesEnabled,
              onChange: setPrivateEntriesEnabled,
            },
            {
              label: 'Two-Account Isolation Tested',
              checked: twoAccountTested,
              onChange: setTwoAccountTested,
            },
            {
              label: '.tsk Full Backup Recorded',
              checked: hasTskBackup,
              onChange: setHasTskBackup,
            },
            {
              label: 'Manual First-Screen Action (createNode)',
              checked: hasManualFirstScreenAction,
              onChange: setHasManualFirstScreenAction,
            },
            {
              label: 'Cross-App Open Sign-up Bleed (BookingApp)',
              checked: crossAppBleed,
              onChange: setCrossAppBleed,
            },
          ].map((toggle) => (
            <label
              key={toggle.label}
              className="flex cursor-pointer items-center gap-2.5 rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2.5 text-xs text-slate-200 transition hover:border-slate-700"
            >
              <input
                type="checkbox"
                checked={toggle.checked}
                onChange={(e) => toggle.onChange(e.target.checked)}
                className="h-4 w-4 shrink-0 rounded border-slate-700 bg-slate-900 accent-indigo-500"
              />
              <span className="leading-snug">{toggle.label}</span>
            </label>
          ))}
        </div>
      </section>

      {/* 4 GDF Layer Counters + Live Browser Finding Callout */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 xl:col-span-8">
          {gdfLayers.map((layer) => (
            <div
              key={layer.label}
              className={`rounded-xl border p-4 ${
                layer.count > 0
                  ? 'border-rose-500/35 bg-rose-500/5'
                  : 'border-emerald-500/30 bg-emerald-500/5'
              }`}
            >
              <div className="text-xs font-semibold text-slate-200">{layer.label}</div>
              <div className="mt-0.5 text-[11px] text-slate-400">{layer.sub}</div>
              <div
                className={`mt-3 font-mono text-2xl font-bold ${
                  layer.count > 0 ? 'text-rose-400' : 'text-emerald-400'
                }`}
              >
                {layer.count}
              </div>
            </div>
          ))}
        </div>

        {/* Live Browser Finding Callout */}
        <aside className="rounded-xl border border-indigo-500/35 bg-indigo-500/10 p-4 xl:col-span-4">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-indigo-300">
            <Eye className="h-4 w-4" />
            Live Browser Probe (2026-12-22)
          </div>
          <p className="mt-2 text-xs leading-relaxed text-slate-200">
            On <code className="text-indigo-200">invoice-flow-studio-6752.taskade.app</code> (App
            Factory v41, 1,761 clones), the Stats tab reports{' '}
            <strong className="text-amber-300">Active Clients: 3</strong> while the Invoices list
            shows <strong className="text-amber-300">8 distinct clients invoiced</strong> ($29,350
            total / $13,950 paid; 38% count-based vs 47.5% dollar-weighted). Our GDF{' '}
            <code>GDF-DESYNC</code> rule catches this automatically before launch.
          </p>
        </aside>
      </div>

      {/* Prioritized Remediation Table */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/80 p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Wrench className="h-4 w-4 text-indigo-400" />
            <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              Prioritized Remediation Table ({result.findings.length} Findings)
            </h3>
          </div>
          <span className="text-xs text-slate-400">
            Sorted Critical → High → Medium → Low · Mapped to exact Taskade remediation skills
          </span>
        </div>

        {result.findings.length === 0 ? (
          <div className="mt-4 flex items-center gap-3 rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-4 text-sm text-emerald-200">
            <CheckCircle2 className="h-5 w-5 shrink-0 text-emerald-400" />
            <span>
              All GDF static layers, role guards, Private Entries isolation, sample data rules, and
              backup checks passed with zero findings.
            </span>
          </div>
        ) : (
          <div className="mt-4 overflow-x-auto rounded-lg border border-slate-800">
            <table className="w-full min-w-[760px] text-left text-xs">
              <thead className="bg-slate-950 text-slate-400">
                <tr>
                  <th className="px-3.5 py-2.5 font-medium">Severity</th>
                  <th className="px-3.5 py-2.5 font-medium">Category</th>
                  <th className="px-3.5 py-2.5 font-medium">Location</th>
                  <th className="px-3.5 py-2.5 font-medium">Finding</th>
                  <th className="px-3.5 py-2.5 font-medium">Taskade Skill</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80 bg-slate-950/40">
                {result.findings.map((f) => (
                  <tr key={f.id} className="hover:bg-slate-900/70">
                    <td className="px-3.5 py-3 align-top">
                      <span
                        className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase ${severityBadge(
                          f.severity,
                        )}`}
                      >
                        {f.severity === 'critical' && <AlertTriangle className="h-3 w-3" />}
                        {f.severity}
                      </span>
                    </td>
                    <td className="px-3.5 py-3 align-top font-mono text-[11px] text-slate-300">
                      {f.category}
                    </td>
                    <td className="px-3.5 py-3 align-top font-mono text-[11px] text-indigo-200">
                      {f.location}
                    </td>
                    <td className="px-3.5 py-3 align-top leading-relaxed text-slate-200">
                      {f.message}
                    </td>
                    <td className="px-3.5 py-3 align-top">
                      <span
                        className={`inline-block whitespace-nowrap rounded-md border px-2 py-0.5 font-mono text-[11px] font-medium ${skillBadgeStyle(
                          f.recommendedSkill,
                        )}`}
                      >
                        {f.recommendedSkill}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
