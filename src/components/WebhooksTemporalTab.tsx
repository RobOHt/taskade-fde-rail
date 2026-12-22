import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  KeyRound,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { DEFAULT_WEBHOOK_INPUT } from '../data/liveAuditData.ts';
import { hmacSha256Hex } from '../engine/sha256.ts';
import {
  MAX_SIGNATURE_AGE_SECONDS,
  parseTemporalDuration,
  verifyWebhookDelivery,
  type TemporalDurationResult,
} from '../engine/taskadeFdeEngine.ts';

const TEMPORAL_PRESETS = [
  'PT0.5H',
  'PT1.5M',
  'PT0,25H',
  'P1.5D',
  'PT0.5H10M',
  'PT1.25S',
  'PT0.1H',
] as const;

function DurationCard({
  title,
  subtitle,
  result,
  isHead,
}: {
  title: string;
  subtitle: string;
  result: TemporalDurationResult;
  isHead: boolean;
}) {
  const isCleanErrorInPatched = !isHead && !result.ok && Boolean(result.error);
  const borderClass = result.ok
    ? 'border-emerald-500/35 bg-slate-950/75'
    : isHead
      ? 'border-rose-500/40 bg-slate-950/75'
      : 'border-amber-500/40 bg-slate-950/75';

  return (
    <div className={`rounded-xl border p-4 ${borderClass}`}>
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
        <div>
          <h4 className="text-sm font-semibold text-slate-100">{title}</h4>
          <p className="text-[11px] text-slate-400">{subtitle}</p>
        </div>
        <span
          className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 font-mono text-xs font-semibold ${
            result.ok
              ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
              : isCleanErrorInPatched
                ? 'border-amber-500/40 bg-amber-500/15 text-amber-300'
                : 'border-rose-500/40 bg-rose-500/15 text-rose-300'
          }`}
        >
          {result.ok ? (
            <CheckCircle2 className="h-3.5 w-3.5" />
          ) : isCleanErrorInPatched ? (
            <AlertTriangle className="h-3.5 w-3.5" />
          ) : (
            <XCircle className="h-3.5 w-3.5" />
          )}
          {result.ok
            ? 'EXACT PARSE'
            : result.truncatedFraction
              ? 'SILENT TRUNCATION'
              : 'PARSE ERROR'}
        </span>
      </div>

      <div className="mt-3 grid grid-cols-2 gap-3">
        <div className="rounded-lg border border-slate-800 bg-slate-900/80 p-3">
          <div className="text-[10px] uppercase tracking-wider text-slate-400">Canonical ISO</div>
          <div
            className={`mt-1 font-mono text-lg font-bold ${
              result.ok
                ? 'text-emerald-300'
                : result.truncatedFraction
                  ? 'text-rose-300'
                  : 'text-amber-300'
            }`}
          >
            {result.canonical || 'ParseError'}
          </div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-slate-900/80 p-3">
          <div className="text-[10px] uppercase tracking-wider text-slate-400">Total Seconds</div>
          <div
            className={`mt-1 font-mono text-lg font-bold ${
              result.ok
                ? 'text-emerald-300'
                : result.truncatedFraction
                  ? 'text-rose-300'
                  : 'text-slate-400'
            }`}
          >
            {result.totalSeconds !== null ? `${result.totalSeconds}s` : '—'}
          </div>
        </div>
      </div>

      <div className="mt-3 rounded-lg border border-slate-800 bg-slate-900/70 p-2.5">
        <div className="text-[10px] uppercase tracking-wider text-slate-400">Parsed Components</div>
        <pre className="mt-1 overflow-x-auto text-xs text-indigo-200">
          {JSON.stringify(result.components, null, 2)}
        </pre>
      </div>

      {result.error && (
        <div
          className={`mt-3 rounded-lg border px-3 py-2 font-mono text-xs ${
            isHead
              ? 'border-rose-500/35 bg-rose-500/10 text-rose-200'
              : 'border-amber-500/35 bg-amber-500/10 text-amber-200'
          }`}
        >
          {isHead ? 'Silent Data Loss: ' : 'Explicit ParseError: '}
          {result.error}
        </div>
      )}
    </div>
  );
}

export function WebhooksTemporalTab() {
  // Section A: Webhook state
  const [mode, setMode] = useState<'head_n8n' | 'patched'>(DEFAULT_WEBHOOK_INPUT.mode);
  const [secret, setSecret] = useState(DEFAULT_WEBHOOK_INPUT.secret);
  const [timestamp, setTimestamp] = useState(DEFAULT_WEBHOOK_INPUT.timestamp);
  const [nowSeconds, setNowSeconds] = useState<number>(DEFAULT_WEBHOOK_INPUT.nowSeconds);
  const [rawBody, setRawBody] = useState(DEFAULT_WEBHOOK_INPUT.rawBody);
  const [signatureHeader, setSignatureHeader] = useState(DEFAULT_WEBHOOK_INPUT.signatureHeader);
  const [targetUrl, setTargetUrl] = useState(DEFAULT_WEBHOOK_INPUT.targetUrl);
  const [baseUrl, setBaseUrl] = useState(DEFAULT_WEBHOOK_INPUT.baseUrl);
  const [redirectStatus, setRedirectStatus] = useState<number | undefined>(undefined);

  // Section B: Temporal duration state
  const [durationExpr, setDurationExpr] = useState<string>('PT0.5H');

  const sign = (sec: string, ts: string, body: string) =>
    `sha256=${hmacSha256Hex(sec, `${ts}.${body}`)}`;

  const handleEmptySecretBug = () => {
    setSecret('');
    setSignatureHeader(sign('', timestamp, rawBody));
  };

  const handleRestoreSecret = () => {
    const s = DEFAULT_WEBHOOK_INPUT.secret;
    setSecret(s);
    setSignatureHeader(sign(s, timestamp, rawBody));
  };

  const handleResignValid = () => {
    setSignatureHeader(sign(secret, timestamp, rawBody));
  };

  const handleTamperBody = () => {
    setRawBody('{"event":"task.due","projectId":"Pj8sK2nV4wQx6ZbE","taskId":"TAMPERED"}');
  };

  const handleReplayAttack = () => {
    const baseTs = /^\d+$/.test(timestamp) ? Number(timestamp) : 1797954000;
    setNowSeconds(baseTs + 301);
  };

  const handleResetReplay = () => {
    const baseTs = /^\d+$/.test(timestamp) ? Number(timestamp) : 1797954000;
    setNowSeconds(baseTs + 120);
  };

  const webhookResult = useMemo(
    () =>
      verifyWebhookDelivery({
        mode,
        secret,
        timestamp,
        rawBody,
        signatureHeader,
        nowSeconds,
        targetUrl,
        baseUrl,
        redirectStatus,
      }),
    [mode, secret, timestamp, rawBody, signatureHeader, nowSeconds, targetUrl, baseUrl, redirectStatus],
  );

  const headDuration = useMemo(
    () => parseTemporalDuration({ mode: 'head', expr: durationExpr }),
    [durationExpr],
  );
  const patchedDuration = useMemo(
    () => parseTemporalDuration({ mode: 'patched', expr: durationExpr }),
    [durationExpr],
  );

  const sigMatchesExpected = webhookResult.expectedSignature === signatureHeader;

  return (
    <div className="space-y-6">
      {/* Section A: X-Taskade-Signature-V2 HMAC-SHA256 Verifier & Client Guard */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/80 p-5">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <div className="flex items-center gap-2">
              <KeyRound className="h-5 w-5 text-indigo-400" />
              <h2 className="text-lg font-semibold text-slate-100">
                Live <code>X-Taskade-Signature-V2</code> HMAC-SHA256 Verifier &amp; Client Guard
              </h2>
            </div>
            <p className="mt-1 text-xs text-slate-400">
              Reproduces <code>taskade/integrations@be3d6c9</code> empty-secret n8n bypass,
              replay-window enforcement (300s), HTTPS/loopback <code>baseUrl</code> validation, and
              302 Bearer redirect blocking.
            </p>
          </div>

          <div className="flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-950 p-1">
            <button
              type="button"
              onClick={() => setMode('head_n8n')}
              className={`rounded-md px-3 py-1.5 font-mono text-xs font-semibold transition ${
                mode === 'head_n8n'
                  ? 'bg-rose-500/20 text-rose-200 ring-1 ring-rose-500/50'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              head_n8n
            </button>
            <button
              type="button"
              onClick={() => setMode('patched')}
              className={`rounded-md px-3 py-1.5 font-mono text-xs font-semibold transition ${
                mode === 'patched'
                  ? 'bg-emerald-500/20 text-emerald-200 ring-1 ring-emerald-500/50'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              patched
            </button>
          </div>
        </div>

        <div className="mt-5 grid grid-cols-1 gap-5 border-t border-slate-800 pt-5 xl:grid-cols-12">
          {/* Form Controls */}
          <div className="space-y-4 xl:col-span-7">
            {/* Secret */}
            <div>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <label
                  htmlFor="wh-secret"
                  className="text-xs font-medium uppercase tracking-wider text-slate-400"
                >
                  Webhook Signing Secret
                </label>
                <div className="flex flex-wrap gap-1.5">
                  <button
                    type="button"
                    onClick={handleEmptySecretBug}
                    className="rounded border border-rose-500/40 bg-rose-500/10 px-2 py-0.5 text-[11px] font-medium text-rose-200 hover:bg-rose-500/20"
                  >
                    Empty Secret (n8n bug)
                  </button>
                  <button
                    type="button"
                    onClick={handleRestoreSecret}
                    className="rounded border border-slate-700 bg-slate-950 px-2 py-0.5 text-[11px] text-slate-300 hover:border-slate-600"
                  >
                    Restore Secret
                  </button>
                </div>
              </div>
              <input
                id="wh-secret"
                type="text"
                value={secret}
                onChange={(e) => setSecret(e.target.value)}
                placeholder="(empty string)"
                className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-indigo-500 focus:outline-none"
              />
            </div>

            {/* Timestamp & nowSeconds */}
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label
                  htmlFor="wh-ts"
                  className="block text-xs font-medium uppercase tracking-wider text-slate-400"
                >
                  X-Taskade-Timestamp (epoch s)
                </label>
                <input
                  id="wh-ts"
                  type="text"
                  value={timestamp}
                  onChange={(e) => setTimestamp(e.target.value)}
                  className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-indigo-500 focus:outline-none"
                />
              </div>
              <div>
                <div className="flex items-center justify-between gap-2">
                  <label
                    htmlFor="wh-now"
                    className="text-xs font-medium uppercase tracking-wider text-slate-400"
                  >
                    Receiver Clock (nowSeconds)
                  </label>
                  <div className="flex gap-1">
                    <button
                      type="button"
                      onClick={handleReplayAttack}
                      className="rounded border border-amber-500/40 bg-amber-500/10 px-2 py-0.5 text-[11px] font-medium text-amber-200 hover:bg-amber-500/20"
                    >
                      +301s Replay Attack
                    </button>
                    <button
                      type="button"
                      onClick={handleResetReplay}
                      className="rounded border border-slate-700 bg-slate-950 px-1.5 py-0.5 text-[11px] text-slate-300 hover:border-slate-600"
                    >
                      +120s
                    </button>
                  </div>
                </div>
                <input
                  id="wh-now"
                  type="number"
                  value={nowSeconds}
                  onChange={(e) => setNowSeconds(Number(e.target.value))}
                  className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-indigo-500 focus:outline-none"
                />
              </div>
            </div>

            {/* Raw Body */}
            <div>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <label
                  htmlFor="wh-body"
                  className="text-xs font-medium uppercase tracking-wider text-slate-400"
                >
                  Raw JSON Request Body
                </label>
                <div className="flex gap-1.5">
                  <button
                    type="button"
                    onClick={handleTamperBody}
                    className="rounded border border-rose-500/40 bg-rose-500/10 px-2 py-0.5 text-[11px] font-medium text-rose-200 hover:bg-rose-500/20"
                  >
                    Tamper Body
                  </button>
                  <button
                    type="button"
                    onClick={handleResignValid}
                    className="inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/15 px-2 py-0.5 text-[11px] font-medium text-emerald-200 hover:bg-emerald-500/25"
                  >
                    <RefreshCw className="h-3 w-3" />
                    Re-sign Valid
                  </button>
                </div>
              </div>
              <textarea
                id="wh-body"
                rows={2}
                value={rawBody}
                onChange={(e) => setRawBody(e.target.value)}
                className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-indigo-500 focus:outline-none"
              />
            </div>

            {/* Signature Header */}
            <div>
              <label
                htmlFor="wh-sig"
                className="block text-xs font-medium uppercase tracking-wider text-slate-400"
              >
                X-Taskade-Signature-V2 Header
              </label>
              <input
                id="wh-sig"
                type="text"
                value={signatureHeader}
                onChange={(e) => setSignatureHeader(e.target.value)}
                className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-indigo-500 focus:outline-none"
              />
            </div>

            {/* Target URL, Base URL & Redirect Status */}
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label
                  htmlFor="wh-target"
                  className="block text-xs font-medium uppercase tracking-wider text-slate-400"
                >
                  Webhook Target URL (for DELETE encoding)
                </label>
                <input
                  id="wh-target"
                  type="text"
                  value={targetUrl}
                  onChange={(e) => setTargetUrl(e.target.value)}
                  className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-indigo-500 focus:outline-none"
                />
              </div>

              <div>
                <div className="flex flex-wrap items-center justify-between gap-1">
                  <label
                    htmlFor="wh-base"
                    className="text-xs font-medium uppercase tracking-wider text-slate-400"
                  >
                    Client Base URL
                  </label>
                  <div className="flex gap-1">
                    <button
                      type="button"
                      onClick={() => setBaseUrl('http://localhost.evil.com/api/v2')}
                      className="rounded border border-rose-500/40 bg-rose-500/10 px-2 py-0.5 text-[11px] text-rose-200 hover:bg-rose-500/20"
                    >
                      Spoofed localhost.evil.com
                    </button>
                    <button
                      type="button"
                      onClick={() => setBaseUrl('https://www.taskade.com/api/v2/')}
                      className="rounded border border-slate-700 bg-slate-950 px-1.5 py-0.5 text-[11px] text-slate-300"
                    >
                      HTTPS
                    </button>
                  </div>
                </div>
                <input
                  id="wh-base"
                  type="text"
                  value={baseUrl}
                  onChange={(e) => setBaseUrl(e.target.value)}
                  className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-indigo-500 focus:outline-none"
                />
              </div>
            </div>

            {/* Redirect Status */}
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/70 px-3.5 py-2.5">
              <div>
                <div className="text-xs font-medium text-slate-200">
                  Simulated HTTP Redirect Status
                </div>
                <div className="text-[11px] text-slate-400">
                  Tests whether Mastra/LangChain client blocks 302 Bearer token forwarding.
                </div>
              </div>
              <div className="flex gap-1.5">
                <button
                  type="button"
                  onClick={() => setRedirectStatus(undefined)}
                  className={`rounded-md border px-3 py-1 font-mono text-xs font-semibold ${
                    redirectStatus === undefined
                      ? 'border-indigo-500 bg-indigo-500/20 text-indigo-200'
                      : 'border-slate-800 bg-slate-900 text-slate-400'
                  }`}
                >
                  None
                </button>
                <button
                  type="button"
                  onClick={() => setRedirectStatus(302)}
                  className={`rounded-md border px-3 py-1 font-mono text-xs font-semibold ${
                    redirectStatus === 302
                      ? 'border-amber-500 bg-amber-500/20 text-amber-200'
                      : 'border-slate-800 bg-slate-900 text-slate-400'
                  }`}
                >
                  302 Redirect
                </button>
              </div>
            </div>
          </div>

          {/* Live Verifier Verdict */}
          <div className="flex flex-col space-y-3 rounded-xl border border-slate-800 bg-slate-950/75 p-4 xl:col-span-5">
            <div
              className={`flex items-center justify-between gap-3 rounded-lg border px-3.5 py-3 ${
                webhookResult.valid
                  ? 'border-emerald-500/40 bg-emerald-500/15'
                  : 'border-rose-500/40 bg-rose-500/15'
              }`}
            >
              <div className="flex items-center gap-2.5">
                {webhookResult.valid ? (
                  <ShieldCheck className="h-6 w-6 text-emerald-400" />
                ) : (
                  <ShieldAlert className="h-6 w-6 text-rose-400" />
                )}
                <div>
                  <div
                    className={`font-mono text-sm font-bold ${
                      webhookResult.valid ? 'text-emerald-300' : 'text-rose-300'
                    }`}
                  >
                    {webhookResult.valid ? 'DELIVERY VERIFIED' : 'REJECTED / UNSAFE'}
                  </div>
                  <div className="text-[11px] text-slate-300">
                    mode: <code>{webhookResult.mode}</code>
                  </div>
                </div>
              </div>
              {webhookResult.emptySecretBypass && (
                <span className="rounded border border-rose-500/50 bg-rose-500/25 px-2 py-0.5 font-mono text-[10px] font-bold text-rose-200">
                  EMPTY-SECRET BYPASS
                </span>
              )}
            </div>

            <div className="rounded-lg border border-slate-800 bg-slate-900/80 p-3">
              <div className="flex items-center justify-between text-[10px] uppercase tracking-wider text-slate-400">
                <span>Computed expectedSignature</span>
                <span className={sigMatchesExpected ? 'text-emerald-400' : 'text-rose-400'}>
                  {sigMatchesExpected ? 'MATCHES HEADER' : 'MISMATCH'}
                </span>
              </div>
              <code className="mt-1.5 block break-all text-[11px] text-indigo-200">
                {webhookResult.expectedSignature}
              </code>
            </div>

            <div className="grid grid-cols-2 gap-2.5 text-xs">
              <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-2.5">
                <div className="text-[10px] uppercase text-slate-400">Delivery Age</div>
                <div
                  className={`mt-1 font-mono font-semibold ${
                    webhookResult.ageSeconds !== null &&
                    webhookResult.ageSeconds <= MAX_SIGNATURE_AGE_SECONDS
                      ? 'text-emerald-300'
                      : 'text-rose-300'
                  }`}
                >
                  {webhookResult.ageSeconds !== null ? `${webhookResult.ageSeconds}s` : 'Invalid'}{' '}
                  <span className="text-[10px] text-slate-500">
                    / {MAX_SIGNATURE_AGE_SECONDS}s max
                  </span>
                </div>
              </div>
              <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-2.5">
                <div className="text-[10px] uppercase text-slate-400">Client Guards</div>
                <div className="mt-1 font-mono text-[11px]">
                  <span className={webhookResult.baseUrlValid ? 'text-emerald-300' : 'text-rose-300'}>
                    base:{webhookResult.baseUrlValid ? 'OK' : 'BLOCKED'}
                  </span>
                  <span className="mx-1 text-slate-600">·</span>
                  <span
                    className={
                      webhookResult.redirectBlocked
                        ? 'text-amber-300'
                        : redirectStatus
                          ? 'text-rose-300'
                          : 'text-emerald-300'
                    }
                  >
                    302:{webhookResult.redirectBlocked ? 'BLOCKED' : redirectStatus ? 'LEAK' : 'NONE'}
                  </span>
                </div>
              </div>
            </div>

            <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-2.5">
              <div className="text-[10px] uppercase tracking-wider text-slate-400">
                Normalized Base URL &amp; Encoded DELETE Path
              </div>
              <div className="mt-1 space-y-1 font-mono text-[11px]">
                <div className="truncate text-slate-300" title={webhookResult.normalizedBaseUrl}>
                  base: {webhookResult.normalizedBaseUrl}
                </div>
                <div className="break-all text-indigo-300">
                  DELETE {webhookResult.deletePath}
                </div>
              </div>
            </div>

            <div className="flex-1">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                Verification Breakdown ({webhookResult.errors.length} issue(s))
              </div>
              {webhookResult.errors.length === 0 ? (
                <div className="mt-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-200">
                  Signature, timestamp replay window (&le;300s), non-empty secret, HTTPS base URL,
                  and redirect protection all passed.
                </div>
              ) : (
                <ul className="mt-2 space-y-1.5">
                  {webhookResult.errors.map((err) => (
                    <li
                      key={err}
                      className="rounded-lg border border-rose-500/35 bg-rose-500/10 px-3 py-2 font-mono text-[11px] leading-snug text-rose-200"
                    >
                      {err}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        </div>
      </section>

      {/* Section B: ISO-8601 Temporal Duration HEAD vs Patched Lab */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/80 p-5">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <div className="flex items-center gap-2">
              <Clock className="h-5 w-5 text-indigo-400" />
              <h2 className="text-lg font-semibold text-slate-100">
                ISO-8601 Temporal Duration HEAD vs Patched Lab{' '}
                <code className="rounded bg-slate-800 px-1.5 py-0.5 text-sm font-medium text-indigo-300">
                  taskade/temporal-parser#23
                </code>
              </h2>
            </div>
            <p className="mt-1 text-xs text-slate-400">
              HEAD silently truncates non-second fractional units (<code>PT0.5H → PT0H / 0s</code>);
              Patched converts fractional hours/minutes via BigInt nanosecond arithmetic and rejects
              illegal date or non-lowest-order fractions with explicit <code>ParseError</code>.
            </p>
          </div>
        </div>

        <div className="mt-4 flex flex-col gap-3 border-t border-slate-800 pt-4 sm:flex-row sm:items-center">
          <div className="flex-1">
            <label
              htmlFor="temporal-expr"
              className="block text-xs font-medium uppercase tracking-wider text-slate-400"
            >
              ISO-8601 Duration Expression
            </label>
            <input
              id="temporal-expr"
              type="text"
              value={durationExpr}
              onChange={(e) => setDurationExpr(e.target.value)}
              className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 focus:border-indigo-500 focus:outline-none"
            />
          </div>
          <div className="sm:pt-5">
            <div className="flex flex-wrap gap-1.5">
              {TEMPORAL_PRESETS.map((expr) => (
                <button
                  key={expr}
                  type="button"
                  onClick={() => setDurationExpr(expr)}
                  className={`rounded-md border px-2.5 py-1.5 font-mono text-xs font-medium transition ${
                    durationExpr === expr
                      ? 'border-indigo-500 bg-indigo-500/20 text-indigo-200'
                      : 'border-slate-700 bg-slate-950 text-slate-300 hover:border-slate-600'
                  }`}
                >
                  {expr}
                </button>
              ))}
            </div>
          </div>
        </div>

        <div className="mt-5 grid grid-cols-1 gap-4 xl:grid-cols-2">
          <DurationCard
            title="HEAD (taskade/temporal-parser@c2d4075)"
            subtitle="Drops decimal portion on H, M, D, W, Y without raising an error"
            result={headDuration}
            isHead
          />
          <DurationCard
            title="Patched (PATCH-03)"
            subtitle="BigInt nanosecond conversion for fractional H/M + strict ISO-8601 validation"
            result={patchedDuration}
            isHead={false}
          />
        </div>
      </section>
    </div>
  );
}
