/**
 * Taskade FDE Rail — Deterministic Verification Engine (TypeScript)
 *
 * Mirrors `python/taskade_fde_engine.py` byte-for-byte across all 60 cases in `evals/cases.json`.
 * Covers:
 *   1. App Kit Round-Trip & SpaceBundleData Compiler (`taskade/app-kit-template@503e574` Issue #9)
 *   2. Genesis Pre-Flight: GDF Static Analyzer + `taskade-check-app` + `taskade-secure-app` + `taskade-publish-app`
 *   3. `@taskade/mcp-openapi-codegen` & `gen-taskade-mcp-tools-v2.ts` Audit (`taskade/mcp@07eb164` Issue #186)
 *   4. `X-Taskade-Signature-V2` HMAC-SHA256 Webhook & Integration Client Security Verifier (`taskade/integrations@be3d6c9`)
 *   5. ISO-8601 Temporal Duration Parser (`taskade/temporal-parser@c2d4075` Issue #23)
 *   6. Live REST v1 / Action v2 / Hosted MCP Surface Router & Rate-Limit / Plan Quota Planner
 *   7. Canonical 60-Case Eval Runner with live SHA-256 parity digest
 */

import { canonicalJson, hmacSha256Hex, sha256Hex, timingSafeEqualStr } from './sha256.ts';

export type TaskadePlan = 'free' | 'starter' | 'pro' | 'business' | 'max' | 'enterprise';

// ============================================================================
// 1. App Kit Round-Trip & SpaceBundleData Compiler (Issue #9)
// ============================================================================

export interface BundleItemInput {
  type:
    | 'space-bundle-project-item'
    | 'space-bundle-template-item'
    | 'space-bundle-agent-item'
    | 'space-bundle-agent-team-item'
    | 'space-bundle-flow-item'
    | 'space-bundle-app-item'
    | 'space-bundle-media-item';
  rank?: string;
  dependsOn?: string[];
  preferences?: Record<string, unknown>;
  pinnedAt?: string;
  branding?: Record<string, unknown>;
  references?: string[];
  agentIds?: string[];
  memberRoles?: Record<string, string>;
  sampleEmails?: string[];
  appFormat?: '1.0' | '1.1';
}

export interface BundleRoundtripInput {
  mode: 'head' | 'patched';
  targetPlan: TaskadePlan;
  transport: 'json' | 'tsk';
  exportFromPlan?: TaskadePlan;
  keepDemoFiles?: boolean;
  bundleName: string;
  items: Record<string, BundleItemInput>;
}

export interface BundleRoundtripFinding {
  code: string;
  severity: 'error' | 'warning' | 'info';
  itemId: string;
  message: string;
}

export interface BundleRoundtripResult {
  ok: boolean;
  mode: 'head' | 'patched';
  targetPlan: TaskadePlan;
  transport: 'json' | 'tsk';
  itemCountIn: number;
  itemCountOut: number;
  demoItemsInjected: number;
  idDriftCount: number;
  idMap: Record<string, string>;
  droppedItems: string[];
  brokenLinks: string[];
  planBlockers: string[];
  rankOrderValid: boolean;
  topologicalOrder: string[];
  headValidatorClaimedPass: boolean;
  findings: BundleRoundtripFinding[];
}

const HEAD_TYPE_PREFIX: Record<string, string> = {
  'space-bundle-agent-item': 'agent',
  'space-bundle-flow-item': 'flow',
  'space-bundle-project-item': 'proj',
  'space-bundle-app-item': 'app',
};

const FREE_MAIL_DOMAINS = new Set([
  'gmail.com',
  'yahoo.com',
  'hotmail.com',
  'outlook.com',
  'icloud.com',
  'protonmail.com',
]);

function isFreeMail(email: string): boolean {
  const parts = email.trim().toLowerCase().split('@');
  if (parts.length !== 2) return false;
  return FREE_MAIL_DOMAINS.has(parts[1]);
}

function checkPlanLimits(
  plan: TaskadePlan,
  counts: { agents: number; apps: number; flows: number; teams: number },
  exportFromPlan?: TaskadePlan,
): string[] {
  const blockers: string[] = [];
  if (exportFromPlan === 'free' || exportFromPlan === 'starter') {
    blockers.push(
      `EXPORT_402_PAYMENT_REQUIRED: exporting bundles from ${exportFromPlan} plan returns HTTP 402 (requires Pro or higher)`,
    );
  }
  if (plan === 'free') {
    if (counts.agents > 1) {
      blockers.push(`IMPORT_402_AGENTS: Free plan holds 1 agent (bundle has ${counts.agents})`);
    }
    if (counts.apps > 3) {
      blockers.push(`IMPORT_402_APPS: Free plan holds 3 apps (bundle has ${counts.apps})`);
    }
    if (counts.flows > 0) {
      blockers.push(`IMPORT_402_FLOWS: Free plan cannot import automations (bundle has ${counts.flows})`);
    }
    if (counts.teams > 0) {
      blockers.push(`IMPORT_402_TEAMS: AI Teams require Pro or higher (bundle has ${counts.teams})`);
    }
  } else if (plan === 'starter') {
    if (counts.agents > 3) {
      blockers.push(`IMPORT_402_AGENTS: Starter plan base limit is 3 agents (bundle has ${counts.agents})`);
    }
    if (counts.teams > 0) {
      blockers.push(`IMPORT_402_TEAMS: AI Teams require Pro or higher (bundle has ${counts.teams})`);
    }
  }
  return blockers;
}

export function auditBundleRoundtrip(input: BundleRoundtripInput): BundleRoundtripResult {
  const sortedIds = Object.keys(input.items).sort();
  const itemCountIn = sortedIds.length;
  const findings: BundleRoundtripFinding[] = [];
  const droppedItems: string[] = [];
  const brokenLinks: string[] = [];
  const idMap: Record<string, string> = {};

  if (input.mode === 'head') {
    const keepDemo = input.keepDemoFiles !== false;
    const demoItemsInjected = keepDemo ? 7 : 0;
    const emittedItems: Array<{ origId: string; newId: string; item: BundleItemInput; rank: string }> = [];
    let rankIdx = 0;

    for (const id of sortedIds) {
      const item = input.items[id];
      const prefix = HEAD_TYPE_PREFIX[item.type];
      if (!prefix) {
        droppedItems.push(id);
        findings.push({
          code: 'HEAD_DROPPED_ITEM_TYPE',
          severity: 'error',
          itemId: id,
          message: `export.ts silently skipped ${item.type} with no warning`,
        });
        continue;
      }
      if (item.type === 'space-bundle-app-item' && item.appFormat === '1.1') {
        droppedItems.push(id);
        findings.push({
          code: 'HEAD_DROPPED_FORMAT_1_1_APP',
          severity: 'error',
          itemId: id,
          message: `assemble.ts reads only apps/*.json and ignores Format 1.1 directory apps/${id}/`,
        });
        continue;
      }
      const newId = `${prefix}-${id}`;
      idMap[id] = newId;
      emittedItems.push({ origId: id, newId, item, rank: `a${rankIdx++}` });
      if (newId !== id) {
        findings.push({
          code: 'HEAD_ID_MUTATED',
          severity: 'error',
          itemId: id,
          message: `assemble.ts mutated ID "${id}" -> "${newId}", breaking upstream references`,
        });
      }
      if (item.dependsOn && item.dependsOn.length > 0) {
        findings.push({
          code: 'HEAD_DROPPED_DEPENDS_ON',
          severity: 'error',
          itemId: id,
          message: `export.ts stripped dependsOn [${item.dependsOn.join(', ')}]`,
        });
      }
      if (item.preferences && Object.keys(item.preferences).length > 0) {
        findings.push({
          code: 'HEAD_DROPPED_PREFERENCES',
          severity: 'warning',
          itemId: id,
          message: `export.ts stripped project preferences (e.g. defaultView)`,
        });
      }
    }

    const emittedNewIds = new Set(emittedItems.map((e) => e.newId));
    for (const e of emittedItems) {
      for (const ref of e.item.references ?? []) {
        if (!emittedNewIds.has(ref)) {
          const msg = `${e.newId} -> ${ref}`;
          brokenLinks.push(msg);
          findings.push({
            code: 'HEAD_BROKEN_CROSS_REF',
            severity: 'error',
            itemId: e.origId,
            message: `Reference "${ref}" inside ${e.newId} no longer matches any bundle item`,
          });
        }
      }
    }

    if (demoItemsInjected > 0) {
      findings.push({
        code: 'HEAD_DEMO_POLLUTION',
        severity: 'error',
        itemId: '*',
        message: 'export.ts left 7 template demo files in place; assemble.ts merged them into the workspace',
      });
    }

    const totalOut = emittedItems.length + demoItemsInjected;
    const ranks = Array.from({ length: totalOut }, (_, i) => `a${i}`);
    const lexSorted = [...ranks].sort();
    const rankOrderValid = ranks.every((r, idx) => r === lexSorted[idx]);
    if (!rankOrderValid) {
      findings.push({
        code: 'HEAD_LEXICOGRAPHIC_RANK_INVERSION',
        severity: 'warning',
        itemId: '*',
        message: `Unpadded ranks a0..a${totalOut - 1} sort "a10" before "a2" lexicographically`,
      });
    }

    const counts = {
      agents: emittedItems.filter((e) => e.item.type === 'space-bundle-agent-item').length + (keepDemo ? 2 : 0),
      apps: emittedItems.filter((e) => e.item.type === 'space-bundle-app-item').length + (keepDemo ? 1 : 0),
      flows: emittedItems.filter((e) => e.item.type === 'space-bundle-flow-item').length + (keepDemo ? 2 : 0),
      teams: 0,
    };
    const planBlockers = checkPlanLimits(input.targetPlan, counts, input.exportFromPlan);
    for (const pb of planBlockers) {
      findings.push({ code: 'PLAN_LIMIT_402', severity: 'error', itemId: '*', message: pb });
    }

    return {
      ok: false,
      mode: 'head',
      targetPlan: input.targetPlan,
      transport: input.transport,
      itemCountIn,
      itemCountOut: totalOut,
      demoItemsInjected,
      idDriftCount: Object.entries(idMap).filter(([k, v]) => k !== v).length,
      idMap,
      droppedItems: droppedItems.sort(),
      brokenLinks: brokenLinks.sort(),
      planBlockers,
      rankOrderValid,
      topologicalOrder: [],
      headValidatorClaimedPass: true,
      findings,
    };
  }

  // Patched mode: preserve exact IDs, all supported types, ranks, dependsOn, preferences, cross-ref & cycle checks
  const keptIds: string[] = [];
  for (const id of sortedIds) {
    const item = input.items[id];
    if (item.type === 'space-bundle-media-item' && input.transport === 'json') {
      droppedItems.push(id);
      findings.push({
        code: 'JSON_MEDIA_REJECTED_400',
        severity: 'error',
        itemId: id,
        message: 'JSON import rejects media items with HTTP 400; switch transport to .tsk/.zip or strip media',
      });
      continue;
    }
    idMap[id] = id;
    keptIds.push(id);
  }

  const keptSet = new Set(keptIds);
  const agentSet = new Set(
    keptIds.filter((id) => input.items[id].type === 'space-bundle-agent-item'),
  );

  for (const id of keptIds) {
    const item = input.items[id];
    for (const dep of item.dependsOn ?? []) {
      if (!keptSet.has(dep)) {
        const msg = `${id} dependsOn ${dep}`;
        brokenLinks.push(msg);
        findings.push({
          code: 'DANGLING_DEPENDS_ON',
          severity: 'error',
          itemId: id,
          message: `dependsOn references missing item "${dep}"`,
        });
      }
    }
    for (const ref of item.references ?? []) {
      if (!keptSet.has(ref)) {
        const msg = `${id} -> ${ref}`;
        brokenLinks.push(msg);
        findings.push({
          code: 'BROKEN_CROSS_REF',
          severity: 'error',
          itemId: id,
          message: `Reference "${ref}" does not exist in assembled bundle`,
        });
      }
    }
    if (item.type === 'space-bundle-agent-team-item') {
      for (const memberId of item.agentIds ?? []) {
        if (!agentSet.has(memberId)) {
          const msg = `${id} member ${memberId}`;
          brokenLinks.push(msg);
          findings.push({
            code: 'MISSING_TEAM_AGENT',
            severity: 'error',
            itemId: id,
            message: `Agent team member "${memberId}" is not in the bundle (installer would silently drop it)`,
          });
        }
      }
      const roles = item.memberRoles ?? {};
      for (const memberId of Object.keys(roles).sort()) {
        const role = roles[memberId];
        if (!agentSet.has(memberId) || !(item.agentIds ?? []).includes(memberId)) {
          findings.push({
            code: 'ORPHAN_TEAM_ROLE',
            severity: 'warning',
            itemId: id,
            message: `Role entry for "${memberId}" is not in agentIds and will be dropped on import`,
          });
        }
        if (role.trim().length === 0 || role.length > 60 || /[\r\n]/.test(role)) {
          findings.push({
            code: 'INVALID_TEAM_ROLE',
            severity: 'error',
            itemId: id,
            message: `Role for "${memberId}" must be a single non-empty line <= 60 chars`,
          });
        }
      }
    }
    for (const email of item.sampleEmails ?? []) {
      if (isFreeMail(email)) {
        findings.push({
          code: 'SAMPLE_PII_EMAIL_LEAK',
          severity: 'error',
          itemId: id,
          message: `Sample row contains free-mail address "${email}"; replace with @example.com`,
        });
      }
    }
  }

  // Deterministic Kahn's topological sort on dependsOn
  const inDegree: Record<string, number> = {};
  const dependents: Record<string, string[]> = {};
  for (const id of keptIds) {
    inDegree[id] = 0;
    dependents[id] = [];
  }
  for (const id of keptIds) {
    const uniqueDeps = Array.from(new Set((input.items[id].dependsOn ?? []).filter((d) => keptSet.has(d)))).sort();
    for (const dep of uniqueDeps) {
      dependents[dep].push(id);
      inDegree[id] += 1;
    }
  }
  const queue = keptIds.filter((id) => inDegree[id] === 0).sort();
  const topologicalOrder: string[] = [];
  while (queue.length > 0) {
    queue.sort();
    const cur = queue.shift()!;
    topologicalOrder.push(cur);
    for (const nxt of dependents[cur].sort()) {
      inDegree[nxt] -= 1;
      if (inDegree[nxt] === 0) {
        queue.push(nxt);
      }
    }
  }
  if (topologicalOrder.length !== keptIds.length) {
    const cycleNodes = keptIds.filter((id) => !topologicalOrder.includes(id)).sort();
    findings.push({
      code: 'CIRCULAR_DEPENDS_ON',
      severity: 'error',
      itemId: cycleNodes[0],
      message: `Circular dependsOn cycle involving: ${cycleNodes.join(', ')}`,
    });
  }

  const counts = {
    agents: keptIds.filter((id) => input.items[id].type === 'space-bundle-agent-item').length,
    apps: keptIds.filter((id) => input.items[id].type === 'space-bundle-app-item').length,
    flows: keptIds.filter((id) => input.items[id].type === 'space-bundle-flow-item').length,
    teams: keptIds.filter((id) => input.items[id].type === 'space-bundle-agent-team-item').length,
  };
  const planBlockers = checkPlanLimits(input.targetPlan, counts, input.exportFromPlan);
  for (const pb of planBlockers) {
    findings.push({ code: 'PLAN_LIMIT_402', severity: 'error', itemId: '*', message: pb });
  }

  const hasError = findings.some((f) => f.severity === 'error');
  return {
    ok: !hasError,
    mode: 'patched',
    targetPlan: input.targetPlan,
    transport: input.transport,
    itemCountIn,
    itemCountOut: keptIds.length,
    demoItemsInjected: 0,
    idDriftCount: 0,
    idMap,
    droppedItems: droppedItems.sort(),
    brokenLinks: brokenLinks.sort(),
    planBlockers,
    rankOrderValid: true,
    topologicalOrder,
    headValidatorClaimedPass: false,
    findings,
  };
}

// ============================================================================
// 2. Genesis Pre-Flight: GDF Static Analyzer + check/secure/publish-app Gate
// ============================================================================

export interface GenesisFileSpec {
  path: string;
  imports: string[];
  usedComponents: string[];
  localDecls: string[];
  routes: Array<{ key: string; component: string }>;
  navKeys: string[];
  readFields: Array<{ project: string; field: string }>;
  filterValues: Array<{ project: string; field: string; values: string[] }>;
  isStaffPage: boolean;
  hasRequireAdminRole: boolean;
  isPublicRoute: boolean;
  writesProjects: string[];
}

export interface GenesisProjectSpec {
  name: string;
  hasPrivateData: boolean;
  accessSetting:
    | 'signed_in_only'
    | 'admins_only'
    | 'anyone_submit'
    | 'anyone_view'
    | 'anyone_view_change'
    | 'not_chosen';
  ownerField: string | null;
  fields: Array<{ name: string; enumValues?: string[] }>;
  sampleRows: Array<{ markedSample: boolean; emails: string[]; dueDateIso?: string }>;
  distinctReferencedEntities?: number;
}

export interface GenesisAutomationSpec {
  name: string;
  triggeredByPublicList: boolean;
  sendsExternal: boolean;
  hasApprovalStep: boolean;
  usesBuiltInEmailToClient: boolean;
  scheduleCadence: 'event' | 'weekly' | 'daily' | 'hourly';
  hasAiStep: boolean;
  enabled: boolean;
}

export interface GenesisPreflightInput {
  appName: string;
  audience: 'client_portal' | 'internal_staff' | 'public_community';
  signupMode: 'open' | 'invite';
  openSignupOtherApps: string[];
  privateEntriesEnabled: boolean;
  twoAccountTested: boolean;
  hasTskBackup: boolean;
  hasManualFirstScreenAction: boolean;
  todayIso: string;
  files: GenesisFileSpec[];
  projects: GenesisProjectSpec[];
  automations: GenesisAutomationSpec[];
}

export interface PreflightFinding {
  id: string;
  category: 'GDF' | 'SECURITY' | 'CHECK' | 'PUBLISH';
  severity: 'critical' | 'high' | 'medium' | 'low';
  location: string;
  message: string;
  recommendedSkill: string;
}

export interface GenesisPreflightResult {
  launchReady: boolean;
  appName: string;
  severityCounts: { critical: number; high: number; medium: number; low: number };
  gdfCounts: {
    importGraph: number;
    registryDrift: number;
    schemaDrift: number;
    namespaceCollision: number;
  };
  findings: PreflightFinding[];
  orderedRemediation: string[];
}

export function preflightGenesisApp(input: GenesisPreflightInput): GenesisPreflightResult {
  const findings: PreflightFinding[] = [];
  const gdfCounts = {
    importGraph: 0,
    registryDrift: 0,
    schemaDrift: 0,
    namespaceCollision: 0,
  };

  const projectByName = new Map<string, GenesisProjectSpec>();
  for (const p of input.projects) {
    projectByName.set(p.name, p);
  }

  // --- A. GDF Static Analysis across app source files ---
  for (const file of [...input.files].sort((a, b) => a.path.localeCompare(b.path))) {
    const importSet = new Set(file.imports);
    const localSet = new Set(file.localDecls);

    // Layer 1.1: Import Graph failures
    for (const comp of [...file.usedComponents].sort()) {
      if (!importSet.has(comp) && !localSet.has(comp)) {
        gdfCounts.importGraph += 1;
        findings.push({
          id: `GDF-IMP-${gdfCounts.importGraph}`,
          category: 'GDF',
          severity: 'critical',
          location: file.path,
          message: `Import Graph failure: <${comp} /> used in JSX without import or local definition`,
          recommendedSkill: 'taskade-fix-app',
        });
      }
    }

    // Layer 1.4: Namespace Collisions
    for (const decl of [...file.localDecls].sort()) {
      if (importSet.has(decl)) {
        gdfCounts.namespaceCollision += 1;
        findings.push({
          id: `GDF-NS-${gdfCounts.namespaceCollision}`,
          category: 'GDF',
          severity: 'high',
          location: file.path,
          message: `Namespace Collision: local declaration "${decl}" shadows imported symbol`,
          recommendedSkill: 'taskade-fix-app',
        });
      }
    }

    // Layer 1.2: Router Registry Drift
    const routeKeys = new Set(file.routes.map((r) => r.key));
    for (const navKey of [...file.navKeys].sort()) {
      if (!routeKeys.has(navKey)) {
        gdfCounts.registryDrift += 1;
        findings.push({
          id: `GDF-REG-${gdfCounts.registryDrift}`,
          category: 'GDF',
          severity: 'high',
          location: file.path,
          message: `Router Registry Drift: navigation key "${navKey}" has no matching route in views registry`,
          recommendedSkill: 'taskade-fix-app',
        });
      }
    }
    for (const rt of file.routes) {
      if (!importSet.has(rt.component) && !localSet.has(rt.component)) {
        gdfCounts.registryDrift += 1;
        findings.push({
          id: `GDF-REG-${gdfCounts.registryDrift}`,
          category: 'GDF',
          severity: 'critical',
          location: file.path,
          message: `Router Registry Drift: route "${rt.key}" points to missing component "${rt.component}"`,
          recommendedSkill: 'taskade-fix-app',
        });
      }
    }

    // Layer 1.3: UI-to-API Schema Drift (missing fields + mismatched enum values)
    for (const rf of file.readFields) {
      const proj = projectByName.get(rf.project);
      if (!proj) {
        gdfCounts.schemaDrift += 1;
        findings.push({
          id: `GDF-SCH-${gdfCounts.schemaDrift}`,
          category: 'GDF',
          severity: 'critical',
          location: file.path,
          message: `Schema Drift: reads unknown project "${rf.project}"`,
          recommendedSkill: 'taskade-fix-app',
        });
        continue;
      }
      const fieldObj = proj.fields.find((f) => f.name === rf.field);
      if (!fieldObj) {
        gdfCounts.schemaDrift += 1;
        findings.push({
          id: `GDF-SCH-${gdfCounts.schemaDrift}`,
          category: 'GDF',
          severity: 'high',
          location: file.path,
          message: `Schema Drift: reads field "${rf.field}" not found in project "${rf.project}"`,
          recommendedSkill: 'taskade-fix-app',
        });
      }
    }

    for (const fv of file.filterValues) {
      const proj = projectByName.get(fv.project);
      const fieldObj = proj?.fields.find((f) => f.name === fv.field);
      if (fieldObj && fieldObj.enumValues && fieldObj.enumValues.length > 0) {
        const valid = new Set(fieldObj.enumValues);
        const bad = fv.values.filter((v) => !valid.has(v)).sort();
        if (bad.length > 0) {
          gdfCounts.schemaDrift += 1;
          findings.push({
            id: `GDF-SCH-${gdfCounts.schemaDrift}`,
            category: 'GDF',
            severity: 'high',
            location: file.path,
            message: `Schema Drift: UI filter values [${bad.join(', ')}] do not match backend enum [${fieldObj.enumValues.join(', ')}] on "${fv.project}.${fv.field}"`,
            recommendedSkill: 'taskade-fix-app',
          });
        }
      }
    }

    // Security code checks (`taskade-secure-app`)
    if (file.isStaffPage && !file.hasRequireAdminRole) {
      findings.push({
        id: `SEC-ROLE-${file.path}`,
        category: 'SECURITY',
        severity: 'high',
        location: file.path,
        message: 'Staff page is missing <RequireRole role="admin"> wrapper',
        recommendedSkill: 'taskade-secure-app',
      });
    }
    if (file.isPublicRoute) {
      for (const projName of [...file.writesProjects].sort()) {
        const proj = projectByName.get(projName);
        if (proj && (proj.accessSetting === 'signed_in_only' || proj.accessSetting === 'admins_only')) {
          findings.push({
            id: `SEC-PUBWRITE-${projName}`,
            category: 'SECURITY',
            severity: 'high',
            location: file.path,
            message: `Public route writes to "${projName}" which is "${proj.accessSetting}" (visitors will fail)`,
            recommendedSkill: 'taskade-secure-app',
          });
        }
      }
      for (const rf of file.readFields) {
        const proj = projectByName.get(rf.project);
        if (proj && proj.hasPrivateData) {
          findings.push({
            id: `SEC-PUBREAD-${rf.project}`,
            category: 'SECURITY',
            severity: 'critical',
            location: file.path,
            message: `Public route reads private data project "${rf.project}"`,
            recommendedSkill: 'taskade-secure-app',
          });
        }
      }
    }
  }

  // --- B. Access & Sign-in Gate (`taskade-secure-app`) ---
  if ((input.audience === 'client_portal' || input.audience === 'internal_staff') && input.signupMode === 'open') {
    findings.push({
      id: 'SEC-SIGNUP-OPEN',
      category: 'SECURITY',
      severity: 'critical',
      location: 'Publish > Who can open it',
      message: `${input.audience} allows open sign-up; change signupMode to "invite" (Only people I add)`,
      recommendedSkill: 'taskade-secure-app',
    });
  }
  if (input.signupMode === 'invite' && input.openSignupOtherApps.length > 0) {
    findings.push({
      id: 'SEC-CROSS-APP-BLEED',
      category: 'SECURITY',
      severity: 'high',
      location: 'App users (space-level)',
      message: `Other space app(s) [${[...input.openSignupOtherApps].sort().join(', ')}] have open sign-up; pre-rule accounts can still sign in here`,
      recommendedSkill: 'taskade-secure-app',
    });
  }

  for (const proj of [...input.projects].sort((a, b) => a.name.localeCompare(b.name))) {
    if (proj.hasPrivateData) {
      if (
        proj.accessSetting === 'anyone_view' ||
        proj.accessSetting === 'anyone_view_change' ||
        proj.accessSetting === 'not_chosen'
      ) {
        findings.push({
          id: `SEC-LIST-${proj.name}`,
          category: 'SECURITY',
          severity: 'critical',
          location: `Project:${proj.name}`,
          message: `Private list "${proj.name}" has access "${proj.accessSetting}"; visitors can read private data`,
          recommendedSkill: 'taskade-secure-app',
        });
      }
      if (input.audience === 'client_portal') {
        if (!input.privateEntriesEnabled || !proj.ownerField) {
          findings.push({
            id: `SEC-PRIVENTRIES-${proj.name}`,
            category: 'SECURITY',
            severity: 'critical',
            location: `Project:${proj.name}`,
            message: `Client portal list "${proj.name}" lacks Private Entries with an owner field; signed-in clients can read each other's rows`,
            recommendedSkill: 'taskade-secure-app',
          });
        } else if (!input.twoAccountTested) {
          findings.push({
            id: `SEC-TWOACCT-${proj.name}`,
            category: 'SECURITY',
            severity: 'medium',
            location: `Project:${proj.name}`,
            message: 'Private Entries configured but not yet verified with two separate test accounts',
            recommendedSkill: 'taskade-secure-app',
          });
        }
      }
    }

    // Sample data checks (`taskade-check-app`)
    if (proj.sampleRows.length === 0) {
      findings.push({
        id: `CHK-EMPTY-${proj.name}`,
        category: 'CHECK',
        severity: 'medium',
        location: `Project:${proj.name}`,
        message: `Project "${proj.name}" has 0 sample rows; new visitors will see an empty page`,
        recommendedSkill: 'taskade-check-app',
      });
    }
    if (
      proj.distinctReferencedEntities !== undefined &&
      proj.distinctReferencedEntities > proj.sampleRows.length &&
      proj.sampleRows.length > 0
    ) {
      gdfCounts.schemaDrift += 1;
      findings.push({
        id: `GDF-DESYNC-${proj.name}`,
        category: 'GDF',
        severity: 'medium',
        location: `Project:${proj.name}`,
        message: `Cross-project sample desync (like live Invoice Flow Studio): "${proj.name}" has ${proj.sampleRows.length} rows but ${proj.distinctReferencedEntities} distinct entities appear in related records`,
        recommendedSkill: 'taskade-check-app',
      });
    }

    let unmarkedCount = 0;
    let staleDates = 0;
    for (const row of proj.sampleRows) {
      if (!row.markedSample) unmarkedCount += 1;
      for (const em of row.emails) {
        if (isFreeMail(em)) {
          findings.push({
            id: `SEC-PII-${proj.name}-${em}`,
            category: 'SECURITY',
            severity: 'critical',
            location: `Project:${proj.name}`,
            message: `Sample row exposes real free-mail address "${em}"; use @example.com`,
            recommendedSkill: 'taskade-secure-app',
          });
        }
      }
      if (row.dueDateIso && row.dueDateIso < input.todayIso) {
        staleDates += 1;
      }
    }
    if (unmarkedCount > 0) {
      findings.push({
        id: `CHK-UNMARKED-${proj.name}`,
        category: 'CHECK',
        severity: 'low',
        location: `Project:${proj.name}`,
        message: `${unmarkedCount} sample row(s) in "${proj.name}" are not marked with Sample`,
        recommendedSkill: 'taskade-check-app',
      });
    }
    if (staleDates > 0) {
      findings.push({
        id: `CHK-STALEDATE-${proj.name}`,
        category: 'CHECK',
        severity: 'low',
        location: `Project:${proj.name}`,
        message: `${staleDates} sample date(s) in "${proj.name}" are in the past relative to ${input.todayIso}`,
        recommendedSkill: 'taskade-check-app',
      });
    }
  }

  // --- C. First screen & Automation checks (`taskade-check-app` + `taskade-secure-app`) ---
  if (!input.hasManualFirstScreenAction) {
    findings.push({
      id: 'CHK-FIRST-SCREEN-MANUAL',
      category: 'CHECK',
      severity: 'high',
      location: 'HomePage',
      message: 'First screen lacks a manual save action (createNode); unusable on Free plans with 0 AI credits',
      recommendedSkill: 'taskade-fix-first-screen',
    });
  }

  for (const auto of [...input.automations].sort((a, b) => a.name.localeCompare(b.name))) {
    if (auto.triggeredByPublicList && auto.sendsExternal && !auto.hasApprovalStep) {
      findings.push({
        id: `SEC-AUTO-APPROVAL-${auto.name}`,
        category: 'SECURITY',
        severity: 'critical',
        location: `Automation:${auto.name}`,
        message: `Public-list automation "${auto.name}" triggers external action without a human Wait-for-Approval step`,
        recommendedSkill: 'taskade-fix-flows',
      });
    }
    if (auto.usesBuiltInEmailToClient) {
      findings.push({
        id: `CHK-BUILTIN-EMAIL-${auto.name}`,
        category: 'CHECK',
        severity: 'high',
        location: `Automation:${auto.name}`,
        message: `Built-in Send Email only reaches verified workspace members; connect Gmail/Outlook to mail external clients`,
        recommendedSkill: 'taskade-fix-flows',
      });
    }
    if (auto.scheduleCadence === 'hourly' && auto.hasAiStep) {
      findings.push({
        id: `CHK-AI-BURN-${auto.name}`,
        category: 'CHECK',
        severity: 'medium',
        location: `Automation:${auto.name}`,
        message: `Hourly scheduled AI step in "${auto.name}" burns monthly automation runs and AI credits continuously`,
        recommendedSkill: 'taskade-fix-flows',
      });
    }
  }

  // --- D. Publish / Backup Gate (`taskade-publish-app`) ---
  if (!input.hasTskBackup) {
    findings.push({
      id: 'PUB-NO-TSK-BACKUP',
      category: 'PUBLISH',
      severity: 'high',
      location: 'Publish > Download .tsk',
      message: 'No full .tsk copy recorded before release; create a .tsk backup before publishing',
      recommendedSkill: 'taskade-publish-app',
    });
  }

  const severityCounts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) {
    severityCounts[f.severity] += 1;
  }

  const rankWeight: Record<PreflightFinding['severity'], number> = {
    critical: 0,
    high: 1,
    medium: 2,
    low: 3,
  };
  const sortedFindings = [...findings].sort(
    (a, b) => rankWeight[a.severity] - rankWeight[b.severity] || a.id.localeCompare(b.id),
  );
  const orderedRemediation = sortedFindings.map(
    (f) => `[${f.severity.toUpperCase()}] (${f.recommendedSkill}) ${f.location}: ${f.message}`,
  );

  return {
    launchReady: severityCounts.critical === 0 && severityCounts.high === 0,
    appName: input.appName,
    severityCounts,
    gdfCounts,
    findings: sortedFindings,
    orderedRemediation,
  };
}

// ============================================================================
// 3. OpenAPI Codegen & v2 Pruner X-Ray (`taskade/mcp@07eb164` Issue #186)
// ============================================================================

export interface OpenApiCodegenAuditInput {
  mode: 'head' | 'patched';
  exportName: string;
  method: string;
  hasNullableAllOf: boolean;
  isSelfReferential: boolean;
  exampleHasLiteralRef: boolean;
  schemaHasRealExternalRef: boolean;
  refPointer?: string;
}

export interface OpenApiCodegenAuditResult {
  ok: boolean;
  mode: 'head' | 'patched';
  nullPreserved: boolean;
  emittedSchemaShape: string;
  stackOverflowRisk: boolean;
  falseRefRejection: boolean;
  externalRefBlocked: boolean;
  exportNameValid: boolean;
  methodSupported: boolean;
  capturedSchemaName: string | null;
  schemaPruneBug: boolean;
  issues: string[];
}

const JS_IDENT_RE = /^[A-Za-z_$][A-Za-z0-9_$]*$/;

export function auditOpenApiCodegen(input: OpenApiCodegenAuditInput): OpenApiCodegenAuditResult {
  const issues: string[] = [];
  const methodUpper = input.method.toUpperCase();
  const exportNameIsIdent = JS_IDENT_RE.test(input.exportName);

  // Sub-schema $ref root capture in gen-taskade-mcp-tools-v2.ts
  let capturedSchemaName: string | null = null;
  let schemaPruneBug = false;
  if (input.refPointer) {
    if (input.mode === 'head') {
      const m = /#\/components\/schemas\/(.+)$/.exec(input.refPointer);
      capturedSchemaName = m ? m[1] : null;
      if (capturedSchemaName && capturedSchemaName.includes('/')) {
        schemaPruneBug = true;
        issues.push(
          `PRUNE_SUBSCHEMA_REF_BUG: regex captured "${capturedSchemaName}" instead of "${capturedSchemaName.split('/')[0]}"`,
        );
      }
    } else {
      const m = /^#\/components\/schemas\/([^/]+)/.exec(input.refPointer);
      capturedSchemaName = m ? m[1] : null;
    }
  }

  let nullPreserved = true;
  let emittedSchemaShape = 'z.object({...})';
  if (input.hasNullableAllOf) {
    if (input.mode === 'head') {
      nullPreserved = false;
      emittedSchemaShape = 'z.object({...}) // BUG: null erased by normalizeAllOf';
      issues.push('NULLABLE_ALLOF_LOST: normalizeAllOf overwrote type:"null" with type:"object"');
    } else {
      nullPreserved = true;
      emittedSchemaShape = 'z.union([z.object({...}), z.null()])';
    }
  }

  const stackOverflowRisk = input.isSelfReferential && input.mode === 'head';
  if (stackOverflowRisk) {
    issues.push('SELF_REF_STACK_OVERFLOW: convertOpenApiSchemaToJsonSchema / normalizeAllOf lacks cycle WeakSet');
  }

  const falseRefRejection = input.exampleHasLiteralRef && !input.schemaHasRealExternalRef && input.mode === 'head';
  if (falseRefRejection) {
    issues.push('FALSE_EXAMPLE_REF_REJECT: hasRef() rejected literal "$ref" inside example/examples/default');
  }
  const externalRefBlocked = input.schemaHasRealExternalRef;
  if (externalRefBlocked) {
    issues.push('EXTERNAL_REF_BLOCKED: remote spec contains external $ref in schema position');
  }

  const exportNameValid = exportNameIsIdent;
  if (!exportNameValid) {
    if (input.mode === 'head') {
      issues.push(`UNVALIDATED_EXPORT_NAME: HEAD interpolates invalid identifier "${input.exportName}" into TypeScript output`);
    } else {
      issues.push(`INVALID_EXPORT_NAME_REJECTED: exportName "${input.exportName}" rejected by identifier guard`);
    }
  }

  const headMethods = new Set(['GET', 'POST', 'PUT', 'DELETE', 'PATCH']);
  const patchedMethods = new Set(['GET', 'HEAD', 'POST', 'PUT', 'DELETE', 'PATCH']);
  const methodSupported = input.mode === 'head' ? headMethods.has(methodUpper) : patchedMethods.has(methodUpper);
  if (!methodSupported) {
    issues.push(`UNSUPPORTED_METHOD: ${methodUpper} is not in ToolCallOpenApiOperation['method']`);
  }

  const ok =
    issues.length === 0 ||
    (input.mode === 'patched' &&
      !stackOverflowRisk &&
      !falseRefRejection &&
      !schemaPruneBug &&
      nullPreserved &&
      exportNameValid &&
      methodSupported &&
      !externalRefBlocked);

  return {
    ok,
    mode: input.mode,
    nullPreserved,
    emittedSchemaShape,
    stackOverflowRisk,
    falseRefRejection,
    externalRefBlocked,
    exportNameValid,
    methodSupported,
    capturedSchemaName,
    schemaPruneBug,
    issues,
  };
}

// ============================================================================
// 4. Signed Webhook (`X-Taskade-Signature-V2`) & Integration Client Verifier
// ============================================================================

export interface WebhookVerifyInput {
  mode: 'head_n8n' | 'patched';
  secret: string;
  timestamp: string;
  rawBody: string;
  signatureHeader: string;
  nowSeconds: number;
  targetUrl: string;
  baseUrl: string;
  redirectStatus?: number;
}

export interface WebhookVerifyResult {
  valid: boolean;
  mode: 'head_n8n' | 'patched';
  expectedSignature: string;
  ageSeconds: number | null;
  emptySecretBypass: boolean;
  baseUrlValid: boolean;
  normalizedBaseUrl: string;
  redirectBlocked: boolean;
  deletePath: string;
  errors: string[];
}

export const MAX_SIGNATURE_AGE_SECONDS = 300;

function parseHostAndScheme(rawUrl: string): { scheme: string; host: string } | null {
  const m = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/([^/?#]+)/.exec(rawUrl.trim());
  if (!m) return null;
  const scheme = m[1].toLowerCase();
  let authority = m[2].toLowerCase();
  const atIdx = authority.lastIndexOf('@');
  if (atIdx >= 0) authority = authority.slice(atIdx + 1);
  let host = authority;
  if (host.startsWith('[')) {
    const closeIdx = host.indexOf(']');
    host = closeIdx >= 0 ? host.slice(1, closeIdx) : host;
  } else {
    const colonIdx = host.indexOf(':');
    if (colonIdx >= 0) host = host.slice(0, colonIdx);
  }
  return { scheme, host };
}

export function verifyWebhookDelivery(input: WebhookVerifyInput): WebhookVerifyResult {
  const errors: string[] = [];
  const expectedDigest = hmacSha256Hex(input.secret, `${input.timestamp}.${input.rawBody}`);
  const expectedSignature = `sha256=${expectedDigest}`;

  let ageSeconds: number | null = null;
  const tsNumeric = /^\d+$/.test(input.timestamp);
  if (tsNumeric) {
    ageSeconds = Math.abs(input.nowSeconds - Number(input.timestamp));
  }

  let emptySecretBypass = false;
  let sigOk = true;

  if (!input.secret) {
    if (input.mode === 'head_n8n') {
      emptySecretBypass = true;
    } else {
      sigOk = false;
      errors.push('EMPTY_SECRET_REJECTED: webhook signing secret must be non-empty');
    }
  }
  if (!input.signatureHeader) {
    sigOk = false;
    errors.push('MISSING_SIGNATURE_HEADER: X-Taskade-Signature-V2 is required (v1 downgrade forbidden)');
  }
  if (!tsNumeric) {
    sigOk = false;
    errors.push('INVALID_TIMESTAMP: X-Taskade-Timestamp must be Unix epoch seconds');
  } else if (ageSeconds !== null && ageSeconds > MAX_SIGNATURE_AGE_SECONDS) {
    sigOk = false;
    errors.push(
      `REPLAY_WINDOW_EXCEEDED: delivery age ${ageSeconds}s exceeds MAX_SIGNATURE_AGE_SECONDS (${MAX_SIGNATURE_AGE_SECONDS}s)`,
    );
  }

  if (sigOk && !timingSafeEqualStr(expectedSignature, input.signatureHeader)) {
    sigOk = false;
    errors.push('SIGNATURE_MISMATCH: X-Taskade-Signature-V2 does not match HMAC-SHA256(secret, timestamp.rawBody)');
  }

  if (emptySecretBypass && sigOk) {
    errors.push('N8N_EMPTY_SECRET_BYPASS: HEAD n8n TaskadeTrigger accepted delivery signed with empty string ""');
  }

  const normalizedBaseUrl = input.baseUrl.replace(/\/+$/, '');
  const parsed = parseHostAndScheme(normalizedBaseUrl);
  const isLoopback = parsed !== null && (parsed.host === 'localhost' || parsed.host === '127.0.0.1' || parsed.host === '::1');
  const baseUrlValid = parsed !== null && (parsed.scheme === 'https' || (parsed.scheme === 'http' && isLoopback));
  if (!baseUrlValid) {
    errors.push(`INSECURE_BASE_URL: baseUrl "${input.baseUrl}" must use https:// (or loopback http://)`);
  }

  let redirectBlocked = false;
  if (input.redirectStatus !== undefined && input.redirectStatus >= 300 && input.redirectStatus < 400) {
    if (input.mode === 'patched') {
      redirectBlocked = true;
      errors.push(`REDIRECT_BLOCKED: refused to follow HTTP ${input.redirectStatus} redirect with Bearer credentials`);
    } else {
      errors.push(`REDIRECT_CREDENTIAL_RISK: HTTP ${input.redirectStatus} redirect followed without redirect:"manual"`);
    }
  }

  const deletePath = `/api/v2/webhooks/${encodeURIComponent(input.targetUrl)}`;
  const valid =
    sigOk &&
    !emptySecretBypass &&
    baseUrlValid &&
    !(input.redirectStatus !== undefined && input.redirectStatus >= 300 && input.redirectStatus < 400);

  return {
    valid,
    mode: input.mode,
    expectedSignature,
    ageSeconds,
    emptySecretBypass,
    baseUrlValid,
    normalizedBaseUrl,
    redirectBlocked,
    deletePath,
    errors,
  };
}

// ============================================================================
// 5. ISO-8601 Temporal Duration Parser (`taskade/temporal-parser@c2d4075` #23)
// ============================================================================

export interface TemporalDurationInput {
  mode: 'head' | 'patched';
  expr: string;
}

export interface TemporalDurationResult {
  ok: boolean;
  mode: 'head' | 'patched';
  expr: string;
  components: Record<string, number | string>;
  canonical: string;
  totalSeconds: number | null;
  truncatedFraction: boolean;
  error: string | null;
}

function formatDurationCanonical(c: Record<string, number | string>): string {
  let out = 'P';
  if (c.years !== undefined) out += `${c.years}Y`;
  if (c.months !== undefined) out += `${c.months}M`;
  if (c.weeks !== undefined) out += `${c.weeks}W`;
  if (c.days !== undefined) out += `${c.days}D`;
  const hasTime = c.hours !== undefined || c.minutes !== undefined || c.seconds !== undefined;
  if (hasTime) {
    out += 'T';
    if (c.hours !== undefined) out += `${c.hours}H`;
    if (c.minutes !== undefined) out += `${c.minutes}M`;
    if (c.seconds !== undefined) {
      out += `${c.seconds}`;
      if (typeof c.secondsFraction === 'string' && c.secondsFraction.length > 0) {
        out += `.${c.secondsFraction}`;
      }
      out += 'S';
    }
  }
  return out;
}

export function parseTemporalDuration(input: TemporalDurationInput): TemporalDurationResult {
  const s = input.expr.trim();
  if (!s.startsWith('P') || s.length < 2) {
    return {
      ok: false,
      mode: input.mode,
      expr: input.expr,
      components: {},
      canonical: '',
      totalSeconds: null,
      truncatedFraction: false,
      error: "Duration must start with 'P'",
    };
  }

  let idx = 1;
  let inTime = false;
  let sawFraction = false;
  let truncatedFraction = false;
  const c: Record<string, number | string> = {};

  const applyFractionSeconds = (fracDigits: string, secondsPerUnit: number) => {
    const padded = fracDigits.slice(0, 9).padEnd(9, '0');
    const totalNanos = BigInt(padded) * BigInt(secondsPerUnit);
    const wholeSec = Number(totalNanos / 1_000_000_000n);
    const remNanos = totalNanos % 1_000_000_000n;
    const extraMin = Math.floor(wholeSec / 60);
    const remSec = wholeSec % 60;
    if (extraMin > 0) c.minutes = ((c.minutes as number | undefined) ?? 0) + extraMin;
    if (remSec > 0 || remNanos > 0n) c.seconds = ((c.seconds as number | undefined) ?? 0) + remSec;
    if (remNanos > 0n) {
      c.secondsFraction = remNanos.toString().padStart(9, '0').replace(/0+$/, '');
    }
  };

  while (idx < s.length) {
    if (s[idx] === 'T') {
      if (inTime) {
        return {
          ok: false,
          mode: input.mode,
          expr: input.expr,
          components: {},
          canonical: '',
          totalSeconds: null,
          truncatedFraction: false,
          error: "Duplicate 'T' designator",
        };
      }
      if (input.mode === 'patched' && sawFraction) {
        return {
          ok: false,
          mode: input.mode,
          expr: input.expr,
          components: {},
          canonical: '',
          totalSeconds: null,
          truncatedFraction: false,
          error: 'Fractional value is only allowed on the lowest-order duration unit',
        };
      }
      inTime = true;
      idx += 1;
      continue;
    }

    const match = /^(\d+)(?:[.,](\d+))?([A-Za-z])/.exec(s.slice(idx));
    if (!match) {
      return {
        ok: false,
        mode: input.mode,
        expr: input.expr,
        components: {},
        canonical: '',
        totalSeconds: null,
        truncatedFraction: false,
        error: `Unexpected token near "${s.slice(idx)}"`,
      };
    }

    if (input.mode === 'patched' && sawFraction) {
      return {
        ok: false,
        mode: input.mode,
        expr: input.expr,
        components: {},
        canonical: '',
        totalSeconds: null,
        truncatedFraction: false,
        error: 'Fractional value is only allowed on the lowest-order duration unit',
      };
    }

    const whole = Number(match[1]);
    const frac = match[2];
    const unit = match[3];
    idx += match[0].length;
    if (frac !== undefined) sawFraction = true;

    if (!inTime) {
      if (frac !== undefined) {
        if (input.mode === 'patched') {
          return {
            ok: false,
            mode: input.mode,
            expr: input.expr,
            components: {},
            canonical: '',
            totalSeconds: null,
            truncatedFraction: false,
            error: `Fractional date duration unit '${unit}' is not supported`,
          };
        }
        truncatedFraction = true;
      }
      if (unit === 'Y') c.years = ((c.years as number | undefined) ?? 0) + whole;
      else if (unit === 'M') c.months = ((c.months as number | undefined) ?? 0) + whole;
      else if (unit === 'W') c.weeks = ((c.weeks as number | undefined) ?? 0) + whole;
      else if (unit === 'D') c.days = ((c.days as number | undefined) ?? 0) + whole;
      else {
        return {
          ok: false,
          mode: input.mode,
          expr: input.expr,
          components: {},
          canonical: '',
          totalSeconds: null,
          truncatedFraction: false,
          error: `Invalid duration unit '${unit}' in date part`,
        };
      }
    } else {
      if (unit === 'H') {
        c.hours = ((c.hours as number | undefined) ?? 0) + whole;
        if (frac !== undefined) {
          if (input.mode === 'head') truncatedFraction = true;
          else applyFractionSeconds(frac, 3600);
        }
      } else if (unit === 'M') {
        c.minutes = ((c.minutes as number | undefined) ?? 0) + whole;
        if (frac !== undefined) {
          if (input.mode === 'head') truncatedFraction = true;
          else applyFractionSeconds(frac, 60);
        }
      } else if (unit === 'S') {
        c.seconds = ((c.seconds as number | undefined) ?? 0) + whole;
        if (frac !== undefined && frac.length > 0) {
          c.secondsFraction = frac;
        }
      } else {
        return {
          ok: false,
          mode: input.mode,
          expr: input.expr,
          components: {},
          canonical: '',
          totalSeconds: null,
          truncatedFraction: false,
          error: `Invalid duration unit '${unit}' in time part`,
        };
      }
    }
  }

  const hasCalendarUnits = c.years !== undefined || c.months !== undefined;
  let totalSeconds: number | null = null;
  if (!hasCalendarUnits) {
    const secs =
      ((c.weeks as number | undefined) ?? 0) * 604800 +
      ((c.days as number | undefined) ?? 0) * 86400 +
      ((c.hours as number | undefined) ?? 0) * 3600 +
      ((c.minutes as number | undefined) ?? 0) * 60 +
      ((c.seconds as number | undefined) ?? 0);
    totalSeconds = secs;
  }

  return {
    ok: !truncatedFraction,
    mode: input.mode,
    expr: input.expr,
    components: c,
    canonical: formatDurationCanonical(c),
    totalSeconds,
    truncatedFraction,
    error: truncatedFraction ? 'HEAD parser silently dropped non-second decimal fraction' : null,
  };
}

// ============================================================================
// 6. Live API Surface Router & Rate-Limit / Plan Quota Planner
// ============================================================================

export interface ApiSurfacePlanInput {
  plan: TaskadePlan;
  needsCapabilities: string[];
  requestsPerMinutePerIp: number;
  dailyMcpCallsPerUser: number;
  usesByok: boolean;
  automationAiStepsUseAuto: boolean;
  freeEmailVerified: boolean;
}

export interface CapabilityRoute {
  capability: string;
  surface: 'rest_v1' | 'action_v2' | 'hosted_mcp' | 'v1_and_v2' | 'unsupported';
  endpoint: string;
  planRequired: TaskadePlan;
  note: string;
}

export interface ApiSurfacePlanResult {
  feasible: boolean;
  plan: TaskadePlan;
  dailyMcpLimit: number;
  ipRateLimitPerMin: number;
  surfaceRouting: CapabilityRoute[];
  blockers: string[];
  warnings: string[];
}

const PLAN_RANK: Record<TaskadePlan, number> = {
  free: 0,
  starter: 1,
  pro: 2,
  business: 3,
  max: 4,
  enterprise: 5,
};

const DAILY_MCP_LIMIT: Record<TaskadePlan, number> = {
  free: 100,
  starter: 1000,
  pro: 2000,
  business: 5000,
  max: 10000,
  enterprise: 10000,
};

const CAPABILITY_TABLE: Record<string, Omit<CapabilityRoute, 'capability'>> = {
  prompt_agent: {
    surface: 'action_v2',
    endpoint: 'POST /api/v2/promptAgent (or Hosted MCP prompt_agent)',
    planRequired: 'free',
    note: 'Unavailable in REST API v1; does not read private agent memory or Playbooks',
  },
  read_task_dates_notes_assignees: {
    surface: 'rest_v1',
    endpoint: 'GET /api/v1/projects/{projectId}/tasks/{taskId}/{date|note|assignees}',
    planRequired: 'free',
    note: 'REST v1 only; Action API v2 listTasks returns no custom field values, dates, or notes',
  },
  set_field: {
    surface: 'action_v2',
    endpoint: 'POST /api/v2/setField (or Hosted MCP set_field)',
    planRequired: 'free',
    note: 'Present in live v2 spec (65 paths) but missing from taskade/mcp@07eb164 bundled taskade-public.v2.json (64 paths)',
  },
  signed_webhooks: {
    surface: 'action_v2',
    endpoint: 'POST /api/v2/webhooks (X-Taskade-Signature-V2 HMAC-SHA256)',
    planRequired: 'pro',
    note: 'Returns 402 PAYMENT_REQUIRED on Free/Starter; 6 event types only (no agent.convo or automation.run)',
  },
  export_bundle: {
    surface: 'v1_and_v2',
    endpoint: 'POST /api/v2/exportBundle or GET /api/v1/bundles/{spaceId}/export/zip',
    planRequired: 'pro',
    note: 'Returns 402 PAYMENT_REQUIRED on Free/Starter; use ZIP/.tsk when bundle includes media',
  },
  build_app_eve: {
    surface: 'hosted_mcp',
    endpoint: 'Hosted MCP build_app + get_build (https://www.taskade.com/mcp)',
    planRequired: 'starter',
    note: 'Free accounts start with 0 AI credits; requires user Run click in Taskade',
  },
  app_access_audit: {
    surface: 'hosted_mcp',
    endpoint: 'Hosted MCP app_access + app_users + set_app_list_private',
    planRequired: 'free',
    note: 'Workspace owner required for app_users and set_app_list_private',
  },
  delete_project: {
    surface: 'unsupported',
    endpoint: 'Not exposed in REST v1, Action v2, or Hosted MCP',
    planRequired: 'free',
    note: 'Use archiveProject (v2) or completeProject (v1/v2) instead',
  },
  read_agent_private_memory: {
    surface: 'unsupported',
    endpoint: 'No public API or MCP operation',
    planRequired: 'free',
    note: 'Store editable shared state in a workspace Memory Project readable via read_project',
  },
};

export function planApiSurfaceAndQuotas(input: ApiSurfacePlanInput): ApiSurfacePlanResult {
  const dailyMcpLimit = DAILY_MCP_LIMIT[input.plan];
  const ipRateLimitPerMin = 40;
  const blockers: string[] = [];
  const warnings: string[] = [];
  const surfaceRouting: CapabilityRoute[] = [];

  for (const cap of [...input.needsCapabilities].sort()) {
    const entry = CAPABILITY_TABLE[cap];
    if (!entry) {
      warnings.push(`UNKNOWN_CAPABILITY: "${cap}" not in live Taskade v1/v2/MCP catalog`);
      continue;
    }
    surfaceRouting.push({ capability: cap, ...entry });
    if (entry.surface === 'unsupported') {
      blockers.push(`UNSUPPORTED_CAPABILITY: ${cap} — ${entry.note}`);
    } else if (PLAN_RANK[input.plan] < PLAN_RANK[entry.planRequired]) {
      blockers.push(
        `PLAN_GATE_402: ${cap} requires ${entry.planRequired} plan (current: ${input.plan})`,
      );
    }
  }

  if (input.plan === 'free' && !input.freeEmailVerified) {
    blockers.push('FREE_UNVERIFIED_EMAIL: Free workspace MCP and PAT calls require a verified email address');
  }
  if (input.requestsPerMinutePerIp > ipRateLimitPerMin) {
    blockers.push(
      `IP_RATE_LIMIT_429: ${input.requestsPerMinutePerIp} req/min exceeds shared 40 req/60s per-IP bucket across v1, v2, and 401s`,
    );
  }
  if (input.dailyMcpCallsPerUser > dailyMcpLimit) {
    blockers.push(
      `DAILY_MCP_QUOTA_EXCEEDED: ${input.dailyMcpCallsPerUser} calls/day exceeds ${input.plan} limit (${dailyMcpLimit}/day)`,
    );
  }
  if (input.usesByok && PLAN_RANK[input.plan] < PLAN_RANK.pro) {
    blockers.push(`BYOK_PLAN_GATE: BYOK requires Pro or higher (current: ${input.plan})`);
  }
  if (input.usesByok && input.automationAiStepsUseAuto) {
    warnings.push(
      'BYOK_AUTO_CREDIT_DRAIN: Automation AI steps set to TSK-Auto consume Taskade AI credits instead of your BYOK key (plus 10-credit step fee caveats)',
    );
  }
  const hasBothV1AndV2 =
    surfaceRouting.some((r) => r.surface === 'rest_v1') &&
    surfaceRouting.some((r) => r.surface === 'action_v2');
  if (hasBothV1AndV2) {
    warnings.push(
      'SPLIT_V1_V2_SURFACE: Workflow spans both REST API v1 and Action API v2; both share the 40 req/60s IP bucket',
    );
  }

  return {
    feasible: blockers.length === 0,
    plan: input.plan,
    dailyMcpLimit,
    ipRateLimitPerMin,
    surfaceRouting,
    blockers,
    warnings,
  };
}

// ============================================================================
// 7. Eval Dispatch & 60-Case Canonical SHA-256 Parity Runner
// ============================================================================

export type EvalOperation =
  | 'audit_bundle_roundtrip'
  | 'preflight_genesis_app'
  | 'audit_openapi_codegen'
  | 'verify_webhook_delivery'
  | 'parse_temporal_duration'
  | 'plan_api_surface_and_quotas';

export interface EvalCase {
  id: string;
  operation: EvalOperation;
  description: string;
  input: Record<string, unknown>;
  expect: Record<string, unknown>;
}

export interface EvalCaseOutcome {
  id: string;
  operation: EvalOperation;
  passed: boolean;
  mismatches: string[];
  output: unknown;
}

export interface EvalSuiteResult {
  total: number;
  passed: number;
  failed: number;
  sha256: string;
  outcomes: EvalCaseOutcome[];
}

export function executeOperation(operation: EvalOperation, input: Record<string, unknown>): unknown {
  switch (operation) {
    case 'audit_bundle_roundtrip':
      return auditBundleRoundtrip(input as unknown as BundleRoundtripInput);
    case 'preflight_genesis_app':
      return preflightGenesisApp(input as unknown as GenesisPreflightInput);
    case 'audit_openapi_codegen':
      return auditOpenApiCodegen(input as unknown as OpenApiCodegenAuditInput);
    case 'verify_webhook_delivery':
      return verifyWebhookDelivery(input as unknown as WebhookVerifyInput);
    case 'parse_temporal_duration':
      return parseTemporalDuration(input as unknown as TemporalDurationInput);
    case 'plan_api_surface_and_quotas':
      return planApiSurfaceAndQuotas(input as unknown as ApiSurfacePlanInput);
  }
}

export function runEvalSuite(cases: EvalCase[]): EvalSuiteResult {
  const outcomes: EvalCaseOutcome[] = [];
  const canonicalRecords: Array<{ id: string; operation: string; output: unknown }> = [];

  for (const c of cases) {
    const output = executeOperation(c.operation, c.input) as Record<string, unknown>;
    const mismatches: string[] = [];
    for (const [key, expected] of Object.entries(c.expect)) {
      const actual = output[key];
      if (canonicalJson(actual) !== canonicalJson(expected)) {
        mismatches.push(`${key}: expected ${canonicalJson(expected)}, got ${canonicalJson(actual)}`);
      }
    }
    outcomes.push({
      id: c.id,
      operation: c.operation,
      passed: mismatches.length === 0,
      mismatches,
      output,
    });
    canonicalRecords.push({ id: c.id, operation: c.operation, output });
  }

  const passed = outcomes.filter((o) => o.passed).length;
  const digest = sha256Hex(canonicalJson(canonicalRecords));

  return {
    total: outcomes.length,
    passed,
    failed: outcomes.length - passed,
    sha256: digest,
    outcomes,
  };
}
