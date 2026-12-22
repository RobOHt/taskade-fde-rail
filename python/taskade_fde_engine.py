"""
Taskade FDE Rail — Deterministic Verification Engine (Python 3.13 stdlib)

Mirrors `src/engine/taskadeFdeEngine.ts` byte-for-byte across all 60 cases in `evals/cases.json`.
Zero external dependencies (Python standard library only).

Covers:
  1. App Kit Round-Trip & SpaceBundleData Compiler (`taskade/app-kit-template@503e574` Issue #9)
  2. Genesis Pre-Flight: GDF Static Analyzer + `taskade-check-app` + `taskade-secure-app` + `taskade-publish-app`
  3. `@taskade/mcp-openapi-codegen` & `gen-taskade-mcp-tools-v2.ts` Audit (`taskade/mcp@07eb164` Issue #186)
  4. `X-Taskade-Signature-V2` HMAC-SHA256 Webhook & Integration Client Security Verifier (`taskade/integrations@be3d6c9`)
  5. ISO-8601 Temporal Duration Parser (`taskade/temporal-parser@c2d4075` Issue #23)
  6. Live REST v1 / Action v2 / Hosted MCP Surface Router & Rate-Limit / Plan Quota Planner
  7. Canonical 60-Case Eval Runner with live SHA-256 parity digest
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import urllib.parse
from pathlib import Path
from typing import Any

# ============================================================================
# 0. Cryptographic & Canonical JSON Primitives
# ============================================================================


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def hmac_sha256_hex(secret: str, message: str) -> str:
    return hmac.new(
        secret.encode("utf-8"),
        message.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def timing_safe_equal_str(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def canonical_json(value: Any) -> str:
    """Serialize to compact deterministic JSON matching TS `canonicalJson` byte-for-byte."""
    return json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=False)


# ============================================================================
# 1. App Kit Round-Trip & SpaceBundleData Compiler (Issue #9)
# ============================================================================

HEAD_TYPE_PREFIX: dict[str, str] = {
    "space-bundle-agent-item": "agent",
    "space-bundle-flow-item": "flow",
    "space-bundle-project-item": "proj",
    "space-bundle-app-item": "app",
}

FREE_MAIL_DOMAINS: set[str] = {
    "gmail.com",
    "yahoo.com",
    "hotmail.com",
    "outlook.com",
    "icloud.com",
    "protonmail.com",
}


def _is_free_mail(email: str) -> bool:
    parts = email.strip().lower().split("@")
    if len(parts) != 2:
        return False
    return parts[1] in FREE_MAIL_DOMAINS


def _check_plan_limits(
    plan: str,
    counts: dict[str, int],
    export_from_plan: str | None = None,
) -> list[str]:
    blockers: list[str] = []
    if export_from_plan in ("free", "starter"):
        blockers.append(
            f"EXPORT_402_PAYMENT_REQUIRED: exporting bundles from {export_from_plan} plan returns HTTP 402 (requires Pro or higher)"
        )
    if plan == "free":
        if counts["agents"] > 1:
            blockers.append(
                f"IMPORT_402_AGENTS: Free plan holds 1 agent (bundle has {counts['agents']})"
            )
        if counts["apps"] > 3:
            blockers.append(
                f"IMPORT_402_APPS: Free plan holds 3 apps (bundle has {counts['apps']})"
            )
        if counts["flows"] > 0:
            blockers.append(
                f"IMPORT_402_FLOWS: Free plan cannot import automations (bundle has {counts['flows']})"
            )
        if counts["teams"] > 0:
            blockers.append(
                f"IMPORT_402_TEAMS: AI Teams require Pro or higher (bundle has {counts['teams']})"
            )
    elif plan == "starter":
        if counts["agents"] > 3:
            blockers.append(
                f"IMPORT_402_AGENTS: Starter plan base limit is 3 agents (bundle has {counts['agents']})"
            )
        if counts["teams"] > 0:
            blockers.append(
                f"IMPORT_402_TEAMS: AI Teams require Pro or higher (bundle has {counts['teams']})"
            )
    return blockers


def audit_bundle_roundtrip(input_data: dict[str, Any]) -> dict[str, Any]:
    items: dict[str, dict[str, Any]] = input_data["items"]
    sorted_ids = sorted(items.keys())
    item_count_in = len(sorted_ids)
    findings: list[dict[str, str]] = []
    dropped_items: list[str] = []
    broken_links: list[str] = []
    id_map: dict[str, str] = {}

    mode = input_data["mode"]
    target_plan = input_data["targetPlan"]
    transport = input_data["transport"]
    export_from_plan = input_data.get("exportFromPlan")

    if mode == "head":
        keep_demo = input_data.get("keepDemoFiles") is not False
        demo_items_injected = 7 if keep_demo else 0
        emitted_items: list[dict[str, Any]] = []
        rank_idx = 0

        for item_id in sorted_ids:
            item = items[item_id]
            prefix = HEAD_TYPE_PREFIX.get(item["type"])
            if not prefix:
                dropped_items.append(item_id)
                findings.append(
                    {
                        "code": "HEAD_DROPPED_ITEM_TYPE",
                        "severity": "error",
                        "itemId": item_id,
                        "message": f"export.ts silently skipped {item['type']} with no warning",
                    }
                )
                continue
            if item["type"] == "space-bundle-app-item" and item.get("appFormat") == "1.1":
                dropped_items.append(item_id)
                findings.append(
                    {
                        "code": "HEAD_DROPPED_FORMAT_1_1_APP",
                        "severity": "error",
                        "itemId": item_id,
                        "message": f"assemble.ts reads only apps/*.json and ignores Format 1.1 directory apps/{item_id}/",
                    }
                )
                continue

            new_id = f"{prefix}-{item_id}"
            id_map[item_id] = new_id
            emitted_items.append(
                {
                    "origId": item_id,
                    "newId": new_id,
                    "item": item,
                    "rank": f"a{rank_idx}",
                }
            )
            rank_idx += 1

            if new_id != item_id:
                findings.append(
                    {
                        "code": "HEAD_ID_MUTATED",
                        "severity": "error",
                        "itemId": item_id,
                        "message": f'assemble.ts mutated ID "{item_id}" -> "{new_id}", breaking upstream references',
                    }
                )
            depends_on = item.get("dependsOn")
            if depends_on and len(depends_on) > 0:
                findings.append(
                    {
                        "code": "HEAD_DROPPED_DEPENDS_ON",
                        "severity": "error",
                        "itemId": item_id,
                        "message": f"export.ts stripped dependsOn [{', '.join(depends_on)}]",
                    }
                )
            preferences = item.get("preferences")
            if preferences and len(preferences) > 0:
                findings.append(
                    {
                        "code": "HEAD_DROPPED_PREFERENCES",
                        "severity": "warning",
                        "itemId": item_id,
                        "message": "export.ts stripped project preferences (e.g. defaultView)",
                    }
                )

        emitted_new_ids = {e["newId"] for e in emitted_items}
        for e in emitted_items:
            for ref in e["item"].get("references") or []:
                if ref not in emitted_new_ids:
                    msg = f"{e['newId']} -> {ref}"
                    broken_links.append(msg)
                    findings.append(
                        {
                            "code": "HEAD_BROKEN_CROSS_REF",
                            "severity": "error",
                            "itemId": e["origId"],
                            "message": f'Reference "{ref}" inside {e["newId"]} no longer matches any bundle item',
                        }
                    )

        if demo_items_injected > 0:
            findings.append(
                {
                    "code": "HEAD_DEMO_POLLUTION",
                    "severity": "error",
                    "itemId": "*",
                    "message": "export.ts left 7 template demo files in place; assemble.ts merged them into the workspace",
                }
            )

        total_out = len(emitted_items) + demo_items_injected
        ranks = [f"a{i}" for i in range(total_out)]
        lex_sorted = sorted(ranks)
        rank_order_valid = all(r == lex_sorted[idx] for idx, r in enumerate(ranks))
        if not rank_order_valid:
            findings.append(
                {
                    "code": "HEAD_LEXICOGRAPHIC_RANK_INVERSION",
                    "severity": "warning",
                    "itemId": "*",
                    "message": f'Unpadded ranks a0..a{total_out - 1} sort "a10" before "a2" lexicographically',
                }
            )

        counts = {
            "agents": sum(1 for e in emitted_items if e["item"]["type"] == "space-bundle-agent-item")
            + (2 if keep_demo else 0),
            "apps": sum(1 for e in emitted_items if e["item"]["type"] == "space-bundle-app-item")
            + (1 if keep_demo else 0),
            "flows": sum(1 for e in emitted_items if e["item"]["type"] == "space-bundle-flow-item")
            + (2 if keep_demo else 0),
            "teams": 0,
        }
        plan_blockers = _check_plan_limits(target_plan, counts, export_from_plan)
        for pb in plan_blockers:
            findings.append(
                {
                    "code": "PLAN_LIMIT_402",
                    "severity": "error",
                    "itemId": "*",
                    "message": pb,
                }
            )

        return {
            "ok": False,
            "mode": "head",
            "targetPlan": target_plan,
            "transport": transport,
            "itemCountIn": item_count_in,
            "itemCountOut": total_out,
            "demoItemsInjected": demo_items_injected,
            "idDriftCount": sum(1 for k, v in id_map.items() if k != v),
            "idMap": id_map,
            "droppedItems": sorted(dropped_items),
            "brokenLinks": sorted(broken_links),
            "planBlockers": plan_blockers,
            "rankOrderValid": rank_order_valid,
            "topologicalOrder": [],
            "headValidatorClaimedPass": True,
            "findings": findings,
        }

    # Patched mode
    kept_ids: list[str] = []
    for item_id in sorted_ids:
        item = items[item_id]
        if item["type"] == "space-bundle-media-item" and transport == "json":
            dropped_items.append(item_id)
            findings.append(
                {
                    "code": "JSON_MEDIA_REJECTED_400",
                    "severity": "error",
                    "itemId": item_id,
                    "message": "JSON import rejects media items with HTTP 400; switch transport to .tsk/.zip or strip media",
                }
            )
            continue
        id_map[item_id] = item_id
        kept_ids.append(item_id)

    kept_set = set(kept_ids)
    agent_set = {i for i in kept_ids if items[i]["type"] == "space-bundle-agent-item"}

    for item_id in kept_ids:
        item = items[item_id]
        for dep in item.get("dependsOn") or []:
            if dep not in kept_set:
                msg = f"{item_id} dependsOn {dep}"
                broken_links.append(msg)
                findings.append(
                    {
                        "code": "DANGLING_DEPENDS_ON",
                        "severity": "error",
                        "itemId": item_id,
                        "message": f'dependsOn references missing item "{dep}"',
                    }
                )
        for ref in item.get("references") or []:
            if ref not in kept_set:
                msg = f"{item_id} -> {ref}"
                broken_links.append(msg)
                findings.append(
                    {
                        "code": "BROKEN_CROSS_REF",
                        "severity": "error",
                        "itemId": item_id,
                        "message": f'Reference "{ref}" does not exist in assembled bundle',
                    }
                )
        if item["type"] == "space-bundle-agent-team-item":
            agent_ids = item.get("agentIds") or []
            for member_id in agent_ids:
                if member_id not in agent_set:
                    msg = f"{item_id} member {member_id}"
                    broken_links.append(msg)
                    findings.append(
                        {
                            "code": "MISSING_TEAM_AGENT",
                            "severity": "error",
                            "itemId": item_id,
                            "message": f'Agent team member "{member_id}" is not in the bundle (installer would silently drop it)',
                        }
                    )
            roles = item.get("memberRoles") or {}
            for member_id in sorted(roles.keys()):
                role = roles[member_id]
                if member_id not in agent_set or member_id not in agent_ids:
                    findings.append(
                        {
                            "code": "ORPHAN_TEAM_ROLE",
                            "severity": "warning",
                            "itemId": item_id,
                            "message": f'Role entry for "{member_id}" is not in agentIds and will be dropped on import',
                        }
                    )
                if len(role.strip()) == 0 or len(role) > 60 or re.search(r"[\r\n]", role):
                    findings.append(
                        {
                            "code": "INVALID_TEAM_ROLE",
                            "severity": "error",
                            "itemId": item_id,
                            "message": f'Role for "{member_id}" must be a single non-empty line <= 60 chars',
                        }
                    )
        for email in item.get("sampleEmails") or []:
            if _is_free_mail(email):
                findings.append(
                    {
                        "code": "SAMPLE_PII_EMAIL_LEAK",
                        "severity": "error",
                        "itemId": item_id,
                        "message": f'Sample row contains free-mail address "{email}"; replace with @example.com',
                    }
                )

    # Deterministic Kahn's topological sort on dependsOn
    in_degree: dict[str, int] = {i: 0 for i in kept_ids}
    dependents: dict[str, list[str]] = {i: [] for i in kept_ids}
    for item_id in kept_ids:
        unique_deps = sorted({d for d in (items[item_id].get("dependsOn") or []) if d in kept_set})
        for dep in unique_deps:
            dependents[dep].append(item_id)
            in_degree[item_id] += 1

    queue = sorted(i for i in kept_ids if in_degree[i] == 0)
    topological_order: list[str] = []
    while queue:
        queue.sort()
        cur = queue.pop(0)
        topological_order.append(cur)
        for nxt in sorted(dependents[cur]):
            in_degree[nxt] -= 1
            if in_degree[nxt] == 0:
                queue.append(nxt)

    if len(topological_order) != len(kept_ids):
        topo_set = set(topological_order)
        cycle_nodes = sorted(i for i in kept_ids if i not in topo_set)
        findings.append(
            {
                "code": "CIRCULAR_DEPENDS_ON",
                "severity": "error",
                "itemId": cycle_nodes[0],
                "message": f"Circular dependsOn cycle involving: {', '.join(cycle_nodes)}",
            }
        )

    counts = {
        "agents": sum(1 for i in kept_ids if items[i]["type"] == "space-bundle-agent-item"),
        "apps": sum(1 for i in kept_ids if items[i]["type"] == "space-bundle-app-item"),
        "flows": sum(1 for i in kept_ids if items[i]["type"] == "space-bundle-flow-item"),
        "teams": sum(1 for i in kept_ids if items[i]["type"] == "space-bundle-agent-team-item"),
    }
    plan_blockers = _check_plan_limits(target_plan, counts, export_from_plan)
    for pb in plan_blockers:
        findings.append(
            {
                "code": "PLAN_LIMIT_402",
                "severity": "error",
                "itemId": "*",
                "message": pb,
            }
        )

    has_error = any(f["severity"] == "error" for f in findings)
    return {
        "ok": not has_error,
        "mode": "patched",
        "targetPlan": target_plan,
        "transport": transport,
        "itemCountIn": item_count_in,
        "itemCountOut": len(kept_ids),
        "demoItemsInjected": 0,
        "idDriftCount": 0,
        "idMap": id_map,
        "droppedItems": sorted(dropped_items),
        "brokenLinks": sorted(broken_links),
        "planBlockers": plan_blockers,
        "rankOrderValid": True,
        "topologicalOrder": topological_order,
        "headValidatorClaimedPass": False,
        "findings": findings,
    }


# ============================================================================
# 2. Genesis Pre-Flight: GDF Static Analyzer + check/secure/publish-app Gate
# ============================================================================


def preflight_genesis_app(input_data: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    gdf_counts = {
        "importGraph": 0,
        "registryDrift": 0,
        "schemaDrift": 0,
        "namespaceCollision": 0,
    }

    projects: list[dict[str, Any]] = input_data["projects"]
    project_by_name: dict[str, dict[str, Any]] = {p["name"]: p for p in projects}

    # --- A. GDF Static Analysis across app source files ---
    for file in sorted(input_data["files"], key=lambda f: f["path"]):
        import_set = set(file["imports"])
        local_set = set(file["localDecls"])

        # Layer 1.1: Import Graph failures
        for comp in sorted(file["usedComponents"]):
            if comp not in import_set and comp not in local_set:
                gdf_counts["importGraph"] += 1
                findings.append(
                    {
                        "id": f"GDF-IMP-{gdf_counts['importGraph']}",
                        "category": "GDF",
                        "severity": "critical",
                        "location": file["path"],
                        "message": f"Import Graph failure: <{comp} /> used in JSX without import or local definition",
                        "recommendedSkill": "taskade-fix-app",
                    }
                )

        # Layer 1.4: Namespace Collisions
        for decl in sorted(file["localDecls"]):
            if decl in import_set:
                gdf_counts["namespaceCollision"] += 1
                findings.append(
                    {
                        "id": f"GDF-NS-{gdf_counts['namespaceCollision']}",
                        "category": "GDF",
                        "severity": "high",
                        "location": file["path"],
                        "message": f'Namespace Collision: local declaration "{decl}" shadows imported symbol',
                        "recommendedSkill": "taskade-fix-app",
                    }
                )

        # Layer 1.2: Router Registry Drift
        route_keys = {r["key"] for r in file["routes"]}
        for nav_key in sorted(file["navKeys"]):
            if nav_key not in route_keys:
                gdf_counts["registryDrift"] += 1
                findings.append(
                    {
                        "id": f"GDF-REG-{gdf_counts['registryDrift']}",
                        "category": "GDF",
                        "severity": "high",
                        "location": file["path"],
                        "message": f'Router Registry Drift: navigation key "{nav_key}" has no matching route in views registry',
                        "recommendedSkill": "taskade-fix-app",
                    }
                )
        for rt in file["routes"]:
            if rt["component"] not in import_set and rt["component"] not in local_set:
                gdf_counts["registryDrift"] += 1
                findings.append(
                    {
                        "id": f"GDF-REG-{gdf_counts['registryDrift']}",
                        "category": "GDF",
                        "severity": "critical",
                        "location": file["path"],
                        "message": f'Router Registry Drift: route "{rt["key"]}" points to missing component "{rt["component"]}"',
                        "recommendedSkill": "taskade-fix-app",
                    }
                )

        # Layer 1.3: UI-to-API Schema Drift (missing fields + mismatched enum values)
        for rf in file["readFields"]:
            proj = project_by_name.get(rf["project"])
            if proj is None:
                gdf_counts["schemaDrift"] += 1
                findings.append(
                    {
                        "id": f"GDF-SCH-{gdf_counts['schemaDrift']}",
                        "category": "GDF",
                        "severity": "critical",
                        "location": file["path"],
                        "message": f'Schema Drift: reads unknown project "{rf["project"]}"',
                        "recommendedSkill": "taskade-fix-app",
                    }
                )
                continue
            field_obj = next((f for f in proj["fields"] if f["name"] == rf["field"]), None)
            if field_obj is None:
                gdf_counts["schemaDrift"] += 1
                findings.append(
                    {
                        "id": f"GDF-SCH-{gdf_counts['schemaDrift']}",
                        "category": "GDF",
                        "severity": "high",
                        "location": file["path"],
                        "message": f'Schema Drift: reads field "{rf["field"]}" not found in project "{rf["project"]}"',
                        "recommendedSkill": "taskade-fix-app",
                    }
                )

        for fv in file["filterValues"]:
            proj = project_by_name.get(fv["project"])
            field_obj = (
                next((f for f in proj["fields"] if f["name"] == fv["field"]), None)
                if proj is not None
                else None
            )
            if field_obj is not None:
                enum_values = field_obj.get("enumValues")
                if enum_values and len(enum_values) > 0:
                    valid_vals = set(enum_values)
                    bad = sorted(v for v in fv["values"] if v not in valid_vals)
                    if bad:
                        gdf_counts["schemaDrift"] += 1
                        findings.append(
                            {
                                "id": f"GDF-SCH-{gdf_counts['schemaDrift']}",
                                "category": "GDF",
                                "severity": "high",
                                "location": file["path"],
                                "message": (
                                    f"Schema Drift: UI filter values [{', '.join(bad)}] "
                                    f"do not match backend enum [{', '.join(enum_values)}] "
                                    f'on "{fv["project"]}.{fv["field"]}"'
                                ),
                                "recommendedSkill": "taskade-fix-app",
                            }
                        )

        # Security code checks (`taskade-secure-app`)
        if file["isStaffPage"] and not file["hasRequireAdminRole"]:
            findings.append(
                {
                    "id": f"SEC-ROLE-{file['path']}",
                    "category": "SECURITY",
                    "severity": "high",
                    "location": file["path"],
                    "message": 'Staff page is missing <RequireRole role="admin"> wrapper',
                    "recommendedSkill": "taskade-secure-app",
                }
            )
        if file["isPublicRoute"]:
            for proj_name in sorted(file["writesProjects"]):
                proj = project_by_name.get(proj_name)
                if proj is not None and proj["accessSetting"] in ("signed_in_only", "admins_only"):
                    findings.append(
                        {
                            "id": f"SEC-PUBWRITE-{proj_name}",
                            "category": "SECURITY",
                            "severity": "high",
                            "location": file["path"],
                            "message": f'Public route writes to "{proj_name}" which is "{proj["accessSetting"]}" (visitors will fail)',
                            "recommendedSkill": "taskade-secure-app",
                        }
                    )
            for rf in file["readFields"]:
                proj = project_by_name.get(rf["project"])
                if proj is not None and proj["hasPrivateData"]:
                    findings.append(
                        {
                            "id": f"SEC-PUBREAD-{rf['project']}",
                            "category": "SECURITY",
                            "severity": "critical",
                            "location": file["path"],
                            "message": f'Public route reads private data project "{rf["project"]}"',
                            "recommendedSkill": "taskade-secure-app",
                        }
                    )

    # --- B. Access & Sign-in Gate (`taskade-secure-app`) ---
    audience = input_data["audience"]
    signup_mode = input_data["signupMode"]
    if audience in ("client_portal", "internal_staff") and signup_mode == "open":
        findings.append(
            {
                "id": "SEC-SIGNUP-OPEN",
                "category": "SECURITY",
                "severity": "critical",
                "location": "Publish > Who can open it",
                "message": f'{audience} allows open sign-up; change signupMode to "invite" (Only people I add)',
                "recommendedSkill": "taskade-secure-app",
            }
        )
    if signup_mode == "invite" and len(input_data["openSignupOtherApps"]) > 0:
        other_apps = ", ".join(sorted(input_data["openSignupOtherApps"]))
        findings.append(
            {
                "id": "SEC-CROSS-APP-BLEED",
                "category": "SECURITY",
                "severity": "high",
                "location": "App users (space-level)",
                "message": f"Other space app(s) [{other_apps}] have open sign-up; pre-rule accounts can still sign in here",
                "recommendedSkill": "taskade-secure-app",
            }
        )

    for proj in sorted(projects, key=lambda p: p["name"]):
        if proj["hasPrivateData"]:
            if proj["accessSetting"] in ("anyone_view", "anyone_view_change", "not_chosen"):
                findings.append(
                    {
                        "id": f"SEC-LIST-{proj['name']}",
                        "category": "SECURITY",
                        "severity": "critical",
                        "location": f"Project:{proj['name']}",
                        "message": f'Private list "{proj["name"]}" has access "{proj["accessSetting"]}"; visitors can read private data',
                        "recommendedSkill": "taskade-secure-app",
                    }
                )
            if audience == "client_portal":
                if not input_data["privateEntriesEnabled"] or not proj.get("ownerField"):
                    findings.append(
                        {
                            "id": f"SEC-PRIVENTRIES-{proj['name']}",
                            "category": "SECURITY",
                            "severity": "critical",
                            "location": f"Project:{proj['name']}",
                            "message": f"Client portal list \"{proj['name']}\" lacks Private Entries with an owner field; signed-in clients can read each other's rows",
                            "recommendedSkill": "taskade-secure-app",
                        }
                    )
                elif not input_data["twoAccountTested"]:
                    findings.append(
                        {
                            "id": f"SEC-TWOACCT-{proj['name']}",
                            "category": "SECURITY",
                            "severity": "medium",
                            "location": f"Project:{proj['name']}",
                            "message": "Private Entries configured but not yet verified with two separate test accounts",
                            "recommendedSkill": "taskade-secure-app",
                        }
                    )

        # Sample data checks (`taskade-check-app`)
        sample_rows = proj["sampleRows"]
        if len(sample_rows) == 0:
            findings.append(
                {
                    "id": f"CHK-EMPTY-{proj['name']}",
                    "category": "CHECK",
                    "severity": "medium",
                    "location": f"Project:{proj['name']}",
                    "message": f'Project "{proj["name"]}" has 0 sample rows; new visitors will see an empty page',
                    "recommendedSkill": "taskade-check-app",
                }
            )
        distinct_ref = proj.get("distinctReferencedEntities")
        if distinct_ref is not None and distinct_ref > len(sample_rows) and len(sample_rows) > 0:
            gdf_counts["schemaDrift"] += 1
            findings.append(
                {
                    "id": f"GDF-DESYNC-{proj['name']}",
                    "category": "GDF",
                    "severity": "medium",
                    "location": f"Project:{proj['name']}",
                    "message": (
                        f'Cross-project sample desync (like live Invoice Flow Studio): "{proj["name"]}" '
                        f"has {len(sample_rows)} rows but {distinct_ref} distinct entities appear in related records"
                    ),
                    "recommendedSkill": "taskade-check-app",
                }
            )

        unmarked_count = 0
        stale_dates = 0
        for row in sample_rows:
            if not row["markedSample"]:
                unmarked_count += 1
            for em in row["emails"]:
                if _is_free_mail(em):
                    findings.append(
                        {
                            "id": f"SEC-PII-{proj['name']}-{em}",
                            "category": "SECURITY",
                            "severity": "critical",
                            "location": f"Project:{proj['name']}",
                            "message": f'Sample row exposes real free-mail address "{em}"; use @example.com',
                            "recommendedSkill": "taskade-secure-app",
                        }
                    )
            due_date = row.get("dueDateIso")
            if due_date and due_date < input_data["todayIso"]:
                stale_dates += 1

        if unmarked_count > 0:
            findings.append(
                {
                    "id": f"CHK-UNMARKED-{proj['name']}",
                    "category": "CHECK",
                    "severity": "low",
                    "location": f"Project:{proj['name']}",
                    "message": f'{unmarked_count} sample row(s) in "{proj["name"]}" are not marked with Sample',
                    "recommendedSkill": "taskade-check-app",
                }
            )
        if stale_dates > 0:
            findings.append(
                {
                    "id": f"CHK-STALEDATE-{proj['name']}",
                    "category": "CHECK",
                    "severity": "low",
                    "location": f"Project:{proj['name']}",
                    "message": f'{stale_dates} sample date(s) in "{proj["name"]}" are in the past relative to {input_data["todayIso"]}',
                    "recommendedSkill": "taskade-check-app",
                }
            )

    # --- C. First screen & Automation checks (`taskade-check-app` + `taskade-secure-app`) ---
    if not input_data["hasManualFirstScreenAction"]:
        findings.append(
            {
                "id": "CHK-FIRST-SCREEN-MANUAL",
                "category": "CHECK",
                "severity": "high",
                "location": "HomePage",
                "message": "First screen lacks a manual save action (createNode); unusable on Free plans with 0 AI credits",
                "recommendedSkill": "taskade-fix-first-screen",
            }
        )

    for auto in sorted(input_data["automations"], key=lambda a: a["name"]):
        if auto["triggeredByPublicList"] and auto["sendsExternal"] and not auto["hasApprovalStep"]:
            findings.append(
                {
                    "id": f"SEC-AUTO-APPROVAL-{auto['name']}",
                    "category": "SECURITY",
                    "severity": "critical",
                    "location": f"Automation:{auto['name']}",
                    "message": f'Public-list automation "{auto["name"]}" triggers external action without a human Wait-for-Approval step',
                    "recommendedSkill": "taskade-fix-flows",
                }
            )
        if auto["usesBuiltInEmailToClient"]:
            findings.append(
                {
                    "id": f"CHK-BUILTIN-EMAIL-{auto['name']}",
                    "category": "CHECK",
                    "severity": "high",
                    "location": f"Automation:{auto['name']}",
                    "message": "Built-in Send Email only reaches verified workspace members; connect Gmail/Outlook to mail external clients",
                    "recommendedSkill": "taskade-fix-flows",
                }
            )
        if auto["scheduleCadence"] == "hourly" and auto["hasAiStep"]:
            findings.append(
                {
                    "id": f"CHK-AI-BURN-{auto['name']}",
                    "category": "CHECK",
                    "severity": "medium",
                    "location": f"Automation:{auto['name']}",
                    "message": f'Hourly scheduled AI step in "{auto["name"]}" burns monthly automation runs and AI credits continuously',
                    "recommendedSkill": "taskade-fix-flows",
                }
            )

    # --- D. Publish / Backup Gate (`taskade-publish-app`) ---
    if not input_data["hasTskBackup"]:
        findings.append(
            {
                "id": "PUB-NO-TSK-BACKUP",
                "category": "PUBLISH",
                "severity": "high",
                "location": "Publish > Download .tsk",
                "message": "No full .tsk copy recorded before release; create a .tsk backup before publishing",
                "recommendedSkill": "taskade-publish-app",
            }
        )

    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        severity_counts[f["severity"]] += 1

    rank_weight = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    sorted_findings = sorted(
        findings,
        key=lambda f: (rank_weight[f["severity"]], f["id"]),
    )
    ordered_remediation = [
        f"[{f['severity'].upper()}] ({f['recommendedSkill']}) {f['location']}: {f['message']}"
        for f in sorted_findings
    ]

    return {
        "launchReady": severity_counts["critical"] == 0 and severity_counts["high"] == 0,
        "appName": input_data["appName"],
        "severityCounts": severity_counts,
        "gdfCounts": gdf_counts,
        "findings": sorted_findings,
        "orderedRemediation": ordered_remediation,
    }


# ============================================================================
# 3. OpenAPI Codegen & v2 Pruner X-Ray (`taskade/mcp@07eb164` Issue #186)
# ============================================================================

JS_IDENT_RE = re.compile(r"\A[A-Za-z_$][A-Za-z0-9_$]*\Z")


def audit_openapi_codegen(input_data: dict[str, Any]) -> dict[str, Any]:
    issues: list[str] = []
    mode = input_data["mode"]
    export_name = input_data["exportName"]
    method_upper = input_data["method"].upper()
    export_name_is_ident = bool(JS_IDENT_RE.match(export_name))

    # Sub-schema $ref root capture in gen-taskade-mcp-tools-v2.ts
    captured_schema_name: str | None = None
    schema_prune_bug = False
    ref_pointer = input_data.get("refPointer")
    if ref_pointer:
        if mode == "head":
            m = re.search(r"#/components/schemas/(.+)\Z", ref_pointer)
            captured_schema_name = m.group(1) if m else None
            if captured_schema_name and "/" in captured_schema_name:
                schema_prune_bug = True
                root_name = captured_schema_name.split("/")[0]
                issues.append(
                    f'PRUNE_SUBSCHEMA_REF_BUG: regex captured "{captured_schema_name}" instead of "{root_name}"'
                )
        else:
            m = re.match(r"#/components/schemas/([^/]+)", ref_pointer)
            captured_schema_name = m.group(1) if m else None

    null_preserved = True
    emitted_schema_shape = "z.object({...})"
    if input_data["hasNullableAllOf"]:
        if mode == "head":
            null_preserved = False
            emitted_schema_shape = "z.object({...}) // BUG: null erased by normalizeAllOf"
            issues.append(
                'NULLABLE_ALLOF_LOST: normalizeAllOf overwrote type:"null" with type:"object"'
            )
        else:
            null_preserved = True
            emitted_schema_shape = "z.union([z.object({...}), z.null()])"

    stack_overflow_risk = bool(input_data["isSelfReferential"]) and mode == "head"
    if stack_overflow_risk:
        issues.append(
            "SELF_REF_STACK_OVERFLOW: convertOpenApiSchemaToJsonSchema / normalizeAllOf lacks cycle WeakSet"
        )

    false_ref_rejection = (
        bool(input_data["exampleHasLiteralRef"])
        and (not bool(input_data["schemaHasRealExternalRef"]))
        and mode == "head"
    )
    if false_ref_rejection:
        issues.append(
            'FALSE_EXAMPLE_REF_REJECT: hasRef() rejected literal "$ref" inside example/examples/default'
        )

    external_ref_blocked = bool(input_data["schemaHasRealExternalRef"])
    if external_ref_blocked:
        issues.append(
            "EXTERNAL_REF_BLOCKED: remote spec contains external $ref in schema position"
        )

    export_name_valid = export_name_is_ident
    if not export_name_valid:
        if mode == "head":
            issues.append(
                f'UNVALIDATED_EXPORT_NAME: HEAD interpolates invalid identifier "{export_name}" into TypeScript output'
            )
        else:
            issues.append(
                f'INVALID_EXPORT_NAME_REJECTED: exportName "{export_name}" rejected by identifier guard'
            )

    head_methods = {"GET", "POST", "PUT", "DELETE", "PATCH"}
    patched_methods = {"GET", "HEAD", "POST", "PUT", "DELETE", "PATCH"}
    method_supported = method_upper in (head_methods if mode == "head" else patched_methods)
    if not method_supported:
        issues.append(
            f"UNSUPPORTED_METHOD: {method_upper} is not in ToolCallOpenApiOperation['method']"
        )

    ok = len(issues) == 0 or (
        mode == "patched"
        and not stack_overflow_risk
        and not false_ref_rejection
        and not schema_prune_bug
        and null_preserved
        and export_name_valid
        and method_supported
        and not external_ref_blocked
    )

    return {
        "ok": ok,
        "mode": mode,
        "nullPreserved": null_preserved,
        "emittedSchemaShape": emitted_schema_shape,
        "stackOverflowRisk": stack_overflow_risk,
        "falseRefRejection": false_ref_rejection,
        "externalRefBlocked": external_ref_blocked,
        "exportNameValid": export_name_valid,
        "methodSupported": method_supported,
        "capturedSchemaName": captured_schema_name,
        "schemaPruneBug": schema_prune_bug,
        "issues": issues,
    }


# ============================================================================
# 4. Signed Webhook (`X-Taskade-Signature-V2`) & Integration Client Verifier
# ============================================================================

MAX_SIGNATURE_AGE_SECONDS = 300


def _parse_host_and_scheme(raw_url: str) -> tuple[str, str] | None:
    m = re.match(r"\A([a-zA-Z][a-zA-Z0-9+.-]*)://([^/?#]+)", raw_url.strip())
    if not m:
        return None
    scheme = m.group(1).lower()
    authority = m.group(2).lower()
    at_idx = authority.rfind("@")
    if at_idx >= 0:
        authority = authority[at_idx + 1 :]
    host = authority
    if host.startswith("["):
        close_idx = host.find("]")
        host = host[1:close_idx] if close_idx >= 0 else host
    else:
        colon_idx = host.find(":")
        if colon_idx >= 0:
            host = host[:colon_idx]
    return scheme, host


def verify_webhook_delivery(input_data: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    mode = input_data["mode"]
    secret = input_data["secret"]
    timestamp = input_data["timestamp"]
    raw_body = input_data["rawBody"]
    signature_header = input_data["signatureHeader"]
    now_seconds = input_data["nowSeconds"]
    target_url = input_data["targetUrl"]
    base_url = input_data["baseUrl"]
    redirect_status = input_data.get("redirectStatus")

    expected_digest = hmac_sha256_hex(secret, f"{timestamp}.{raw_body}")
    expected_signature = f"sha256={expected_digest}"

    age_seconds: int | None = None
    ts_numeric = bool(re.match(r"\A[0-9]+\Z", timestamp))
    if ts_numeric:
        age_seconds = abs(now_seconds - int(timestamp))

    empty_secret_bypass = False
    sig_ok = True

    if not secret:
        if mode == "head_n8n":
            empty_secret_bypass = True
        else:
            sig_ok = False
            errors.append("EMPTY_SECRET_REJECTED: webhook signing secret must be non-empty")

    if not signature_header:
        sig_ok = False
        errors.append(
            "MISSING_SIGNATURE_HEADER: X-Taskade-Signature-V2 is required (v1 downgrade forbidden)"
        )

    if not ts_numeric:
        sig_ok = False
        errors.append("INVALID_TIMESTAMP: X-Taskade-Timestamp must be Unix epoch seconds")
    elif age_seconds is not None and age_seconds > MAX_SIGNATURE_AGE_SECONDS:
        sig_ok = False
        errors.append(
            f"REPLAY_WINDOW_EXCEEDED: delivery age {age_seconds}s exceeds MAX_SIGNATURE_AGE_SECONDS ({MAX_SIGNATURE_AGE_SECONDS}s)"
        )

    if sig_ok and not timing_safe_equal_str(expected_signature, signature_header):
        sig_ok = False
        errors.append(
            "SIGNATURE_MISMATCH: X-Taskade-Signature-V2 does not match HMAC-SHA256(secret, timestamp.rawBody)"
        )

    if empty_secret_bypass and sig_ok:
        errors.append(
            'N8N_EMPTY_SECRET_BYPASS: HEAD n8n TaskadeTrigger accepted delivery signed with empty string ""'
        )

    normalized_base_url = base_url.rstrip("/")
    parsed = _parse_host_and_scheme(normalized_base_url)
    is_loopback = parsed is not None and parsed[1] in ("localhost", "127.0.0.1", "::1")
    base_url_valid = parsed is not None and (
        parsed[0] == "https" or (parsed[0] == "http" and is_loopback)
    )
    if not base_url_valid:
        errors.append(
            f'INSECURE_BASE_URL: baseUrl "{base_url}" must use https:// (or loopback http://)'
        )

    redirect_blocked = False
    if redirect_status is not None and 300 <= redirect_status < 400:
        if mode == "patched":
            redirect_blocked = True
            errors.append(
                f"REDIRECT_BLOCKED: refused to follow HTTP {redirect_status} redirect with Bearer credentials"
            )
        else:
            errors.append(
                f'REDIRECT_CREDENTIAL_RISK: HTTP {redirect_status} redirect followed without redirect:"manual"'
            )

    encoded_target = urllib.parse.quote(target_url, safe="-_.!~*'()")
    delete_path = f"/api/v2/webhooks/{encoded_target}"
    valid = (
        sig_ok
        and (not empty_secret_bypass)
        and base_url_valid
        and not (redirect_status is not None and 300 <= redirect_status < 400)
    )

    return {
        "valid": valid,
        "mode": mode,
        "expectedSignature": expected_signature,
        "ageSeconds": age_seconds,
        "emptySecretBypass": empty_secret_bypass,
        "baseUrlValid": base_url_valid,
        "normalizedBaseUrl": normalized_base_url,
        "redirectBlocked": redirect_blocked,
        "deletePath": delete_path,
        "errors": errors,
    }


# ============================================================================
# 5. ISO-8601 Temporal Duration Parser (`taskade/temporal-parser@c2d4075` #23)
# ============================================================================


def _format_duration_canonical(c: dict[str, int | str]) -> str:
    out = "P"
    if "years" in c:
        out += f"{c['years']}Y"
    if "months" in c:
        out += f"{c['months']}M"
    if "weeks" in c:
        out += f"{c['weeks']}W"
    if "days" in c:
        out += f"{c['days']}D"
    has_time = ("hours" in c) or ("minutes" in c) or ("seconds" in c)
    if has_time:
        out += "T"
        if "hours" in c:
            out += f"{c['hours']}H"
        if "minutes" in c:
            out += f"{c['minutes']}M"
        if "seconds" in c:
            out += f"{c['seconds']}"
            sec_frac = c.get("secondsFraction")
            if isinstance(sec_frac, str) and len(sec_frac) > 0:
                out += f".{sec_frac}"
            out += "S"
    return out


def parse_temporal_duration(input_data: dict[str, Any]) -> dict[str, Any]:
    mode = input_data["mode"]
    expr = input_data["expr"]
    s = expr.strip()

    def _error_result(msg: str) -> dict[str, Any]:
        return {
            "ok": False,
            "mode": mode,
            "expr": expr,
            "components": {},
            "canonical": "",
            "totalSeconds": None,
            "truncatedFraction": False,
            "error": msg,
        }

    if not s.startswith("P") or len(s) < 2:
        return _error_result("Duration must start with 'P'")

    idx = 1
    in_time = False
    saw_fraction = False
    truncated_fraction = False
    c: dict[str, int | str] = {}

    def apply_fraction_seconds(frac_digits: str, seconds_per_unit: int) -> None:
        padded = frac_digits[:9].ljust(9, "0")
        total_nanos = int(padded) * seconds_per_unit
        whole_sec = total_nanos // 1_000_000_000
        rem_nanos = total_nanos % 1_000_000_000
        extra_min = whole_sec // 60
        rem_sec = whole_sec % 60
        if extra_min > 0:
            c["minutes"] = int(c.get("minutes", 0)) + extra_min
        if rem_sec > 0 or rem_nanos > 0:
            c["seconds"] = int(c.get("seconds", 0)) + rem_sec
        if rem_nanos > 0:
            c["secondsFraction"] = str(rem_nanos).zfill(9).rstrip("0")

    token_re = re.compile(r"([0-9]+)(?:[.,]([0-9]+))?([A-Za-z])")

    while idx < len(s):
        if s[idx] == "T":
            if in_time:
                return _error_result("Duplicate 'T' designator")
            if mode == "patched" and saw_fraction:
                return _error_result(
                    "Fractional value is only allowed on the lowest-order duration unit"
                )
            in_time = True
            idx += 1
            continue

        m = token_re.match(s, idx)
        if not m:
            return _error_result(f'Unexpected token near "{s[idx:]}"')

        if mode == "patched" and saw_fraction:
            return _error_result(
                "Fractional value is only allowed on the lowest-order duration unit"
            )

        whole = int(m.group(1))
        frac = m.group(2)
        unit = m.group(3)
        idx = m.end()
        if frac is not None:
            saw_fraction = True

        if not in_time:
            if frac is not None:
                if mode == "patched":
                    return _error_result(
                        f"Fractional date duration unit '{unit}' is not supported"
                    )
                truncated_fraction = True
            if unit == "Y":
                c["years"] = int(c.get("years", 0)) + whole
            elif unit == "M":
                c["months"] = int(c.get("months", 0)) + whole
            elif unit == "W":
                c["weeks"] = int(c.get("weeks", 0)) + whole
            elif unit == "D":
                c["days"] = int(c.get("days", 0)) + whole
            else:
                return _error_result(f"Invalid duration unit '{unit}' in date part")
        else:
            if unit == "H":
                c["hours"] = int(c.get("hours", 0)) + whole
                if frac is not None:
                    if mode == "head":
                        truncated_fraction = True
                    else:
                        apply_fraction_seconds(frac, 3600)
            elif unit == "M":
                c["minutes"] = int(c.get("minutes", 0)) + whole
                if frac is not None:
                    if mode == "head":
                        truncated_fraction = True
                    else:
                        apply_fraction_seconds(frac, 60)
            elif unit == "S":
                c["seconds"] = int(c.get("seconds", 0)) + whole
                if frac is not None and len(frac) > 0:
                    c["secondsFraction"] = frac
            else:
                return _error_result(f"Invalid duration unit '{unit}' in time part")

    has_calendar_units = ("years" in c) or ("months" in c)
    total_seconds: int | None = None
    if not has_calendar_units:
        total_seconds = (
            int(c.get("weeks", 0)) * 604800
            + int(c.get("days", 0)) * 86400
            + int(c.get("hours", 0)) * 3600
            + int(c.get("minutes", 0)) * 60
            + int(c.get("seconds", 0))
        )

    return {
        "ok": not truncated_fraction,
        "mode": mode,
        "expr": expr,
        "components": c,
        "canonical": _format_duration_canonical(c),
        "totalSeconds": total_seconds,
        "truncatedFraction": truncated_fraction,
        "error": (
            "HEAD parser silently dropped non-second decimal fraction"
            if truncated_fraction
            else None
        ),
    }


# ============================================================================
# 6. Live API Surface Router & Rate-Limit / Plan Quota Planner
# ============================================================================

PLAN_RANK: dict[str, int] = {
    "free": 0,
    "starter": 1,
    "pro": 2,
    "business": 3,
    "max": 4,
    "enterprise": 5,
}

DAILY_MCP_LIMIT: dict[str, int] = {
    "free": 100,
    "starter": 1000,
    "pro": 2000,
    "business": 5000,
    "max": 10000,
    "enterprise": 10000,
}

CAPABILITY_TABLE: dict[str, dict[str, str]] = {
    "prompt_agent": {
        "surface": "action_v2",
        "endpoint": "POST /api/v2/promptAgent (or Hosted MCP prompt_agent)",
        "planRequired": "free",
        "note": "Unavailable in REST API v1; does not read private agent memory or Playbooks",
    },
    "read_task_dates_notes_assignees": {
        "surface": "rest_v1",
        "endpoint": "GET /api/v1/projects/{projectId}/tasks/{taskId}/{date|note|assignees}",
        "planRequired": "free",
        "note": "REST v1 only; Action API v2 listTasks returns no custom field values, dates, or notes",
    },
    "set_field": {
        "surface": "action_v2",
        "endpoint": "POST /api/v2/setField (or Hosted MCP set_field)",
        "planRequired": "free",
        "note": "Present in live v2 spec (65 paths) but missing from taskade/mcp@07eb164 bundled taskade-public.v2.json (64 paths)",
    },
    "signed_webhooks": {
        "surface": "action_v2",
        "endpoint": "POST /api/v2/webhooks (X-Taskade-Signature-V2 HMAC-SHA256)",
        "planRequired": "pro",
        "note": "Returns 402 PAYMENT_REQUIRED on Free/Starter; 6 event types only (no agent.convo or automation.run)",
    },
    "export_bundle": {
        "surface": "v1_and_v2",
        "endpoint": "POST /api/v2/exportBundle or GET /api/v1/bundles/{spaceId}/export/zip",
        "planRequired": "pro",
        "note": "Returns 402 PAYMENT_REQUIRED on Free/Starter; use ZIP/.tsk when bundle includes media",
    },
    "build_app_eve": {
        "surface": "hosted_mcp",
        "endpoint": "Hosted MCP build_app + get_build (https://www.taskade.com/mcp)",
        "planRequired": "starter",
        "note": "Free accounts start with 0 AI credits; requires user Run click in Taskade",
    },
    "app_access_audit": {
        "surface": "hosted_mcp",
        "endpoint": "Hosted MCP app_access + app_users + set_app_list_private",
        "planRequired": "free",
        "note": "Workspace owner required for app_users and set_app_list_private",
    },
    "delete_project": {
        "surface": "unsupported",
        "endpoint": "Not exposed in REST v1, Action v2, or Hosted MCP",
        "planRequired": "free",
        "note": "Use archiveProject (v2) or completeProject (v1/v2) instead",
    },
    "read_agent_private_memory": {
        "surface": "unsupported",
        "endpoint": "No public API or MCP operation",
        "planRequired": "free",
        "note": "Store editable shared state in a workspace Memory Project readable via read_project",
    },
}


def plan_api_surface_and_quotas(input_data: dict[str, Any]) -> dict[str, Any]:
    plan = input_data["plan"]
    daily_mcp_limit = DAILY_MCP_LIMIT[plan]
    ip_rate_limit_per_min = 40
    blockers: list[str] = []
    warnings: list[str] = []
    surface_routing: list[dict[str, str]] = []

    for cap in sorted(input_data["needsCapabilities"]):
        entry = CAPABILITY_TABLE.get(cap)
        if entry is None:
            warnings.append(
                f'UNKNOWN_CAPABILITY: "{cap}" not in live Taskade v1/v2/MCP catalog'
            )
            continue
        surface_routing.append({"capability": cap, **entry})
        if entry["surface"] == "unsupported":
            blockers.append(f"UNSUPPORTED_CAPABILITY: {cap} \u2014 {entry['note']}")
        elif PLAN_RANK[plan] < PLAN_RANK[entry["planRequired"]]:
            blockers.append(
                f"PLAN_GATE_402: {cap} requires {entry['planRequired']} plan (current: {plan})"
            )

    if plan == "free" and not input_data["freeEmailVerified"]:
        blockers.append(
            "FREE_UNVERIFIED_EMAIL: Free workspace MCP and PAT calls require a verified email address"
        )
    if input_data["requestsPerMinutePerIp"] > ip_rate_limit_per_min:
        blockers.append(
            f"IP_RATE_LIMIT_429: {input_data['requestsPerMinutePerIp']} req/min exceeds shared 40 req/60s per-IP bucket across v1, v2, and 401s"
        )
    if input_data["dailyMcpCallsPerUser"] > daily_mcp_limit:
        blockers.append(
            f"DAILY_MCP_QUOTA_EXCEEDED: {input_data['dailyMcpCallsPerUser']} calls/day exceeds {plan} limit ({daily_mcp_limit}/day)"
        )
    if input_data["usesByok"] and PLAN_RANK[plan] < PLAN_RANK["pro"]:
        blockers.append(f"BYOK_PLAN_GATE: BYOK requires Pro or higher (current: {plan})")
    if input_data["usesByok"] and input_data["automationAiStepsUseAuto"]:
        warnings.append(
            "BYOK_AUTO_CREDIT_DRAIN: Automation AI steps set to TSK-Auto consume Taskade AI credits instead of your BYOK key (plus 10-credit step fee caveats)"
        )

    has_both_v1_and_v2 = any(
        r["surface"] == "rest_v1" for r in surface_routing
    ) and any(r["surface"] == "action_v2" for r in surface_routing)
    if has_both_v1_and_v2:
        warnings.append(
            "SPLIT_V1_V2_SURFACE: Workflow spans both REST API v1 and Action API v2; both share the 40 req/60s IP bucket"
        )

    return {
        "feasible": len(blockers) == 0,
        "plan": plan,
        "dailyMcpLimit": daily_mcp_limit,
        "ipRateLimitPerMin": ip_rate_limit_per_min,
        "surfaceRouting": surface_routing,
        "blockers": blockers,
        "warnings": warnings,
    }


# ============================================================================
# 7. Eval Dispatch & 60-Case Canonical SHA-256 Parity Runner
# ============================================================================

OPERATIONS: tuple[str, ...] = (
    "audit_bundle_roundtrip",
    "preflight_genesis_app",
    "audit_openapi_codegen",
    "verify_webhook_delivery",
    "parse_temporal_duration",
    "plan_api_surface_and_quotas",
)

_DISPATCH: dict[str, Any] = {
    "audit_bundle_roundtrip": audit_bundle_roundtrip,
    "preflight_genesis_app": preflight_genesis_app,
    "audit_openapi_codegen": audit_openapi_codegen,
    "verify_webhook_delivery": verify_webhook_delivery,
    "parse_temporal_duration": parse_temporal_duration,
    "plan_api_surface_and_quotas": plan_api_surface_and_quotas,
}


def execute_operation(operation: str, input_data: dict[str, Any]) -> dict[str, Any]:
    handler = _DISPATCH.get(operation)
    if handler is None:
        raise ValueError(f"Unknown operation: {operation}")
    return handler(input_data)


def run_eval_suite(cases: list[dict[str, Any]]) -> dict[str, Any]:
    outcomes: list[dict[str, Any]] = []
    canonical_records: list[dict[str, Any]] = []

    for c in cases:
        output = execute_operation(c["operation"], c["input"])
        mismatches: list[str] = []
        for key, expected in c["expect"].items():
            actual = output.get(key)
            if canonical_json(actual) != canonical_json(expected):
                mismatches.append(
                    f"{key}: expected {canonical_json(expected)}, got {canonical_json(actual)}"
                )
        outcomes.append(
            {
                "id": c["id"],
                "operation": c["operation"],
                "passed": len(mismatches) == 0,
                "mismatches": mismatches,
                "output": output,
            }
        )
        canonical_records.append(
            {
                "id": c["id"],
                "operation": c["operation"],
                "output": output,
            }
        )

    passed = sum(1 for o in outcomes if o["passed"])
    digest = sha256_hex(canonical_json(canonical_records))

    return {
        "total": len(outcomes),
        "passed": passed,
        "failed": len(outcomes) - passed,
        "sha256": digest,
        "outcomes": outcomes,
    }


def load_default_eval_cases(cases_path: Path | None = None) -> list[dict[str, Any]]:
    path = cases_path or (Path(__file__).resolve().parent.parent / "evals" / "cases.json")
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)
