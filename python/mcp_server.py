"""
Taskade FDE Rail — Read-Only Stdio JSON-RPC 2.0 MCP Server (Python 3.13 stdlib)

Reads newline-delimited JSON-RPC 2.0 messages from stdin and writes JSON-RPC
responses to stdout. Never logs non-protocol output to stdout.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, TextIO

try:
    from .taskade_fde_engine import (
        OPERATIONS,
        canonical_json,
        execute_operation,
        load_default_eval_cases,
        run_eval_suite,
    )
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from taskade_fde_engine import (  # type: ignore[no-redef]
        OPERATIONS,
        canonical_json,
        execute_operation,
        load_default_eval_cases,
        run_eval_suite,
    )

PROTOCOL_VERSION = "2025-06-18"
SERVER_INFO = {"name": "taskade-fde-rail", "version": "1.0.0"}
READ_ONLY_ANNOTATIONS = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}

PLAN_ENUM = ["free", "starter", "pro", "business", "max", "enterprise"]

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "audit_bundle_roundtrip",
        "description": "Simulate HEAD vs Patched app-kit-template export/assemble/validate round-trip and check SpaceBundleData DAG + plan limits.",
        "inputSchema": {
            "type": "object",
            "required": ["mode", "targetPlan", "transport", "bundleName", "items"],
            "properties": {
                "mode": {"type": "string", "enum": ["head", "patched"]},
                "targetPlan": {"type": "string", "enum": PLAN_ENUM},
                "transport": {"type": "string", "enum": ["json", "tsk"]},
                "exportFromPlan": {"type": "string", "enum": PLAN_ENUM},
                "keepDemoFiles": {"type": "boolean"},
                "bundleName": {"type": "string"},
                "items": {
                    "type": "object",
                    "additionalProperties": {"type": "object"},
                },
            },
        },
        "annotations": dict(READ_ONLY_ANNOTATIONS),
    },
    {
        "name": "preflight_genesis_app",
        "description": "Run GDF static checks (Import Graph, Registry Drift, Schema Drift, Namespace Collision) plus taskade-check-app, taskade-secure-app, and taskade-publish-app launch gates.",
        "inputSchema": {
            "type": "object",
            "required": [
                "appName",
                "audience",
                "signupMode",
                "openSignupOtherApps",
                "privateEntriesEnabled",
                "twoAccountTested",
                "hasTskBackup",
                "hasManualFirstScreenAction",
                "todayIso",
                "files",
                "projects",
                "automations",
            ],
            "properties": {
                "appName": {"type": "string"},
                "audience": {
                    "type": "string",
                    "enum": ["client_portal", "internal_staff", "public_community"],
                },
                "signupMode": {"type": "string", "enum": ["open", "invite"]},
                "openSignupOtherApps": {"type": "array", "items": {"type": "string"}},
                "privateEntriesEnabled": {"type": "boolean"},
                "twoAccountTested": {"type": "boolean"},
                "hasTskBackup": {"type": "boolean"},
                "hasManualFirstScreenAction": {"type": "boolean"},
                "todayIso": {"type": "string"},
                "files": {"type": "array", "items": {"type": "object"}},
                "projects": {"type": "array", "items": {"type": "object"}},
                "automations": {"type": "array", "items": {"type": "object"}},
            },
        },
        "annotations": dict(READ_ONLY_ANNOTATIONS),
    },
    {
        "name": "audit_openapi_codegen",
        "description": "Compare HEAD vs Patched @taskade/mcp-openapi-codegen on nullable+allOf, self-referential schemas, example $ref, exportName, HEAD method, and v2 sub-schema $ref pruning.",
        "inputSchema": {
            "type": "object",
            "required": [
                "mode",
                "exportName",
                "method",
                "hasNullableAllOf",
                "isSelfReferential",
                "exampleHasLiteralRef",
                "schemaHasRealExternalRef",
            ],
            "properties": {
                "mode": {"type": "string", "enum": ["head", "patched"]},
                "exportName": {"type": "string"},
                "method": {"type": "string"},
                "hasNullableAllOf": {"type": "boolean"},
                "isSelfReferential": {"type": "boolean"},
                "exampleHasLiteralRef": {"type": "boolean"},
                "schemaHasRealExternalRef": {"type": "boolean"},
                "refPointer": {"type": "string"},
            },
        },
        "annotations": dict(READ_ONLY_ANNOTATIONS),
    },
    {
        "name": "verify_webhook_delivery",
        "description": "Verify X-Taskade-Signature-V2 HMAC-SHA256 deliveries, replay windows, n8n empty-secret bypass, redirect blocking, and client base_url rules.",
        "inputSchema": {
            "type": "object",
            "required": [
                "mode",
                "secret",
                "timestamp",
                "rawBody",
                "signatureHeader",
                "nowSeconds",
                "targetUrl",
                "baseUrl",
            ],
            "properties": {
                "mode": {"type": "string", "enum": ["head_n8n", "patched"]},
                "secret": {"type": "string"},
                "timestamp": {"type": "string"},
                "rawBody": {"type": "string"},
                "signatureHeader": {"type": "string"},
                "nowSeconds": {"type": "number"},
                "targetUrl": {"type": "string"},
                "baseUrl": {"type": "string"},
                "redirectStatus": {"type": "integer"},
            },
        },
        "annotations": dict(READ_ONLY_ANNOTATIONS),
    },
    {
        "name": "parse_temporal_duration",
        "description": "Compare HEAD vs Patched @taskade/temporal-parser ISO-8601 duration parsing for fractional units (PT0.5H, PT1.5M, P1.5D).",
        "inputSchema": {
            "type": "object",
            "required": ["mode", "expr"],
            "properties": {
                "mode": {"type": "string", "enum": ["head", "patched"]},
                "expr": {"type": "string"},
            },
        },
        "annotations": dict(READ_ONLY_ANNOTATIONS),
    },
    {
        "name": "plan_api_surface_and_quotas",
        "description": "Route capabilities across REST v1 (64 ops), Action v2 (67 ops), and Hosted MCP (73 tools) with 40 req/60s IP rate limits and plan quotas.",
        "inputSchema": {
            "type": "object",
            "required": [
                "plan",
                "needsCapabilities",
                "requestsPerMinutePerIp",
                "dailyMcpCallsPerUser",
                "usesByok",
                "automationAiStepsUseAuto",
                "freeEmailVerified",
            ],
            "properties": {
                "plan": {"type": "string", "enum": PLAN_ENUM},
                "needsCapabilities": {"type": "array", "items": {"type": "string"}},
                "requestsPerMinutePerIp": {"type": "number"},
                "dailyMcpCallsPerUser": {"type": "number"},
                "usesByok": {"type": "boolean"},
                "automationAiStepsUseAuto": {"type": "boolean"},
                "freeEmailVerified": {"type": "boolean"},
            },
        },
        "annotations": dict(READ_ONLY_ANNOTATIONS),
    },
    {
        "name": "run_eval_suite",
        "description": "Execute all 60 deterministic cases in evals/cases.json and return canonical SHA-256 parity digest.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cases": {
                    "type": "array",
                    "description": "Optional list of eval cases; defaults to evals/cases.json when omitted.",
                    "items": {"type": "object"},
                },
            },
        },
        "annotations": dict(READ_ONLY_ANNOTATIONS),
    },
]

VALID_OPERATIONS = frozenset(OPERATIONS)


def _call_tool(
    name: str,
    arguments: dict[str, Any],
    cases_path: Path | None = None,
) -> dict[str, Any]:
    try:
        if name == "run_eval_suite":
            cases = arguments.get("cases")
            if cases is None:
                cases = load_default_eval_cases(cases_path)
            result = run_eval_suite(cases)
        elif name in VALID_OPERATIONS:
            result = execute_operation(name, arguments)
        else:
            return {
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps({"error": f"Unknown tool: {name}"}, ensure_ascii=False),
                    }
                ],
                "isError": True,
            }
        return {
            "content": [{"type": "text", "text": canonical_json(result)}],
            "isError": False,
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "content": [
                {
                    "type": "text",
                    "text": json.dumps({"error": str(exc)}, ensure_ascii=False),
                }
            ],
            "isError": True,
        }


def handle_message(
    msg: dict[str, Any],
    cases_path: Path | None = None,
) -> dict[str, Any] | None:
    """Process one parsed JSON-RPC 2.0 request/notification dict."""
    method = msg.get("method")
    has_id = "id" in msg
    req_id = msg.get("id")

    if method == "notifications/initialized":
        return None

    if not has_id:
        # Other notifications require no response per JSON-RPC 2.0
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "serverInfo": SERVER_INFO,
                "capabilities": {"tools": {}},
            },
        }

    if method == "ping":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {},
        }

    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"tools": TOOL_DEFINITIONS},
        }

    if method == "tools/call":
        params = msg.get("params")
        if not isinstance(params, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: expected object"},
            }
        name = params.get("name")
        arguments = params.get("arguments")
        if not isinstance(name, str) or not name:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: missing tool name"},
            }
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: arguments must be an object"},
            }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": _call_tool(name, arguments, cases_path=cases_path),
        }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio(
    in_stream: TextIO = sys.stdin,
    out_stream: TextIO = sys.stdout,
    cases_path: Path | None = None,
) -> None:
    """Run the newline-delimited JSON-RPC 2.0 stdio loop."""
    for raw_line in in_stream:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            out_stream.write(json.dumps(err_resp, separators=(",", ":"), ensure_ascii=False) + "\n")
            out_stream.flush()
            continue

        if not isinstance(msg, dict):
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request: expected JSON object"},
            }
            out_stream.write(json.dumps(err_resp, separators=(",", ":"), ensure_ascii=False) + "\n")
            out_stream.flush()
            continue

        response = handle_message(msg, cases_path=cases_path)
        if response is not None:
            out_stream.write(json.dumps(response, separators=(",", ":"), ensure_ascii=False) + "\n")
            out_stream.flush()


def main() -> None:
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", newline="\n")
    serve_stdio(sys.stdin, sys.stdout)


if __name__ == "__main__":
    main()
