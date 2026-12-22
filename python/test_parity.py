"""
Taskade FDE Rail — Comprehensive Python Parity, WSGI API & Stdio MCP Test Suite.
"""

from __future__ import annotations

import io
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
PYTHON_DIR = Path(__file__).resolve().parent
CASES_PATH = REPO_ROOT / "evals" / "cases.json"
MCP_SERVER_PATH = PYTHON_DIR / "mcp_server.py"

if str(PYTHON_DIR) not in sys.path:
    sys.path.insert(0, str(PYTHON_DIR))

from server import create_app  # noqa: E402
from taskade_fde_engine import (  # noqa: E402
    OPERATIONS,
    canonical_json,
    execute_operation,
    hmac_sha256_hex,
    load_default_eval_cases,
    run_eval_suite,
    sha256_hex,
    timing_safe_equal_str,
)

# Exact ground-truth SHA-256 digest computed by TypeScript engine over all 60 cases
EXPECTED_60_CASE_SHA256 = (
    "b3221b7963f6c8c05e755429a134e4b0bf2dfd32303cafd4592a13b482d8ce38"
)

ALL_CASES = load_default_eval_cases(CASES_PATH)
CASES_BY_ID = {c["id"]: c for c in ALL_CASES}


# ============================================================================
# Helper: Direct WSGI invoker (zero network sockets required)
# ============================================================================


def call_wsgi(
    app: Any,
    method: str,
    path: str,
    body: bytes | None = None,
    content_type: str = "application/json",
) -> tuple[int, dict[str, str], bytes]:
    raw_body = body if body is not None else b""
    environ: dict[str, Any] = {
        "REQUEST_METHOD": method,
        "PATH_INFO": path,
        "QUERY_STRING": "",
        "SERVER_NAME": "127.0.0.1",
        "SERVER_PORT": "8787",
        "SERVER_PROTOCOL": "HTTP/1.1",
        "wsgi.version": (1, 0),
        "wsgi.url_scheme": "http",
        "wsgi.input": io.BytesIO(raw_body),
        "wsgi.errors": io.StringIO(),
        "wsgi.multithread": False,
        "wsgi.multiprocess": False,
        "wsgi.run_once": False,
        "CONTENT_LENGTH": str(len(raw_body)),
        "CONTENT_TYPE": content_type,
    }
    captured: dict[str, Any] = {}

    def start_response(status: str, headers: list[tuple[str, str]], exc_info: Any = None) -> None:
        captured["status"] = int(status.split(" ", 1)[0])
        captured["headers"] = {k.lower(): v for k, v in headers}

    chunks = list(app(environ, start_response))
    return captured["status"], captured["headers"], b"".join(chunks)


# ============================================================================
# 1. Primitive & All 60 Individual Eval Cases
# ============================================================================


def test_primitives_parity() -> None:
    assert sha256_hex("") == (
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )
    assert (
        hmac_sha256_hex(
            "whsec_taskade_live_demo_99",
            '1797954000.{"event":"task.due","projectId":"Pj8sK2nV4wQx6ZbE","taskId":"Tk9mP1"}',
        )
        == "1a29721db7653f0c4058007d20a7a9d92fb798e18883c813b4f9f4958724d1c4"
    )
    assert timing_safe_equal_str("abc", "abc") is True
    assert timing_safe_equal_str("abc", "abd") is False
    assert canonical_json({"b": 1, "a": None, "c": "\u2014"}) == '{"a":null,"b":1,"c":"\u2014"}'


@pytest.mark.parametrize("case", ALL_CASES, ids=[c["id"] for c in ALL_CASES])
def test_eval_case(case: dict[str, Any]) -> None:
    output = execute_operation(case["operation"], case["input"])
    for key, expected in case["expect"].items():
        actual = output.get(key)
        assert canonical_json(actual) == canonical_json(expected), (
            f"{case['id']} ({case['operation']}) mismatch on '{key}': "
            f"expected {canonical_json(expected)}, got {canonical_json(actual)}"
        )


def test_full_60_case_eval_suite_and_sha256_digest() -> None:
    result = run_eval_suite(ALL_CASES)
    assert result["total"] == 60
    assert result["passed"] == 60
    assert result["failed"] == 0
    assert len(result["outcomes"]) == 60
    assert all(o["passed"] is True for o in result["outcomes"])
    assert result["sha256"] == EXPECTED_60_CASE_SHA256


# ============================================================================
# 2. WSGI JSON API Server Tests
# ============================================================================


def test_wsgi_health_and_cors() -> None:
    app = create_app(CASES_PATH)

    status, headers, body = call_wsgi(app, "OPTIONS", "/api/evals")
    assert status == 204
    assert headers["access-control-allow-origin"] == "*"
    assert "POST" in headers["access-control-allow-methods"]
    assert body == b""

    status, headers, body = call_wsgi(app, "GET", "/health")
    assert status == 200
    assert headers["access-control-allow-origin"] == "*"
    assert headers["content-type"].startswith("application/json")
    data = json.loads(body.decode("utf-8"))
    assert data == {
        "ok": True,
        "service": "taskade-fde-rail",
        "operations": list(OPERATIONS),
    }


def test_wsgi_evals_endpoint() -> None:
    app = create_app(CASES_PATH)
    status, headers, body = call_wsgi(app, "GET", "/api/evals")
    assert status == 200
    assert headers["access-control-allow-origin"] == "*"
    data = json.loads(body.decode("utf-8"))
    assert data["total"] == 60
    assert data["passed"] == 60
    assert data["failed"] == 0
    assert data["sha256"] == EXPECTED_60_CASE_SHA256
    assert len(data["outcomes"]) == 60


@pytest.mark.parametrize(
    "case_id",
    ["T02", "T11", "T30", "T31", "T42", "T51"],
)
def test_wsgi_post_all_six_operations(case_id: str) -> None:
    app = create_app(CASES_PATH)
    case = CASES_BY_ID[case_id]
    op = case["operation"]
    payload = json.dumps(case["input"], ensure_ascii=False).encode("utf-8")

    status, headers, body = call_wsgi(app, "POST", f"/api/{op}", body=payload)
    assert status == 200
    assert headers["access-control-allow-origin"] == "*"
    response_data = json.loads(body.decode("utf-8"))
    expected_data = execute_operation(op, case["input"])
    assert canonical_json(response_data) == canonical_json(expected_data)


def test_wsgi_error_handling() -> None:
    app = create_app(CASES_PATH)

    # Invalid JSON -> 400
    status, _, body = call_wsgi(
        app, "POST", "/api/parse_temporal_duration", body=b"{not valid json"
    )
    assert status == 400
    assert json.loads(body.decode("utf-8"))["ok"] is False

    # Non-object JSON -> 400
    status, _, body = call_wsgi(
        app, "POST", "/api/parse_temporal_duration", body=b"[1, 2, 3]"
    )
    assert status == 400
    assert json.loads(body.decode("utf-8"))["ok"] is False

    # Missing required field -> 400
    status, _, body = call_wsgi(
        app, "POST", "/api/parse_temporal_duration", body=b'{"mode":"patched"}'
    )
    assert status == 400
    assert json.loads(body.decode("utf-8"))["ok"] is False

    # Unknown route -> 404
    status, _, body = call_wsgi(app, "GET", "/api/does_not_exist")
    assert status == 404
    assert json.loads(body.decode("utf-8"))["ok"] is False

    status, _, body = call_wsgi(app, "POST", "/api/unknown_op", body=b"{}")
    assert status == 404
    assert json.loads(body.decode("utf-8"))["ok"] is False


# ============================================================================
# 3. Subprocess Stdio JSON-RPC 2.0 MCP Server End-to-End Test
# ============================================================================


def test_mcp_stdio_server_end_to_end() -> None:
    proc = subprocess.Popen(
        [sys.executable, str(MCP_SERVER_PATH)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        cwd=str(REPO_ROOT),
    )
    assert proc.stdin is not None
    assert proc.stdout is not None
    assert proc.stderr is not None

    def send_and_recv(payload: dict[str, Any]) -> dict[str, Any]:
        proc.stdin.write(json.dumps(payload, ensure_ascii=False) + "\n")
        proc.stdin.flush()
        line = proc.stdout.readline()
        assert line != "", f"MCP server exited prematurely; stderr={proc.stderr.read()}"
        return json.loads(line)

    try:
        # 1. initialize
        init_resp = send_and_recv(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest-client", "version": "1.0.0"},
                },
            }
        )
        assert init_resp == {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "protocolVersion": "2025-06-18",
                "serverInfo": {"name": "taskade-fde-rail", "version": "1.0.0"},
                "capabilities": {"tools": {}},
            },
        }

        # 2. notifications/initialized (must produce NO response)
        proc.stdin.write(
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
        )
        proc.stdin.flush()

        # 3. tools/list
        list_resp = send_and_recv(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
        )
        assert list_resp["id"] == 2
        tools = list_resp["result"]["tools"]
        assert len(tools) == 7
        tool_names = [t["name"] for t in tools]
        assert tool_names == [*OPERATIONS, "run_eval_suite"]
        for tool in tools:
            assert isinstance(tool["description"], str) and len(tool["description"]) > 10
            assert tool["inputSchema"]["type"] == "object"
            assert tool["annotations"] == {
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            }

        # 4. tools/call on all 6 operations
        sample_case_ids = ["T01", "T16", "T29", "T31", "T42", "T57"]
        req_id = 10
        for cid in sample_case_ids:
            case = CASES_BY_ID[cid]
            op = case["operation"]
            call_resp = send_and_recv(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "tools/call",
                    "params": {"name": op, "arguments": case["input"]},
                }
            )
            assert call_resp["id"] == req_id
            result_obj = call_resp["result"]
            assert result_obj["isError"] is False
            assert len(result_obj["content"]) == 1
            assert result_obj["content"][0]["type"] == "text"
            parsed_out = json.loads(result_obj["content"][0]["text"])
            assert canonical_json(parsed_out) == canonical_json(
                execute_operation(op, case["input"])
            )
            req_id += 1

        # 5. tools/call on run_eval_suite with no cases argument (loads evals/cases.json)
        eval_resp = send_and_recv(
            {
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {"name": "run_eval_suite", "arguments": {}},
            }
        )
        assert eval_resp["id"] == 99
        assert eval_resp["result"]["isError"] is False
        eval_payload = json.loads(eval_resp["result"]["content"][0]["text"])
        assert eval_payload["total"] == 60
        assert eval_payload["passed"] == 60
        assert eval_payload["failed"] == 0
        assert eval_payload["sha256"] == EXPECTED_60_CASE_SHA256

        # 6. tools/call unknown tool returns isError=True
        err_tool_resp = send_and_recv(
            {
                "jsonrpc": "2.0",
                "id": 100,
                "method": "tools/call",
                "params": {"name": "nonexistent_tool", "arguments": {}},
            }
        )
        assert err_tool_resp["id"] == 100
        assert err_tool_resp["result"]["isError"] is True

        # 7. Unknown JSON-RPC method returns -32601
        unknown_method_resp = send_and_recv(
            {"jsonrpc": "2.0", "id": 101, "method": "resources/list", "params": {}}
        )
        assert unknown_method_resp["id"] == 101
        assert unknown_method_resp["error"]["code"] == -32601

        proc.stdin.close()
        stderr_out = proc.stderr.read()
        exit_code = proc.wait(timeout=5)
        assert exit_code == 0, f"Unexpected exit code {exit_code}, stderr={stderr_out}"
        assert stderr_out == ""
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
