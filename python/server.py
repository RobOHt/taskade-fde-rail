"""
Taskade FDE Rail — Zero-dependency WSGI JSON API Server (Python 3.13 stdlib)

Exposes:
  - GET  /health
  - GET  /api/evals
  - POST /api/<operation> for all 6 deterministic FDE operations
  - OPTIONS * (CORS preflight)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Callable, Iterable
from wsgiref.simple_server import make_server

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

CORS_HEADERS: list[tuple[str, str]] = [
    ("Access-Control-Allow-Origin", "*"),
    ("Access-Control-Allow-Methods", "GET, POST, OPTIONS"),
    ("Access-Control-Allow-Headers", "Content-Type, Authorization"),
]

VALID_OPERATIONS = frozenset(OPERATIONS)


def _json_response(
    start_response: Callable[..., Any],
    status: str,
    payload: Any,
) -> list[bytes]:
    body = canonical_json(payload).encode("utf-8")
    headers = [
        ("Content-Type", "application/json; charset=utf-8"),
        ("Content-Length", str(len(body))),
        *CORS_HEADERS,
    ]
    start_response(status, headers)
    return [body]


def _read_json_body(environ: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
    raw_len = environ.get("CONTENT_LENGTH") or ""
    stream = environ["wsgi.input"]
    try:
        if raw_len.strip():
            length = int(raw_len)
            if length < 0:
                return None, "Invalid negative Content-Length"
            raw_bytes = stream.read(length)
        else:
            raw_bytes = stream.read()
    except (ValueError, OSError) as exc:
        return None, f"Failed to read request body: {exc}"

    if not raw_bytes:
        return None, "Empty JSON request body"

    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, f"Invalid JSON body: {exc}"

    if not isinstance(parsed, dict):
        return None, "JSON request body must be an object"

    return parsed, None


def create_app(
    cases_path: Path | None = None,
) -> Callable[[dict[str, Any], Callable[..., Any]], Iterable[bytes]]:
    """Create a WSGI callable serving the Taskade FDE Rail JSON API."""

    def app(
        environ: dict[str, Any],
        start_response: Callable[..., Any],
    ) -> list[bytes]:
        method = (environ.get("REQUEST_METHOD") or "GET").upper()
        path = environ.get("PATH_INFO") or "/"

        if method == "OPTIONS":
            start_response(
                "204 No Content",
                [("Content-Length", "0"), *CORS_HEADERS],
            )
            return [b""]

        if path == "/health" and method == "GET":
            return _json_response(
                start_response,
                "200 OK",
                {
                    "ok": True,
                    "service": "taskade-fde-rail",
                    "operations": list(OPERATIONS),
                },
            )

        if path == "/api/evals" and method == "GET":
            cases = load_default_eval_cases(cases_path)
            result = run_eval_suite(cases)
            return _json_response(start_response, "200 OK", result)

        if path.startswith("/api/"):
            operation = path[len("/api/") :]
            if operation in VALID_OPERATIONS and method == "POST":
                payload, err = _read_json_body(environ)
                if err is not None or payload is None:
                    return _json_response(
                        start_response,
                        "400 Bad Request",
                        {"ok": False, "error": err or "Invalid JSON body"},
                    )
                try:
                    result = execute_operation(operation, payload)
                except (KeyError, TypeError, ValueError) as exc:
                    return _json_response(
                        start_response,
                        "400 Bad Request",
                        {"ok": False, "error": f"Invalid input for {operation}: {exc}"},
                    )
                return _json_response(start_response, "200 OK", result)

        return _json_response(
            start_response,
            "404 Not Found",
            {"ok": False, "error": f"Route not found: {method} {path}"},
        )

    return app


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Taskade FDE Rail WSGI JSON API server")
    parser.add_argument("--host", default=os.environ.get("HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8787")))
    args = parser.parse_args(argv)

    wsgi_app = create_app()
    with make_server(args.host, args.port, wsgi_app) as httpd:
        sys.stderr.write(
            f"taskade-fde-rail WSGI server listening on http://{args.host}:{args.port}\n"
        )
        sys.stderr.flush()
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
