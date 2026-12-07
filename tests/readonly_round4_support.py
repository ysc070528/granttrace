"""Shared loopback helpers for the round-four read policy tests (RC-1 to RC-3).

Every server listens on 127.0.0.1 only and records each request it receives, so the tests count the
requests that really reached the server, never an offline decision.
"""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from granttrace import cli as api_sentinel
OK = {"200": {"description": "ok"}}
BEARER = {"components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
          "security": [{"bearer": []}]}


class LoopbackRecorder:
    """A 127.0.0.1 server that answers every method with a small JSON body and records each request."""

    def __init__(self) -> None:
        self.requests: List[Tuple[str, str]] = []
        lock = threading.Lock()
        requests = self.requests

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args: Any) -> None:
                return

            def _answer(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                with lock:
                    requests.append((self.command, self.path))
                body = json.dumps({"id": "1001", "owner_id": "1001"}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = _answer

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> "LoopbackRecorder":
        self.thread.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.server.shutdown()
        self.server.server_close()

    def hits(self, prefix: str) -> int:
        """Requests whose path starts with ``prefix`` (a segment boundary is the caller's choice)."""
        return sum(1 for _, path in list(self.requests) if path.startswith(prefix))


def operation(method: str, operation_id: Optional[str], summary: Optional[str], parameters: Iterable[str] = (),
              description: Optional[str] = None, body: bool = False) -> Dict[str, Any]:
    """One OpenAPI operation; ``None`` leaves operationId, summary or description out."""
    op: Dict[str, Any] = {"responses": OK, "parameters": [
        {"name": name, "in": "path", "required": True, "schema": {"type": "string"}} for name in parameters]}
    if operation_id is not None:
        op["operationId"] = operation_id
    if summary is not None:
        op["summary"] = summary
    if description is not None:
        op["description"] = description
    if body:
        op["requestBody"] = {"content": {"application/json": {"schema": {"type": "object"}}}}
    return {method.lower(): op}


def path_parameters(path: str) -> List[str]:
    return [segment[1:-1] for segment in path.split("/") if segment.startswith("{")]


def write_spec(folder: Path, operations: Iterable[Tuple[str, str, Optional[str], Optional[str]]],
               descriptions: Optional[Dict[str, str]] = None) -> Path:
    """A spec of (method, path, operationId, summary) operations; POSTs get a JSON request body."""
    paths: Dict[str, Dict[str, Any]] = {}
    for method, path, operation_id, summary in operations:
        description = (descriptions or {}).get(f"{method} {path}")
        paths.setdefault(path, {}).update(operation(method, operation_id, summary, path_parameters(path),
                                                    description, body=method == "POST"))
    spec = {"openapi": "3.0.3", "info": {"title": "round four read policy", "version": "1"}, "paths": paths, **BEARER}
    target = folder / "openapi.json"
    target.write_text(json.dumps(spec), encoding="utf-8")
    return target


def identities(names: Iterable[str]) -> Dict[str, Any]:
    names = sorted(set(names))
    return {"owner": {"id": "1001", "token": "Bearer R4-OWNER", "parameters": {name: "1001" for name in names}},
            "visitor": {"id": "1002", "token": "Bearer R4-VISITOR", "parameters": {name: "1002" for name in names}},
            "anonymous": {"id": None, "token": None, "parameters": {}}}


def write_config(folder: Path, spec_path: Path, extra: Optional[Dict[str, Any]] = None) -> Path:
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    names = {name for path in spec["paths"] for name in path_parameters(path)}
    config: Dict[str, Any] = {"identities": identities(names)}
    config.update(extra or {})
    target = folder / "config.json"
    target.write_text(json.dumps(config), encoding="utf-8")
    return target


def run_cli(argv: List[str]) -> Tuple[int, str, str]:
    """Run the CLI in-process; return (exit code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = api_sentinel.main(argv)
    return code, out.getvalue(), err.getvalue()


def scan(recorder: LoopbackRecorder, spec_path: Path, config_path: Path, *extra: str,
         target_suffix: str = "") -> Tuple[int, Dict[str, Any], str]:
    """A real CLI scan against ``recorder``; returns (exit code, JSON report or {}, stderr)."""
    folder = Path(tempfile.mkdtemp(prefix="gt-r4-"))
    report = folder / "report.json"
    code, _, err = run_cli(["--spec", str(spec_path), "--config", str(config_path),
                            "--target", recorder.url + target_suffix, "--workers", "1", "--delay", "0",
                            "--output", str(folder / "report.html"), "--export-json", str(report), *extra])
    data = json.loads(report.read_text(encoding="utf-8")) if report.exists() else {}
    return code, data, err


def dry_run(spec_path: Path, config_path: Path, target: str, *extra: str) -> Tuple[int, Dict[str, Any], str]:
    folder = Path(tempfile.mkdtemp(prefix="gt-r4-plan-"))
    plan = folder / "plan.json"
    code, _, err = run_cli(["--spec", str(spec_path), "--config", str(config_path), "--target", target,
                            "--dry-run", "--export-json", str(plan), *extra])
    data = json.loads(plan.read_text(encoding="utf-8")) if plan.exists() else {}
    return code, data, err
