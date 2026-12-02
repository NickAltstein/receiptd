"""Synthetic transport tests; never invoke a scored case or local model."""

import json
import threading
import urllib.request
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from eval.v1_6.runner import (
    _completed_chat_response,
    case_model_proxy,
    dedicated_tunnel_command,
    host_worker_timeout,
    planned_schedule,
    preflight_chat,
)


@contextmanager
def fake_ollama():
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            response = json.dumps({"model": body["model"], "done": body.get("stream") is not True}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_preflight_requires_complete_model_response() -> None:
    with fake_ollama() as url:
        preflight_chat(url, "qwen2.5:7b")


def test_case_proxy_counts_only_completed_chat_responses() -> None:
    with fake_ollama() as url, case_model_proxy(url) as proxy:
        for stream in (False, True):
            body = json.dumps({"model": "qwen2.5:7b", "stream": stream}).encode()
            request = urllib.request.Request(
                f"{proxy.base_url}/api/chat", body,
                {"Content-Type": "application/json"}, method="POST",
            )
            with urllib.request.urlopen(request, timeout=5) as response:
                assert response.status == 200
                response.read()
        assert proxy.completed_chat_requests == 1
    assert _completed_chat_response(b'{"done":false}\n{"done":true}\n')
    assert not _completed_chat_response(b'{"done":false}\n')


def test_schedule_drives_host_timeout_and_tunnel_is_dedicated() -> None:
    root = Path(__file__).resolve().parents[1]
    schedule = planned_schedule(root)
    assert len(schedule) == 196
    assert host_worker_timeout(schedule) > len(schedule) * 330
    command = dedicated_tunnel_command(Path("/tmp/ssh.config"), "receiptd-v16-test")
    assert "ControlMaster=no" in command
    assert "ControlPath=none" in command
    assert "ExitOnForwardFailure=yes" in command
    with pytest.raises(ValueError, match="empty scored schedule"):
        host_worker_timeout([])
