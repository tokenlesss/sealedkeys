"""A stand-in web service on this machine. Every secret in these tests is made up, and nothing here goes to the internet."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import sealedkeys

# Made-up values. They are put together from pieces so that secret scanners don't take them for real ones.
GITHUB = "ghp_" + "Zk3vQ9xT7mB2nR5wY8cL4dF6gH1jP0sAuEiO"
OPENAI = "sk-" + "proj-" + "Tn4Kq8Wz2Lx6Vb0Mj5Rf9Yc3Hd7Gs1Pa"
DB_PASSWORD = 'vK9#mTq2/xLw\\7"pZ'
WEATHER = "7f3a9c1e5b8d2f4a6c0e"

TEXT = f"the token is {GITHUB} and the password {DB_PASSWORD}"
SAFE = "the token is [hidden:GITHUB_TOKEN] and the password [hidden:DB_PASSWORD]"
BODY = {"model": "m", "messages": [{"role": "user", "content": TEXT}]}


def content(service):
    return json.loads(service.last[2])["messages"][0]["content"]


class Service:
    def __init__(self):
        self.requests, self.redirects = [], {}
        service = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def answer(self):
                if self.headers.get("transfer-encoding") == "chunked":
                    body = b""
                    while size := int(self.rfile.readline(), 16):
                        body += self.rfile.read(size)
                        self.rfile.readline()
                    self.rfile.readline()
                else:
                    body = self.rfile.read(int(self.headers.get("content-length") or 0))
                service.requests.append((self.path, dict(self.headers.items()), body))
                raw = json.dumps(service.reply(self.path, body)).encode()
                to = service.redirects.get(self.path.split("?")[0])
                self.send_response(307 if to else 200)
                if to:
                    self.send_header("location", to)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            do_GET = do_POST = do_PUT = answer

            def log_message(self, *a):
                pass

        self.http = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.http.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.http.server_port}"
        threading.Thread(target=self.http.serve_forever, args=(0.01,), daemon=True).start()

    @staticmethod
    def reply(path, body):
        usage = {"input_tokens": 1, "output_tokens": 1}
        if path.endswith("/messages"):
            return {"id": "m", "type": "message", "role": "assistant", "model": "m", "content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn", "usage": usage}
        if path.endswith("/chat/completions"):
            return {
                "id": "c",
                "object": "chat.completion",
                "created": 1,
                "model": "m",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
            }
        if "generateContent" in path:
            return {"candidates": [{"content": {"role": "model", "parts": [{"text": "ok"}]}, "finishReason": "STOP"}]}
        return {"ok": True}

    @property
    def last(self):
        path, headers, body = self.requests[-1]
        return path, {k.lower(): v for k, v in headers.items()}, body.decode()


@pytest.fixture(scope="session")
def _service():
    s = Service()
    yield s
    s.http.shutdown()
    s.http.server_close()


@pytest.fixture
def service(_service):
    _service.requests.clear()
    _service.redirects.clear()
    return _service


@pytest.fixture(autouse=True)
def clean(tmp_path, monkeypatch):
    """An empty folder and an environment with only the made-up secrets."""
    import os

    monkeypatch.chdir(tmp_path)
    for name in list(os.environ):
        if name not in ("PATH", "PATHEXT", "HOME", "TMPDIR", "SYSTEMROOT", "TEMP", "PYTEST_CURRENT_TEST"):  # without PATHEXT, PowerShell doesn't wait for a program
            monkeypatch.delenv(name)
    monkeypatch.setenv("PYTHONPATH", os.path.dirname(os.path.dirname(sealedkeys.__file__)))  # for the tests that start a program
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("GITHUB_TOKEN", GITHUB)
    monkeypatch.setenv("OPENAI_API_KEY", OPENAI)
    monkeypatch.setenv("DB_PASSWORD", DB_PASSWORD)
    monkeypatch.setenv("WEATHER_KEY", WEATHER)
    yield
    sealedkeys.stop()
