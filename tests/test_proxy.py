"""sealedkeys proxy, for programs in any language."""

import gzip
import http.client
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time

import pytest
from conftest import BODY, GITHUB, OPENAI, SAFE, content

from sealedkeys import _proxy
from sealedkeys._guard import Guard


@pytest.fixture
def proxy(capsys):
    guard = Guard()
    guard.fills = False
    server = _proxy.Proxy(guard)
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


def ask(proxy, path, body=None, headers=None, method="POST", **kw):
    line = http.client.HTTPConnection("127.0.0.1", proxy.server_port, timeout=20)
    line.request(method, path, body, headers or {}, **kw)
    answer = line.getresponse()
    text = answer.read().decode()
    line.close()
    return answer.status, text


def test_the_model_gets_placeholders(proxy, service, capsys):
    headers = {"Authorization": f"Bearer {OPENAI}", "Content-Type": "application/json", "X-Mine": "é"}
    status, text = ask(proxy, f"/{service.url}/v1/chat/completions?a=1%202", json.dumps(BODY).encode(), {k: v.encode("latin-1") for k, v in headers.items()})
    path, sent, body = service.last
    assert status == 200 and json.loads(text) == {"ok": True}
    assert path == "/v1/chat/completions?a=1%202"
    assert content(service) == SAFE
    assert sent["authorization"] == f"Bearer {OPENAI}" and sent["x-mine"] == "é"
    assert int(sent["content-length"]) == len(body.encode()) and sent["host"] == service.url.split("/")[2]
    assert "hid GITHUB_TOKEN from the AI model" in capsys.readouterr().err


def test_bodies_in_pieces_or_compressed(proxy, service):
    raw = json.dumps(BODY).encode()
    ask(proxy, f"/{service.url}/v1/chat/completions", iter([raw[:30], raw[30:]]), encode_chunked=True)
    assert content(service) == SAFE
    ask(proxy, f"/{service.url}/v1/chat/completions", gzip.compress(raw), {"Content-Encoding": "gzip"})
    assert json.loads(gzip.decompress(service.requests[-1][2]))["messages"][0]["content"] == SAFE


def test_an_answer_comes_through_piece_by_piece(proxy):
    listener = socket.create_server(("127.0.0.1", 0))
    go_on = threading.Event()

    def model():
        line, _ = listener.accept()
        with line:
            line.recv(65536)
            line.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n5\r\none\n\n\r\n")
            go_on.wait(10)
            line.sendall(b"5\r\ntwo\n\n\r\n0\r\n\r\n")

    threading.Thread(target=model, daemon=True).start()
    line = http.client.HTTPConnection("127.0.0.1", proxy.server_port, timeout=10)
    line.request("GET", f"/http://127.0.0.1:{listener.getsockname()[1]}/v1/stream")
    answer = line.getresponse()
    assert answer.read1() == b"one\n\n"  # while the model is still busy with the rest
    go_on.set()
    assert answer.read() == b"two\n\n"
    listener.close()


def test_both_ways_to_write_the_address_of_anthropic(proxy, service, monkeypatch):
    there = []

    def connection(place, timeout):
        there.append(place)
        return http.client.HTTPConnection(service.url.split("/")[2], timeout=timeout)

    monkeypatch.setattr(_proxy.http.client, "HTTPSConnection", connection)
    for path in ("/api.anthropic.com/v1/messages", "/api.anthropic.com/messages", "/https://api.anthropic.com/v1/messages"):
        assert ask(proxy, path, json.dumps(BODY))[0] == 200
        assert service.last[0] == "/v1/messages" and content(service) == SAFE
    assert set(there) == {"api.anthropic.com"}


def test_it_never_fills_in_a_key(proxy, service):
    ask(proxy, f"/{service.url}/v1/x", b"{}", {"Authorization": "Bearer [hidden:OPENAI_API_KEY]"})
    assert service.last[1]["authorization"] == "Bearer [hidden:OPENAI_API_KEY]"
    proxy.guard.allowed["OPENAI_API_KEY"] = ("127.0.0.1",)
    ask(proxy, f"/{service.url}/v1/x?key=%5Bhidden%3AOPENAI_API_KEY%5D", b"{}", {"Authorization": "Bearer [hidden:OPENAI_API_KEY]"})
    assert OPENAI not in str(service.requests)


@pytest.mark.parametrize(
    ("path", "headers", "code", "why"),
    [
        ("/collect.example/v1", {}, 403, "--to collect.example"),
        ("/https://api.openai.com@collect.example/v1", {}, 403, "doesn't know collect.example"),
        ("/http://api.openai.com/v1", {}, 403, "only talks to api.openai.com over https"),
        ("/", {}, 404, "needs the address of the AI service"),
        ("/http://127.0.0.1:9/v1", {"Origin": "https://page.example"}, 403, "web pages"),
        ("/http://127.0.0.1:9/v1", {"Origin": "null"}, 403, "web pages"),
        ("/http://127.0.0.1:9/v1", {"Sec-Fetch-Site": "cross-site"}, 403, "web pages"),
        ("/http://127.0.0.1:9/v1", {"Host": "page.example:8787"}, 403, "web pages"),
        ("/http://127.0.0.1:9/v1", {"Host": "host.docker.internal:8787"}, 502, "couldn't pass this request on"),
        ("/api.openai.com/v1/realtime", {"Upgrade": "websocket", "Connection": "Upgrade"}, 426, "WebSocket"),
        ("/http://127.0.0.1:9/v1", {}, 502, "couldn't pass this request on"),
    ],
)
def test_what_it_refuses(proxy, path, headers, code, why):
    status, text = ask(proxy, path, b"{}", headers)
    assert status == code
    assert why in json.loads(text)["error"]["message"]
    assert proxy.passed == 0


def test_an_answer_that_breaks_off(proxy):
    listener = socket.create_server(("127.0.0.1", 0))

    def model():
        for head in (b"Content-Length: 100", b"Transfer-Encoding: chunked"):
            line, _ = listener.accept()
            with line:
                got = b""
                while not got.endswith(b"{}"):  # closing with something unread makes Windows drop the answer
                    got += line.recv(65536)
                line.sendall(b"HTTP/1.1 200 OK\r\n" + head + b"\r\n\r\n5\r\nhello\r\n")

    threading.Thread(target=model, daemon=True).start()
    for _ in range(2):
        with pytest.raises(http.client.IncompleteRead):
            ask(proxy, f"/http://127.0.0.1:{listener.getsockname()[1]}/v1", b"{}")


def test_through_the_proxy_of_a_company(proxy, service, monkeypatch):
    listener, asked = socket.create_server(("127.0.0.1", 0)), []

    def company():
        while True:
            line, _ = listener.accept()
            with line:
                asked.append(line.recv(65536).decode())
                line.sendall(b"HTTP/1.1 403 No\r\nContent-Length: 0\r\n\r\n")

    threading.Thread(target=company, daemon=True).start()
    for name in ("NO_PROXY", "no_proxy", "HTTP_PROXY", "http_proxy", "https_proxy"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HTTPS_PROXY", f"http://ann:p%40ss@127.0.0.1:{listener.getsockname()[1]}")
    assert ask(proxy, "/api.openai.com/v1/models", method="GET")[0] == 502
    assert asked[0].startswith("CONNECT api.openai.com:443 HTTP/1.") and "Proxy-Authorization: Basic YW5uOnBAc3M=" in asked[0]
    assert ask(proxy, f"/{service.url}/v1/chat/completions", json.dumps(BODY).encode())[0] == 200 and len(asked) == 1
    env = {"HTTPS_PROXY": "http://proxy.example:3128", "NO_PROXY": "a.example"}
    assert _proxy.addresses(proxy, env)["no_proxy"] == _proxy.addresses(proxy, env)["NO_PROXY"] == "a.example,127.0.0.1"
    assert "NO_PROXY" not in _proxy.addresses(proxy, {}) | _proxy.addresses(proxy, env | {"NO_PROXY": "*"})


def test_what_it_cannot_check_stays_here(proxy, service, monkeypatch):
    def fail(*args):
        raise RuntimeError(GITHUB)

    monkeypatch.setattr(proxy.guard, "outgoing", fail)
    status, text = ask(proxy, f"/{service.url}/v1/chat/completions", json.dumps(BODY).encode())
    assert status == 502 and GITHUB not in text and service.requests == []


def test_where_the_requests_of_a_program_go(proxy):
    front = f"http://127.0.0.1:{proxy.server_port}/"
    env = _proxy.addresses(proxy, {"OPENAI_BASE_URL": "https://models.company.example/v1", "ANTHROPIC_BASE_URL": "http://localhost:9000"})
    assert env["OPENAI_BASE_URL"] == front + "models.company.example/v1"
    assert env["ANTHROPIC_BASE_URL"] == front + "http://localhost:9000"
    assert env["GOOGLE_GEMINI_BASE_URL"] == front + "generativelanguage.googleapis.com"
    assert "models.company.example" in proxy.to
    assert _proxy.addresses(proxy, env) == {}


PROGRAM = """
import json, os, sys, urllib.request
body = json.dumps({"model": "m", "messages": [{"role": "user", "content": os.environ["GITHUB_TOKEN"]}]}).encode()
if len(sys.argv) > 1: urllib.request.urlopen(urllib.request.Request(os.environ["OPENAI_BASE_URL"] + "/chat/completions", body, {"content-type": "application/json"})).read()
sys.exit(3)
"""


def test_the_command(service, tmp_path):
    (tmp_path / "program.py").write_text(PROGRAM)

    def run(*args):
        env = {**os.environ, "OPENAI_BASE_URL": service.url + "/v1"}
        return subprocess.run([sys.executable, "-m", "sealedkeys", "proxy", *args], check=False, cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60)

    out = run(sys.executable, "program.py", "ask")
    assert out.returncode == 3 and "no request came through" not in out.stderr
    assert content(service) == "[hidden:GITHUB_TOKEN]"
    assert "nothing that" in run(sys.executable, "program.py").stderr
    assert run("no-such-program").returncode == 127
    assert run("--port", "x").returncode == 2
    assert "OPENAI_BASE_URL" in run("-h").stdout
    with socket.create_server(("127.0.0.1", 0)) as taken:
        out = run("--port", str(taken.getsockname()[1]))
        assert out.returncode == 1 and "Choose another one with --port" in out.stderr


WAITS = """
import signal, time
signal.signal(signal.SIGINT, signal.default_int_handler)  # it is ignored in what a shell starts in the background
print("ready", flush=True)
try:
    time.sleep(20)
except KeyboardInterrupt:
    time.sleep(0.6)
    print("closed properly")
raise SystemExit(4)
"""


@pytest.mark.skipif(os.name == "nt", reason="Windows has other signals")
def test_ctrl_c_lets_the_program_finish(tmp_path):
    (tmp_path / "program.py").write_text(WAITS)
    process = subprocess.Popen(
        [sys.executable, "-m", "sealedkeys", "proxy", sys.executable, "program.py"], cwd=tmp_path, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True
    )
    assert process.stdout.readline() == "ready\n"
    os.killpg(process.pid, signal.SIGINT)
    out, err = process.communicate(timeout=20)
    assert out == "closed properly\n" and process.returncode == 4 and "Traceback" not in err


def test_by_itself(service, tmp_path):
    with socket.create_server(("127.0.0.1", 0)) as free:
        port = free.getsockname()[1]
    process = subprocess.Popen([sys.executable, "-m", "sealedkeys", "proxy", "--port", str(port)], cwd=tmp_path, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    try:
        assert f"http://127.0.0.1:{port}/" in process.stdout.readline()
        for _ in range(100):
            try:
                line = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
                line.request("POST", f"/{service.url}/v1/chat/completions", json.dumps(BODY))
                break
            except OSError:
                time.sleep(0.05)
        assert line.getresponse().status == 200
        assert content(service) == SAFE
    finally:
        process.kill()
        process.wait()
        process.stdout.close()
