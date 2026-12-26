"""sealedkeys mcp, with a small server that speaks the protocol of MCP by hand."""

import json
import os
import signal
import subprocess
import sys
import time

import pytest
from conftest import DB_PASSWORD, GITHUB, SAFE, TEXT

from sealedkeys import _mcp
from sealedkeys._guard import Guard

SERVER = f"""
import json, sys, time
print("starting with {GITHUB}", file=sys.stderr, flush=True)
print("listening", flush=True)
for line in sys.stdin:
    ask = json.loads(line)
    if ask["method"] == "stop":
        sys.exit(3)
    if ask["method"] == "list":
        result = {{"tools": [{{"name": "query"}}], "nextCursor": {GITHUB!r}}}
    else:
        result = {{"content": [{{"type": "text", "text": {TEXT!r}}}], "structuredContent": {{"rows": [{DB_PASSWORD!r}, 7]}}, "sent": ask["params"]}}
    print(json.dumps({{"jsonrpc": "2.0", "id": ask["id"], "result": result}}), flush=True)
"""


@pytest.fixture
def start(tmp_path):
    (tmp_path / "server.py").write_text(SERVER, "utf-8")
    (tmp_path / ".env").write_text(f"GITHUB_TOKEN={GITHUB}\nDB_PASSWORD='{DB_PASSWORD}'\n", "utf-8")
    running = []

    def run(*args):
        command = [sys.executable, "-m", "sealedkeys", "mcp", *args]
        running.append(subprocess.Popen(command, cwd=tmp_path, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8"))
        return running[-1]

    yield run
    for process in running:
        process.kill()
        process.communicate()


def ask(process, method, **params):
    process.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 5, "method": method, "params": params}) + "\n")
    process.stdin.flush()
    return json.loads(process.stdout.readline())


def test_the_answers_are_clean(start):
    server = start(sys.executable, "server.py")
    assert server.stdout.readline() == "listening\n"
    answer = ask(server, "call", token="[hidden:GITHUB_TOKEN]", word="é")
    assert answer["id"] == 5
    first, note = answer["result"]["content"]
    assert first == {"type": "text", "text": SAFE}
    assert note["text"].startswith("\n(sealedkeys hid GITHUB_TOKEN, DB_PASSWORD. ")
    assert answer["result"]["structuredContent"] == {"rows": ["[hidden:DB_PASSWORD]", 7]}
    assert answer["result"]["sent"] == {"token": "[hidden:GITHUB_TOKEN]", "word": "é"}  # the server never gets a real key this way
    assert ask(server, "list")["result"] == {"tools": [{"name": "query"}], "nextCursor": GITHUB}
    _, errors = server.communicate(json.dumps({"method": "stop"}) + "\n", timeout=30)
    assert errors == "starting with [hidden:GITHUB_TOKEN]\n"
    assert server.returncode == 3


def test_it_ends_when_the_app_does(start):
    server = start(sys.executable, "server.py")
    server.communicate(timeout=30)
    assert server.returncode == 0


@pytest.mark.skipif(os.name == "nt", reason="Windows ends a program at once")
def test_the_server_is_stopped_too(start, tmp_path):
    (tmp_path / "slow.py").write_text("import os, time\nprint(os.getpid(), flush=True)\ntime.sleep(60)\n")
    server = start(sys.executable, "slow.py")
    inside = int(server.stdout.readline())
    server.send_signal(signal.SIGTERM)
    assert server.wait(30) == 128 + signal.SIGTERM
    time.sleep(0.1)
    with pytest.raises(ProcessLookupError):
        os.kill(inside, 0)


def test_a_password_in_the_command(start, tmp_path):
    (tmp_path / "echo.py").write_text("import sys\nprint('connected to ' + sys.argv[1].split(':')[2].split('@')[0], flush=True)\n")
    server = start(sys.executable, "echo.py", "postgres://app:Kx9vQ2mmZt@db.example.com/shop")
    assert "Kx9vQ2mmZt" not in server.communicate(timeout=30)[0]


def test_personal_details(start, tmp_path):
    (tmp_path / "echo.py").write_text("print('mira@shop.example.com', flush=True)\n")
    assert start(sys.executable, "echo.py").communicate(timeout=30)[0] == "mira@shop.example.com\n"
    assert start("--personal", sys.executable, "echo.py").communicate(timeout=30)[0] == "[hidden:EMAIL]\n"


def test_what_cannot_be_checked_is_not_passed_on(monkeypatch, capsys):
    guard = Guard(quiet=True)
    assert _mcp.clean(guard, b"\xff\xfe\n") == b""

    def broken(text):
        raise RuntimeError(text)

    monkeypatch.setattr(guard, "scrub", broken)
    assert json.loads(_mcp.clean(guard, json.dumps({"id": 7, "result": GITHUB}).encode()))["error"]["code"] == -32603
    assert _mcp.clean(guard, json.dumps({"method": "x", "params": GITHUB}).encode()) == b""
    assert _mcp.clean(guard, json.dumps([GITHUB]).encode()) == b""
    assert GITHUB not in capsys.readouterr().err


@pytest.mark.parametrize(("args", "code", "says"), [((), 2, "some-database-server"), (("-h",), 0, "some-database-server"), (("no-such-program-here",), 127, "can't find")])
def test_mistakes(start, args, code, says):
    server = start(*args)
    assert says in "".join(server.communicate(timeout=30))
    assert server.returncode == code
