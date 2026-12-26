"""Real libraries talking to a stand-in server on this machine."""

import asyncio
import http.client
import importlib
import json
import logging
import socket
import subprocess
import sys
import types
import urllib.request

import pytest
from conftest import BODY, GITHUB, OPENAI, SAFE, TEXT, WEATHER, content

import sealedkeys

httpx = pytest.importorskip("httpx")


def httpx_post(module, url, headers=None, **kw):
    return module.post(url, headers=headers, **kw)


def httpx_async_post(module, url, headers=None, **kw):
    async def run():
        async with module.AsyncClient() as client:
            return await client.post(url, headers=headers, **kw)

    return asyncio.run(run())


def requests_post(url, headers=None, **kw):
    return pytest.importorskip("requests").post(url, headers=headers, **kw)


def urllib3_post(url, headers=None, json=None):
    return pytest.importorskip("urllib3").PoolManager().request("POST", url, headers=headers, json=json)


def urllib_post(url, headers=None, json=None):
    data = __import__("json").dumps(json).encode()
    return urllib.request.urlopen(urllib.request.Request(url, data, {"Content-Type": "application/json", **(headers or {})})).read()


def aiohttp_post(url, headers=None, **kw):
    aiohttp = pytest.importorskip("aiohttp")

    async def run():
        async with aiohttp.ClientSession() as session, session.post(url, headers=headers, **kw) as response:
            return await response.read()

    return asyncio.run(run())


def curl_cffi_post(url, headers=None, **kw):
    return pytest.importorskip("curl_cffi.requests").post(url, headers=headers, **kw)


def tornado_post(url, headers=None, json=None, data=None):
    client = pytest.importorskip("tornado.httpclient")
    body, kind = (urllib.parse.urlencode(data), "application/x-www-form-urlencoded") if json is None else (__import__("json").dumps(json), "application/json")

    async def run():
        request = client.HTTPRequest(url, method="POST", headers={"Content-Type": kind, **(headers or {})}, body=body)
        response = await client.AsyncHTTPClient().fetch(request)
        assert WEATHER not in str(dict(response.request.headers))
        assert request.body == body.encode() and request.url == url
        return response

    return asyncio.run(run())


POSTS = {
    "httpx": lambda *a, **k: httpx_post(httpx, *a, **k),
    "httpx async": lambda *a, **k: httpx_async_post(httpx, *a, **k),
    "httpx2": lambda *a, **k: httpx_post(pytest.importorskip("httpx2"), *a, **k),
    "httpx2 async": lambda *a, **k: httpx_async_post(pytest.importorskip("httpx2"), *a, **k),
    "requests": requests_post,
    "urllib3": urllib3_post,
    "urllib": urllib_post,
    "aiohttp": aiohttp_post,
    "curl_cffi": curl_cffi_post,
    "tornado": tornado_post,
}


@pytest.fixture(params=POSTS)
def post(request):
    sealedkeys.start()
    return POSTS[request.param]


def test_a_model_gets_placeholders(service, post):
    post(service.url + "/v1/chat/completions", {"Authorization": f"Bearer {OPENAI}"}, json=BODY)
    _, headers, body = service.last
    assert content(service) == SAFE
    assert headers["authorization"] == f"Bearer {OPENAI}"
    assert int(headers["content-length"]) == len(body.encode())
    assert headers["content-type"].startswith("application/json")


def test_a_key_is_filled_in_only_at_home_even_after_a_redirect(service, post):
    sealedkeys.allow("WEATHER_KEY", "127.0.0.1")
    headers = {"X-Api-Key": "[hidden:WEATHER_KEY]"}
    post(service.url + "/now?key=%5Bhidden%3AWEATHER_KEY%5D&q=a%20b", headers, json={"note": "[hidden:WEATHER_KEY]"})
    path, sent, body = service.last
    assert path == f"/now?key={WEATHER}&q=a%20b"
    assert sent["x-api-key"] == WEATHER
    assert WEATHER not in body
    service.redirects["/moved"] = service.url.replace("127.0.0.1", "localhost") + "/other"
    if post in (POSTS["requests"], POSTS["urllib3"], POSTS["aiohttp"], POSTS["tornado"]):  # the others don't follow this one by themselves
        post(service.url + "/moved", headers, json={})
        assert service.last[0] == "/other"
        assert WEATHER not in str(service.last)


def test_httpx_redirect_starts_again_from_the_placeholder(service):
    sealedkeys.start()
    sealedkeys.allow("WEATHER_KEY", "127.0.0.1")
    service.redirects["/moved"] = service.url.replace("127.0.0.1", "localhost") + "/other"
    response = httpx.get(service.url + "/moved", headers={"X-Api-Key": "[hidden:WEATHER_KEY]"}, follow_redirects=True)
    assert [h.get("X-Api-Key") for _, h, _ in service.requests] == [None, None] or [{k.lower(): v for k, v in h.items()}["x-api-key"] for _, h, _ in service.requests] == [
        WEATHER,
        "[hidden:WEATHER_KEY]",
    ]
    assert WEATHER not in str(response.history[0].request.headers) + str(response.request.headers.raw)


def test_curl_takes_no_key_along_to_another_website(service):
    curl = pytest.importorskip("curl_cffi.requests")
    sealedkeys.start()
    sealedkeys.allow("WEATHER_KEY", "127.0.0.1")
    service.redirects["/moved"] = service.url.replace("127.0.0.1", "localhost") + "/other"
    with curl.Session(base_url=service.url, headers={"X-Api-Key": "[hidden:WEATHER_KEY]"}, params={"a": "1"}) as session:
        assert session.get("/moved", params={"b": "2"}).status_code == 307
        path, headers, _ = service.last
        assert path == "/moved?a=1&b=2" and headers["x-api-key"] == WEATHER
        assert session.get("/moved", headers={"X-Api-Key": "x"}).url.endswith("/other")


def test_forms_and_uploads(service, post):
    if post in (POSTS["urllib"], POSTS["urllib3"]):
        pytest.skip("no short form of this")
    sealedkeys.allow("WEATHER_KEY", "somewhere.test")
    post(service.url + "/form", data={"a": "1 2", "b": "é&"})
    assert service.last[2] == "a=1+2&b=%C3%A9%26"
    assert service.last[1]["content-type"].startswith("application/x-www-form-urlencoded")


def test_file_upload_to_a_model_is_checked(service, post):
    if post not in (POSTS["httpx"], POSTS["httpx async"], POSTS["httpx2"], POSTS["requests"]):
        pytest.skip("uses another way to upload")
    data = {"files": {"file": ("a.txt", TEXT.encode())}}
    post(service.url + "/api/chat", **data)
    assert SAFE in service.last[2]


def test_a_streamed_upload_still_works(service):
    sealedkeys.start()
    httpx.post(service.url + "/x", content=(part for part in [b"a", b"b"]))
    assert service.last[2] == "ab"


def test_stop_puts_everything_back(service):
    before = httpx.Client._send_single_request, logging.Handler.format, sys.meta_path[:]
    sealedkeys.start()
    sealedkeys.start()
    assert httpx.Client._send_single_request is not before[0]
    sealedkeys.stop()
    assert (httpx.Client._send_single_request, logging.Handler.format, sys.meta_path) == before
    httpx.post(service.url + "/v1/chat/completions", json=BODY)
    assert content(service) == TEXT


# Logs and the screen


def test_logs_and_prints(capsys, caplog):
    sealedkeys.start()
    print("env", GITHUB)
    print(TEXT, file=sys.stderr)
    logging.getLogger("app").warning("failed with %s", GITHUB)
    out = capsys.readouterr()
    assert out.out == "env [hidden:GITHUB_TOKEN]\n"
    assert SAFE in out.err
    assert GITHUB not in caplog.text + out.err


def run(code, tmp_path, **env):
    import os

    file = tmp_path / "program.py"
    file.write_text(code)
    return subprocess.run([sys.executable, str(file)], check=False, capture_output=True, text=True, env={**os.environ, **env})


def test_a_whole_program(service, tmp_path):
    code = f"""
import sealedkeys
sealedkeys.start()
import httpx, os, urllib.request
httpx.post("{service.url}/v1/chat/completions", json={{"model": "m", "messages": [{{"role": "user", "content": os.environ["GITHUB_TOKEN"]}}]}})
raise RuntimeError("bad token " + os.environ["GITHUB_TOKEN"])
"""
    out = run(code, tmp_path)
    assert content(service) == "[hidden:GITHUB_TOKEN]"
    assert GITHUB not in out.stdout + out.stderr
    assert "RuntimeError: bad token [hidden:GITHUB_TOKEN]" in out.stderr
    assert "sealedkeys  hid GITHUB_TOKEN from the AI model at 127.0.0.1" in out.stderr


def test_quiet_and_screen_off(tmp_path):
    out = run(f"import sealedkeys\nsealedkeys.start(quiet=True, screen=False)\nprint({GITHUB!r})", tmp_path)
    assert (out.stdout.strip(), out.stderr) == (GITHUB, "")


def test_nothing_is_imported_that_the_program_does_not_use(tmp_path):
    out = run("import sealedkeys, sys\nsealedkeys.start(quiet=True)\nprint([m for m in ('httpx', 'aiohttp', 'urllib3', 'requests') if m in sys.modules])", tmp_path)
    assert out.stdout.strip() == "[]"


def test_a_secret_set_after_start_is_hidden_on_the_screen(tmp_path):
    out = run("import sealedkeys, os\nsealedkeys.start(quiet=True)\nos.environ['NEW_TOKEN'] = 'w4-Kp9-Zx3-Vb'\nprint('w4-Kp9-Zx3-Vb')", tmp_path)
    assert out.stdout.strip() == "[hidden:NEW_TOKEN]"


def test_live_connections_to_a_model():
    pytest.importorskip("websockets")
    from websockets.asyncio.client import connect
    from websockets.asyncio.server import serve
    from websockets.sync.client import connect as connect_sync

    got = []

    async def answer(socket):
        async for message in socket:
            got.append(message)

    async def run():
        async with serve(answer, "127.0.0.1", 0) as server:
            url = f"ws://127.0.0.1:{server.sockets[0].getsockname()[1]}/v1/realtime?model=m"
            async with connect(url) as socket:
                await socket.send(json.dumps({"text": TEXT}))
                await socket.send(b"\x00\xff sound")

            def in_thread():
                with connect_sync(url) as socket:
                    socket.send(json.dumps({"text": TEXT}))

            await asyncio.to_thread(in_thread)

    sealedkeys.start()
    asyncio.run(run())
    assert got == [json.dumps({"text": SAFE}), b"\x00\xff sound", json.dumps({"text": SAFE})]


def test_live_connections_with_aiohttp_and_websocket_client():
    aiohttp = pytest.importorskip("aiohttp")
    websocket = pytest.importorskip("websocket")
    from aiohttp import web

    got = []

    async def answer(request):
        socket = web.WebSocketResponse()
        await socket.prepare(request)
        async for message in socket:
            got.append(message.data)
        return socket

    async def run():
        app = web.Application()
        app.router.add_get("/v1/realtime", answer)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        url = f"127.0.0.1:{site._server.sockets[0].getsockname()[1]}/v1/realtime?model=m"
        async with aiohttp.ClientSession() as session, session.ws_connect("http://" + url) as socket:
            await socket.send_json({"text": TEXT})
            await socket.send_bytes(b"\x00\xff sound")

        def in_thread():
            socket = websocket.create_connection("ws://" + url)
            socket.send(json.dumps({"text": TEXT}))
            socket.send_binary(json.dumps({"text": TEXT}).encode())
            socket.ping("hi")
            socket.close()

        await asyncio.to_thread(in_thread)
        await runner.cleanup()

    sealedkeys.start()
    asyncio.run(run())
    safe = json.dumps({"text": SAFE})
    assert got == [safe, b"\x00\xff sound", safe, safe.encode()]


def test_it_says_when_it_cannot_see_a_library(tmp_path, monkeypatch, capsys):
    (tmp_path / "primp.py").write_text("x = 1")
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.delitem(sys.modules, "primp", raising=False)
    sealedkeys.start()
    importlib.import_module("primp")
    assert "can't look inside requests made with primp" in capsys.readouterr().err


def test_a_screen_that_the_program_made_anew(tmp_path):
    code = """
import contextlib, io, os, sys, sealedkeys
sealedkeys.start(quiet=True)
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", line_buffering=True)
print("key", os.environ["GITHUB_TOKEN"])
with contextlib.redirect_stdout(io.StringIO()) as kept:
    print(os.environ["GITHUB_TOKEN"])
print(kept.getvalue() == os.environ["GITHUB_TOKEN"] + "\\n")
sealedkeys.stop()
print(os.environ["GITHUB_TOKEN"])
"""
    out = run(code, tmp_path)
    assert out.stdout.split() == ["key", "[hidden:GITHUB_TOKEN]", "True", GITHUB], out.stderr


def test_the_client_inside_dspy(tmp_path, monkeypatch):
    folder = tmp_path / "lm15" / "transports"
    folder.mkdir(parents=True)
    (folder / "_sync.py").write_text("""
from dataclasses import dataclass

@dataclass(slots=True)
class Request:
    url: str
    headers: list
    body: bytes = b""

class StdlibTransport:
    def stream(self, request):
        return request
""")
    monkeypatch.syspath_prepend(str(tmp_path))
    sealedkeys.start()
    module = importlib.import_module("lm15.transports._sync")
    given = module.Request("https://api.openai.com/v1/responses", [("Authorization", f"Bearer {OPENAI}"), ("Content-Length", "99")], json.dumps(BODY).encode())
    sent = module.StdlibTransport().stream(given)
    assert json.loads(sent.body)["messages"][0]["content"] == SAFE
    assert sent.headers == [("Authorization", f"Bearer {OPENAI}")] and GITHUB in given.body.decode()
    sealedkeys.stop()
    assert module.StdlibTransport().stream(given) is given


def test_it_says_when_an_unknown_package_talks_to_a_model(monkeypatch, capsys):
    asked = []
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, *a, **kw: asked.append(host) or [])
    sealedkeys.start()
    for host in ("example.com", b"example.org", None, "api.anthropic.com"):
        socket.getaddrinfo(host, 443)
    with pytest.raises(httpx.ConnectError):
        httpx.post("https://api.openai.com/v1/responses", json=BODY)
    with pytest.raises(OSError):
        http.client.HTTPSConnection("api.mistral.ai").connect()
    assert len(asked) == 6
    said = capsys.readouterr().err
    assert "can't look inside what goes to api.anthropic.com" in said and said.count("can't look inside what goes") == 1


def test_a_marimo_notebook(monkeypatch):
    """Every message about what a cell shows goes through this one function. The real program was tried by hand."""
    name = "marimo._messaging.notification_utils"
    module = types.ModuleType(name)
    module.serialize_kernel_message = lambda message: json.dumps(message, separators=(",", ":")).encode()
    monkeypatch.setitem(sys.modules, name, module)
    picture = "data:image/png;base64," + "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJ" * 3
    message = {"op": "cell-op", "output": {"mimetype": "text/html", "data": f"<b>{GITHUB}</b>é"}, "console": [{"channel": "stdout", "data": [GITHUB, None, 1.5]}], "x": picture}
    harmless = {"op": "completed-run", "n": 1.0}
    sealedkeys.start()
    shown = json.loads(module.serialize_kernel_message(message))
    assert GITHUB not in str(shown) and str(shown).count("[hidden:GITHUB_TOKEN]") == 2
    assert shown["output"]["data"].endswith("</b>é") and shown["x"] == picture and shown["console"][0]["data"][1:] == [None, 1.5]
    assert module.serialize_kernel_message(harmless) == b'{"op":"completed-run","n":1.0}'
    sealedkeys.stop()
    assert json.loads(module.serialize_kernel_message(message)) == message
