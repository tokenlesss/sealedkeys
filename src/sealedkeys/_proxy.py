"""sealedkeys proxy: stands between a program in any language and the AI service, and takes the secrets out of what the program sends."""

from __future__ import annotations

import http.client
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
from base64 import b64encode
from fnmatch import fnmatchcase
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import unquote, urlsplit
from urllib.request import getproxies, proxy_bypass

from . import _usage
from ._guard import AI_HOSTS, Guard, Leak, _is_local

HELP = """sealedkeys proxy <command>   run a program in any language, such as node agent.js, and keep your keys from the AI service
sealedkeys proxy             the same for a program that you start yourself

--port 8787    where it listens, only on this computer
--to HOST      also pass requests on to this address, if sealedkeys doesn't know that AI service
--personal     also hide email addresses, phone numbers and card numbers
--quiet        don't print what was hidden

A program has to send its requests to this address instead of to the AI service. With a command after it,
sealedkeys sets OPENAI_BASE_URL, ANTHROPIC_BASE_URL and GOOGLE_GEMINI_BASE_URL, which the official packages read.
Otherwise put http://127.0.0.1:8787/ in front of the address in your program's settings:

  http://127.0.0.1:8787/api.openai.com/v1

In front of Claude Code or Gemini CLI:  sealedkeys proxy --quiet claude
In front of Codex, with an OpenAI key: leave sealedkeys proxy running in your project, and put this at the top of ~/.codex/config.toml

  openai_base_url = "http://127.0.0.1:8787/api.openai.com/v1\""""

SETTINGS = {
    "OPENAI_BASE_URL": "https://api.openai.com/v1",
    "ANTHROPIC_BASE_URL": "https://api.anthropic.com",
    "GOOGLE_GEMINI_BASE_URL": "https://generativelanguage.googleapis.com",
}
_ADDRESS = re.compile(r"/(?:(https?):/{1,2})?([^/?]+)(.*)", re.DOTALL)
# These are about one connection, so they aren't passed on.
_HOP = {
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
    "expect",
}


class Proxy(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = os.name != "nt"  # on Windows that would let two programs share a port

    def __init__(self, guard: Guard, port: int = 0, to: tuple[str, ...] = ()) -> None:
        super().__init__(("127.0.0.1", port), _Handler)
        self.guard, self.to, self.passed = guard, tuple(h.lower() for h in to), 0

    def handle_error(self, request: Any, client_address: Any) -> None:
        """The program hung up. Nothing to tell."""


class _Refused(Exception):
    def __init__(self, code: int, why: str) -> None:
        super().__init__(why)
        self.code = code


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: Proxy

    def log_message(self, *args: Any) -> None:
        """Requests aren't written down anywhere."""

    def _pass_on(self) -> None:
        try:
            connection, response = self._ask()
        except _Refused as e:
            self._refuse(e.code, str(e))
            return
        except Exception as e:  # noqa: BLE001, what wasn't checked must not go on
            self._refuse(502, f"couldn't pass this request on ({type(e).__name__})")
            return
        try:
            self._answer(response)
        finally:
            connection.close()

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _pass_on

    def _ask(self) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse]:
        body = self._body()
        if self._from_a_page():
            raise _Refused(403, "doesn't take requests from web pages")
        if self.headers.get("upgrade"):
            raise _Refused(426, "can't look inside a live connection (WebSocket), so it doesn't pass it on")  # with this number, Codex goes on without one
        match = _ADDRESS.fullmatch(self.path)
        if not match:
            raise _Refused(404, "needs the address of the AI service after its own, such as /api.openai.com/v1")
        scheme, place, rest = match.groups()
        there = urlsplit(f"//{place}")
        host = (there.hostname or "").lower().rstrip(".")
        if there.username is not None or not (_is_local(host) or host in self.server.to or any(fnmatchcase(host, pattern) for pattern in AI_HOSTS)):
            raise _Refused(403, f"doesn't know {host} as an AI service. If it is one, start the proxy with --to {host}")
        scheme = scheme or ("http" if _is_local(host) else "https")
        if scheme == "http" and not _is_local(host):
            raise _Refused(403, f"only talks to {host} over https")

        rest = rest if rest.startswith("/") else "/" + rest
        if host == "api.anthropic.com" and rest.startswith("/messages"):
            rest = "/v1" + rest  # Vercel's AI SDK expects /v1 in ANTHROPIC_BASE_URL, and Anthropic's own package adds it

        headers = [(name, value) for name, value in self.headers.items() if name.lower() not in _HOP]
        url = f"{scheme}://{place}{rest}"
        try:
            change = self.server.guard.outgoing(url, headers, body)
        except Leak as e:
            raise _Refused(403, str(e)) from None
        if change:
            url = change.url
            headers = [(name, change.headers.get(name, value)) for name, value in headers]
            body = body if change.body is None else change.body
        connection = _line(scheme, place, host)
        connection.putrequest(self.command, url[len(f"{scheme}://{place}") :], skip_accept_encoding=True)
        for name, value in headers:
            connection.putheader(name, value)
        if body is not None:
            connection.putheader("Content-Length", str(len(body)))
        connection.endheaders(body)
        self.server.passed += 1
        return connection, connection.getresponse()

    def _from_a_page(self) -> bool:
        origin = self.headers.get("origin")
        if origin is None:  # a page doesn't always say it, such as for a picture
            origin = "null" if self.headers.get("sec-fetch-site") == "cross-site" else ""
        page = urlsplit(origin)
        # A page can point its own name at this computer. Then only the name that was asked for shows it.
        asked = urlsplit("//" + self.headers.get("host", "localhost")).hostname or ""
        return origin == "null" or (page.scheme in ("http", "https") and not _is_local(page.hostname or "")) or not (_is_local(asked) or asked == "host.docker.internal")

    def _body(self) -> bytes | None:
        if "chunked" in self.headers.get("transfer-encoding", "").lower():
            pieces = []
            while size := int(self.rfile.readline(100).partition(b";")[0], 16):
                pieces.append(self.rfile.read(size))
                self.rfile.readline(3)
            while self.rfile.readline(65537).strip():
                pass
            return b"".join(pieces)
        size = self.headers.get("content-length")
        return None if size is None else self.rfile.read(int(size))

    def _answer(self, response: http.client.HTTPResponse) -> None:
        """Passed on piece by piece as it comes in, because many programs show an answer while it is written."""
        self.send_response_only(response.status, response.reason)
        for name, value in response.headers.items():
            if name.lower() not in _HOP:
                self.send_header(name, value)
        length = response.headers.get("content-length")
        empty = self.command == "HEAD" or response.status in (204, 304)
        chunked = length is None and not empty
        if length is not None:
            self.send_header("Content-Length", length)
        elif chunked:
            self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        sent = 0
        while not empty and (piece := response.read1(65536)):
            self.wfile.write(b"%x\r\n%b\r\n" % (len(piece), piece) if chunked else piece)
            self.wfile.flush()
            sent += len(piece)
        if not empty and length is not None and sent < int(length):
            self.close_connection = True  # the service broke off, and the program must not wait for the rest
        if chunked:
            self.wfile.write(b"0\r\n\r\n")

    def _refuse(self, code: int, why: str) -> None:
        self.server.guard.say(why)
        body = json.dumps({"error": {"type": "sealedkeys", "message": f"sealedkeys {why}"}}).encode()
        self.close_connection = True
        self.send_response_only(code)
        for name, value in (("Content-Type", "application/json"), ("Content-Length", str(len(body))), ("Connection", "close")):
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)


def _line(scheme: str, place: str, host: str) -> http.client.HTTPConnection:
    """To the service, through the proxy of a company or school if this computer has one."""
    via = "" if _is_local(host) or proxy_bypass(host) else getproxies().get(scheme) or ""
    if not via:
        return (http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection)(place, timeout=600)
    there = urlsplit(via if "://" in via else f"http://{via}")
    login = b64encode(f"{unquote(there.username)}:{unquote(there.password or '')}".encode()).decode() if there.username else ""
    connection = http.client.HTTPSConnection(there.hostname or "", there.port or 80, timeout=600)
    connection.set_tunnel(place, headers={"Proxy-Authorization": f"Basic {login}"} if login else None)
    return connection


def addresses(proxy: Proxy, env: dict[str, str]) -> dict[str, str]:
    """The settings that send a program's requests here. An address it already had is still where they go in the end."""
    front = f"http://127.0.0.1:{proxy.server_port}/"
    new = {}
    for name, usual in SETTINGS.items():
        address = env.get(name) or usual
        host = (urlsplit(address).hostname or "").lower()
        if host and not address.startswith(front):
            proxy.to += (host,)
            new[name] = front + address.removeprefix("https://")
    if any(env.get(name) or env.get(name.upper()) for name in ("http_proxy", "https_proxy", "all_proxy")):
        direct = env.get("no_proxy") or env.get("NO_PROXY") or ""
        if direct != "*" and "127.0.0.1" not in direct.split(","):  # the way to this computer doesn't go through the company's proxy
            new["no_proxy"] = new["NO_PROXY"] = f"{direct},127.0.0.1".lstrip(",")
    return new


def main(args: list[str]) -> int:
    guard = Guard()
    guard.fills = False
    port, to = None, []
    while args and args[0].startswith("-"):
        option, args = args[0], args[1:]
        if option == "--personal":
            guard.personal = True
        elif option == "--quiet":
            guard.quiet = True
        elif option in ("--port", "--to") and args:
            if option == "--to":
                to.append(args[0])
            elif args[0].isdigit():
                port = int(args[0])
            else:
                print("write the port as a number, such as --port 8787", file=sys.stderr)
                return 2
            args = args[1:]
        else:
            print(HELP)
            return 0 if option in ("-h", "--help") else 2
    guard.refresh()
    program = shutil.which(args[0]) if args else ""
    if program is None:
        print(f"sealedkeys  can't find the program {args[0]}", file=sys.stderr)
        return 127
    try:
        proxy = Proxy(guard, port if port is not None else 0 if args else 8787, tuple(to))
    except OSError as e:
        print(f"sealedkeys  can't listen on port {port or 8787}: {e.strerror}. Choose another one with --port", file=sys.stderr)
        return 1
    names = list(guard.secrets)
    guard.say(f"watching {len(names)} secret{'s' * (len(names) != 1)}: {', '.join(names)}" if names else "found no secrets in the environment or a .env file yet")
    _usage.count({"proxy": 1})
    if not args:
        print(
            f"Put this in front of the address of your AI service: http://127.0.0.1:{proxy.server_port}/\nFor example: http://127.0.0.1:{proxy.server_port}/api.openai.com/v1\nStop with Ctrl+C.",
            flush=True,
        )
        try:
            proxy.serve_forever()
        except KeyboardInterrupt:
            return 0
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    env = {**os.environ, **addresses(proxy, dict(os.environ))}
    child = subprocess.Popen([program, *args[1:]], env=env)
    signal.signal(signal.SIGINT, lambda *_: None)  # Ctrl+C reaches the program too, and it may need a moment to finish
    signal.signal(signal.SIGTERM, lambda *_: child.terminate())
    code = child.wait()
    if not proxy.passed:
        print(
            f"sealedkeys  no request came through here, so nothing that {args[0]} sent was checked. It may not read OPENAI_BASE_URL and the like: sealedkeys proxy -h",
            file=sys.stderr,
        )
    return code if code >= 0 else 128 - code
