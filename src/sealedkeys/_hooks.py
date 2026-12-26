"""Puts the guard in the way of every request, log line and print. Works for libraries imported before or after start()."""

from __future__ import annotations

import atexit
import builtins
import contextlib
import copy
import dataclasses
import functools
import http.client
import importlib.abc
import importlib.util
import inspect
import io
import json
import logging
import os
import pickle
import re
import socket
import subprocess
import sys
from collections.abc import Callable
from typing import Any
from urllib.parse import urlencode, urljoin, urlsplit

import sealedkeys

from ._guard import MARK, Guard, is_ai_call, is_trace
from ._mail import clean as clean_mail
from ._stores import STORES, learning

BIGGEST = 32_000_000  # bytes of an upload that are read into memory to be checked

_CRLF = re.compile(r"\r\n|\n|\r")

_guard: Guard | None = None
_screen = True
_undo: list[Callable[[], None]] = []


def replace(owner: Any, name: str, make: Callable[[Any], Any]) -> None:
    """Put make(original) in the place of a function, until stop()."""
    had = name in vars(owner)
    original = getattr(owner, name)
    setattr(owner, name, functools.wraps(original)(make(original)))
    _undo.append(lambda: setattr(owner, name, original) if had else delattr(owner, name))


def _bytes(body: Any) -> bytes | None:
    if isinstance(body, str):
        return body.encode()
    return bytes(body) if isinstance(body, (bytes, bytearray, memoryview)) else None


def _read(body: Any, url: str) -> Any:
    """An upload from a file, read into memory if it isn't too big, and if where it goes matters."""
    if isinstance(body, (str, bytes, bytearray, memoryview)) or not hasattr(body, "read"):
        return body
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if not is_ai_call(host, parts.path, "") and not is_trace(host, parts.path):
        return body
    size = getattr(body, "len", None)  # what requests_toolbelt offers
    try:
        if size is None:
            here = body.tell()
            size = body.seek(0, 2) - here
            body.seek(here)
        return body.read() if size <= BIGGEST else body
    except (OSError, AttributeError, TypeError, ValueError):
        return body


def _unseen(body: Any, host: str) -> None:
    if body is not None and _guard is not None and (is_ai_call(host, "", "") or is_trace(host, "")):
        _guard.say(f"can't look inside an upload to {host}, so it went as it was")


# httpx and httpx2, which the Anthropic, OpenAI, Google, Mistral, Groq and Ollama packages use


def _patch_httpx(client_module: Any) -> None:
    package = importlib.import_module(client_module.__name__.partition(".")[0])

    def clean(request: Any) -> Any:
        if _guard is None:
            return request
        body = getattr(request, "_content", None)
        if body is None and isinstance(request.stream, package.SyncByteStream):
            size = request.headers.get("content-length", "")
            if size.isdigit() and int(size) <= BIGGEST:
                body = request.read()
        if body is None:
            _unseen(request.stream, request.url.host)
        change = _guard.outgoing(str(request.url), list(request.headers.multi_items()), body)
        if change is None:
            return request
        # The original stays as it was, so a redirect starts again from the placeholder, and response.request never holds a filled-in key.
        headers = package.Headers(request.headers)
        for name, value in change.headers.items():
            headers[name] = value
        extra: dict[str, Any] = {"stream": request.stream}
        if change.body is not None:
            headers.pop("transfer-encoding", None)
            headers["content-length"] = str(len(change.body))
            extra = {"content": change.body}
        return package.Request(request.method, change.url, headers=headers, extensions=request.extensions, **extra)

    def sync(original: Any) -> Any:
        def _send_single_request(self: Any, request: Any) -> Any:
            response = original(self, clean(request))
            response.request = request
            return response

        return _send_single_request

    def asynchronous(original: Any) -> Any:
        async def _send_single_request(self: Any, request: Any) -> Any:
            response = await original(self, clean(request))
            response.request = request
            return response

        return _send_single_request

    replace(client_module.Client, "_send_single_request", sync)
    replace(client_module.AsyncClient, "_send_single_request", asynchronous)


def _plain(guard: Guard, url: str, headers: Any, body: Any) -> tuple[str, Any, Any]:
    """The shared part for libraries that take a URL, a dictionary of headers and a body."""
    body = _read(body, url)
    content = _bytes(body)
    if content is None:
        _unseen(body, url.split("/")[2])
    change = guard.outgoing(url, [(str(k), v if isinstance(v, str) else v.decode("latin-1")) for k, v in (headers or {}).items() if isinstance(v, (str, bytes))], content)
    if change is None:
        return url, headers, body
    headers = headers.copy() if headers else {}
    for name, value in change.headers.items():
        headers[name] = value
    if change.body is not None:
        body = change.body
        for name in [k for k in headers if str(k).lower() == "content-length"]:
            headers[name] = str(len(body))
    return change.url, headers, body


def _path(url: str) -> str:
    return "/" + url.split("/", 3)[3]


# urllib3, which requests and boto3 use, and its other version, which niquests uses


def _patch_urllib3(module: Any) -> None:
    def clean(pool: Any, url: str, body: Any, headers: Any) -> tuple[str, Any, Any]:
        if _guard is None:
            return url, body, headers
        whole = "://" in url.split("?")[0]
        full = url if whole else f"{pool.scheme}://{pool.host}{'' if url.startswith('/') else '/'}{url}"
        full, headers, body = _plain(_guard, full, pool.headers if headers is None else headers, body)
        return full if whole else _path(full), body, headers

    def make(original: Any) -> Any:
        def urlopen(self: Any, method: str, url: str, body: Any = None, headers: Any = None, *args: Any, **kw: Any) -> Any:
            return original(self, method, *clean(self, url, body, headers), *args, **kw)

        return urlopen

    def make_async(original: Any) -> Any:
        async def urlopen(self: Any, method: str, url: str, body: Any = None, headers: Any = None, *args: Any, **kw: Any) -> Any:
            return await original(self, method, *clean(self, url, body, headers), *args, **kw)

        return urlopen

    if hasattr(module, "AsyncHTTPConnectionPool"):
        replace(module.AsyncHTTPConnectionPool, "urlopen", make_async)
    else:
        replace(module.HTTPConnectionPool, "urlopen", make)


# lm15, which DSPy has inside it and which talks to the network by itself


def _patch_lm15(module: Any) -> None:
    def make(original: Any) -> Any:
        def stream(self: Any, request: Any) -> Any:
            if _guard is not None:
                change = _guard.outgoing(request.url, request.headers, request.body)
                if change is not None:
                    headers = [(name, change.headers.get(name, value)) for name, value in request.headers if change.body is None or name.lower() != "content-length"]
                    request = dataclasses.replace(request, url=change.url, headers=headers, body=request.body if change.body is None else change.body)
            return original(self, request)

        return stream

    for name in ("StdlibTransport", "StdlibAsyncTransport"):
        if hasattr(module, name):
            replace(getattr(module, name), "stream", make)


# curl_cffi, which looks like a browser to websites


def _patch_curl_cffi(module: Any) -> None:
    from curl_cffi.requests.headers import Headers
    from curl_cffi.requests.utils import update_url_params

    def clean(guard: Guard, kw: dict[str, Any]) -> None:
        url = functools.reduce(update_url_params, filter(None, kw.get("params_list") or ()), kw["url"])
        url = urljoin(kw.get("base_url") or "", url)
        url = url if "://" in url.split("?")[0] else f"http://{url}"
        headers = Headers()
        for some in filter(None, kw.get("headers_list") or ()):
            headers.update(some)
        body, kind = kw.get("data") if kw.get("content") is None else kw["content"], None
        if kw.get("json") is not None:
            body, kind = json.dumps(kw["json"]), "application/json"
        elif isinstance(body, dict | list | tuple):
            body, kind = urlencode(body), "application/x-www-form-urlencoded"
        new_url, new_headers, new_body = _plain(guard, url, headers, body)
        if new_url != url:
            kw.update(url=new_url, base_url=None, params_list=[None, None])
        if new_body is not body:
            if kind and "content-type" not in new_headers:
                new_headers["Content-Type"] = kind
            kw.update(json=None, content=None, data=new_body)
        if new_headers is not headers:
            kw["headers_list"] = [new_headers, None]
            if any(MARK.search(value or "") for name, value in headers.items() if name.lower() != "authorization"):
                kw["allow_redirects"] = False  # curl would take such a key along to another website

    def make(original: Any) -> Any:
        def set_curl_options(*args: Any, **kw: Any) -> Any:
            if _guard is not None:
                clean(_guard, kw)
            return original(*args, **kw)

        return set_curl_options

    replace(module, "set_curl_options", make)


# tornado, which Jupyter and some web apps use


def _patch_tornado(module: Any) -> None:
    def clean(guard: Guard, request: Any) -> Any:
        if request.body_producer is not None:
            _unseen(request.body_producer, urlsplit(request.url).hostname or "")
        filled = getattr(request, "_sealedkeys_filled", {})  # a redirect uses the same request again, maybe for another website
        before = {name: filled.get(value, value) for name, value in request.headers.items()}
        url, headers, body = _plain(guard, request.url, before, request.body)
        if url == request.url and headers is before and body is request.body and not filled:
            return request
        new = copy.copy(request)
        new.url, new.headers, new.body = url, headers, body
        new._sealedkeys_filled = {value: before[name] for name, value in headers.items() if before.get(name, value) != value}
        return new

    def make(original: Any) -> Any:
        def fetch(self: Any, request: Any, raise_error: bool = True, **kw: Any) -> Any:
            if _guard is None:
                return original(self, request, raise_error, **kw)
            first = request if isinstance(request, module.HTTPRequest) else module.HTTPRequest(url=request, **kw)
            future = original(self, clean(_guard, first), raise_error, **({} if first is not request else kw))

            def give_back(done: Any) -> None:  # response.request never holds a filled-in key
                if not done.cancelled():
                    response = done.result() if done.exception() is None else getattr(done.exception(), "response", None)
                    if response is not None and getattr(response.request, "_sealedkeys_filled", None):
                        response.request = first

            future.add_done_callback(give_back)
            return future

        return fetch

    replace(module.AsyncHTTPClient, "fetch", make)


# botocore, which signs requests to Amazon: what goes to a model there has to be clean before that


def _patch_botocore(module: Any) -> None:
    def make(original: Any) -> Any:
        def add_auth(self: Any, request: Any) -> Any:
            guard, body = _guard, _bytes(getattr(request, "data", None))
            if guard is None or not body:
                return original(self, request)
            parts = urlsplit(request.url)
            host = (parts.hostname or "").lower()
            if not is_ai_call(host, parts.path, body.decode("utf-8", "replace")) and not is_trace(host, parts.path):
                return original(self, request)
            headers = [(k, v if isinstance(v, str) else v.decode("latin-1")) for k, v in request.headers.items() if isinstance(v, (str, bytes)) and k.lower() != "authorization"]
            change = guard.outgoing(request.url, headers, body)
            if change is None:
                return original(self, request)
            request.url = change.url
            changed = dict(change.headers)
            if change.body is not None:
                request.data = change.body
                changed |= {k: str(len(change.body)) for k, _ in headers if k.lower() == "content-length"}
            for name, value in changed.items():
                del request.headers[name]
                request.headers[name] = value
            result = original(self, request)
            guard.signed(str(request.headers.get("Authorization", "")), change.body or body)
            return result

        return add_auth

    for name in ("SigV4Auth", "CrtSigV4Auth", "CrtSigV4AsymAuth"):
        if name in vars(module) and vars(module)[name].__module__ == module.__name__:
            replace(vars(module)[name], "add_auth", make)


# http.client, which urllib uses


def _patch_http_client(module: Any) -> None:
    def make(original: Any) -> Any:
        def request(self: Any, method: str, url: str, body: Any = None, headers: Any = None, **kw: Any) -> Any:
            if _guard is None:
                return original(self, method, url, body, headers or {}, **kw)
            whole = "://" in url.split("?")[0]
            scheme = "https" if isinstance(self, getattr(module, "HTTPSConnection", ())) else "http"
            host = getattr(self, "_tunnel_host", None) or self.host
            full = url if whole else f"{scheme}://{host}{'' if url.startswith('/') else '/'}{url}"
            full, headers, body = _plain(_guard, full, headers, body)
            return original(self, method, full if whole else _path(full), body, headers or {}, **kw)

        return request

    def early(original: Any) -> Any:
        def connect(self: Any) -> Any:
            if _guard is not None and getattr(self, "_HTTPConnection__state", "") == "Idle":  # a program that connects first, and then makes requests
                _guard.hosts.add(str(self.host).lower())
            return original(self)

        return connect

    replace(module.HTTPConnection, "request", make)
    replace(module.HTTPConnection, "connect", early)


# aiohttp


def _patch_aiohttp(module: Any) -> None:
    from aiohttp import payload
    from multidict import CIMultiDict
    from yarl import URL

    def make(original: Any) -> Any:
        def __init__(self: Any, method: str, url: Any, *, params: Any = None, headers: Any = None, data: Any = None, **kw: Any) -> None:
            if _guard is not None:
                if params:
                    url, params = url.extend_query(params), None
                body = data
                if isinstance(data, payload.BytesPayload):
                    body = data._value
                elif isinstance(data, dict) and all(isinstance(v, str) for v in data.values()):
                    data = body = str(URL.build(query=data).raw_query_string)
                    headers = CIMultiDict(headers or {})
                    headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
                new_url, new_headers, new_body = _plain(_guard, str(url), CIMultiDict(headers or {}), body)
                if new_url != str(url):
                    url = URL(new_url, encoded=True)
                headers = new_headers
                if new_body is not body:
                    if isinstance(data, payload.Payload) and data.content_type:
                        headers.setdefault("Content-Type", data.content_type)
                    data = new_body
            original(self, method, url, params=params, headers=headers, data=data, **kw)

        return __init__

    replace(module.ClientRequest, "__init__", make)


# Live connections, which voice sessions with OpenAI and Google use: websockets, aiohttp and websocket-client


def _connects(url: str) -> None:
    if _guard is not None:
        _guard.hosts.add((urlsplit(url).hostname or "").lower())


def _message(url: str, message: Any) -> Any:
    content = _bytes(message)
    if _guard is None or content is None or "://" not in url:
        return message
    change = _guard.outgoing(re.sub("^ws", "http", url.partition("?")[0]), [], content)
    if change is None or change.body is None:
        return message
    return change.body.decode() if isinstance(message, str) else change.body


def _patch_aiohttp_live(module: Any) -> None:
    def make(original: Any) -> Any:
        async def send(self: Any, message: Any, *args: Any, **kw: Any) -> Any:
            return await original(self, _message(str(self._response.url), message), *args, **kw)

        return send

    for name in ("send_str", "send_bytes"):
        replace(module.ClientWebSocketResponse, name, make)


def _patch_websocket_client(module: Any) -> None:
    def remember(original: Any) -> Any:
        def connect(self: Any, url: str, *args: Any, **kw: Any) -> Any:
            self._sealedkeys_url = url
            _connects(url)
            return original(self, url, *args, **kw)

        return connect

    def make(original: Any) -> Any:
        def send(self: Any, payload: Any, opcode: int = 1) -> Any:
            return original(self, _message(getattr(self, "_sealedkeys_url", ""), payload) if opcode in (1, 2) else payload, opcode)

        return send

    replace(module.WebSocket, "connect", remember)
    replace(module.WebSocket, "send", make)


def _patch_websockets(module: Any) -> None:
    def clean(self: Any, message: Any) -> Any:
        uri = self.protocol.uri
        return _message(f"{'https' if uri.secure else 'http'}://{uri.host}{uri.path}", message)

    def sync(original: Any) -> Any:
        def send(self: Any, message: Any, *args: Any, **kw: Any) -> Any:
            return original(self, clean(self, message), *args, **kw)

        return send

    def asynchronous(original: Any) -> Any:
        async def send(self: Any, message: Any, *args: Any, **kw: Any) -> Any:
            return await original(self, clean(self, message), *args, **kw)

        return send

    def remember(original: Any) -> Any:
        def parse_uri(uri: str) -> Any:
            _connects(uri)
            return original(uri)

        return parse_uri

    replace(module.ClientConnection, "send", asynchronous if "asyncio" in module.__name__ else sync)
    if hasattr(module, "parse_uri"):
        replace(module, "parse_uri", remember)


# gRPC, which OpenTelemetry, Google's Vertex AI and xAI use


def _patch_grpc(module: Any) -> None:
    def remember(original: Any) -> Any:
        def __init__(self: Any, target: Any, *args: Any, **kw: Any) -> None:
            self._sealedkeys_target = target
            original(self, target, *args, **kw)

        return __init__

    def make(original: Any) -> Any:
        def call(self: Any, method: Any, request_serializer: Any = None, *args: Any, **kw: Any) -> Any:
            target, path = (x.decode() if isinstance(x, bytes) else str(x) for x in (getattr(self, "_sealedkeys_target", ""), method))
            host = re.sub(r":\d+$", "", target.rpartition("/")[2]).lower()

            def serialize(message: Any) -> Any:
                data = request_serializer(message) if request_serializer else message
                if _guard is None or not isinstance(data, bytes) or not (is_ai_call(host, path, "") or is_trace(host, path)):
                    return data
                change = _guard.outgoing(f"https://{host}{path}", [("content-type", "application/grpc+protobuf")], data)
                return data if change is None or change.body is None else change.body

            return original(self, method, serialize, *args, **kw)

        return call

    replace(module.Channel, "__init__", remember)
    for name in ("unary_unary", "unary_stream", "stream_unary", "stream_stream"):
        replace(module.Channel, name, make)


def _patch_mail(module: Any) -> None:
    def make(original: Any) -> Any:
        def data(self: Any, msg: Any) -> Any:
            if _guard is not None:
                whole = msg if isinstance(msg, bytes) else _CRLF.sub("\r\n", msg).encode("ascii")  # as smtplib does it
                msg = clean_mail(_guard, whole, getattr(self, "_host", "") or "a mail server")
            return original(self, msg)

        return data

    replace(module.SMTP, "data", make)


def _patch_async_mail(module: Any) -> None:
    def make(original: Any) -> Any:
        async def execute_data_command(self: Any, message: bytes, *args: Any, **kw: Any) -> Any:
            if _guard is not None:
                message = clean_mail(_guard, message, "a mail server")
            return await original(self, message, *args, **kw)

        return execute_data_command

    replace(module.SMTPProtocol, "execute_data_command", make)


def _patch_claude_sdk(module: Any) -> None:
    from . import _claude_sdk  # only for the programs that use it

    (_claude_sdk.patch_query if module.__name__.endswith(".query") else _claude_sdk.patch_transport)(module)


# Processes that the program starts


class _Luggage:
    """Goes with a new process that begins empty, as all do on macOS and Windows. Unpacking it starts sealedkeys there, before the process unpacks its work."""

    def __reduce__(self) -> Any:
        return _arrive, (_guard, _screen)


def _arrive(guard: Guard | None, screen: bool) -> None:
    if guard is not None:
        sealedkeys._kept = guard
        install(guard, screen)


def _patch_multiprocessing(module: Any) -> None:
    def make(original: Any) -> Any:
        def start(self: Any) -> Any:
            self._config["sealedkeys"] = _Luggage()  # comes before the work, and joblib sends it along too
            return original(self)

        return start

    replace(module.BaseProcess, "start", make)


def _patch_interpreters(module: Any) -> None:
    """Python 3.14 can have more than one interpreter in a process, each with modules of its own."""

    def make(original: Any) -> Any:
        def create() -> Any:
            new = original()
            if _guard is not None:
                folder = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
                code = f"import pickle, sys\nif {folder!r} not in sys.path: sys.path.append({folder!r})\npickle.loads({pickle.dumps(_Luggage())!r})"
                try:
                    new.exec(f"exec({code!r}, {{}})")
                except BaseException:
                    new.close()
                    raise
            return new

        return create

    replace(module, "create", make)


def _patch_ray(module: Any) -> None:
    """Ray starts its workers from a program of its own, and runs one function in each before any work comes in."""
    if _guard is not None and module.global_worker.mode == module.SCRIPT_MODE:
        _guard.say("can't guard Ray's workers, because Ray started first. Call sealedkeys.start() before ray.init()")

    def make(original: Any) -> Any:
        def connect(*args: Any, **kw: Any) -> Any:
            call = inspect.signature(original).bind(*args, **kw)
            if _guard is not None and call.arguments.get("mode") == module.SCRIPT_MODE:
                config = call.arguments.get("job_config") or importlib.import_module("ray.job_config").JobConfig()
                env = dict(config.runtime_env or {})
                if "__RAY_WORKER_PROCESS_SETUP_HOOK_ENV_VAR" in (env.get("env_vars") or {}):  # set by `ray job submit`
                    _guard.say("can't guard Ray's workers, because the job already has a worker_process_setup_hook. Call sealedkeys.start() in that function")
                else:
                    env["worker_process_setup_hook"] = _for_ray(_guard, env.get("worker_process_setup_hook"))
                    config.set_runtime_env(env)
                    call.arguments["job_config"] = config
                    if "hide" in _guard.features:
                        _guard.say("Ray's workers don't know what you named with hide(). Call it in the task too")
            return original(*call.args, **call.kwargs)

        return connect

    replace(module, "connect", make)


def _for_ray(guard: Guard, then: Any) -> Any:
    # Ray keeps this function in its cluster, so it holds no secrets. The worker looks for them itself, as start() does.
    options = (guard.personal, guard.quiet, _screen, dict(guard.allowed))

    def start_sealedkeys() -> None:
        import importlib

        importlib.import_module("sealedkeys._hooks").join(*options)
        if isinstance(then, str):
            module, _, name = then.rpartition(".")
            getattr(importlib.import_module(module), name)()
        elif then is not None:
            then()

    return start_sealedkeys


def join(personal: bool, quiet: bool, screen: bool, allowed: dict[str, tuple[str, ...]]) -> None:
    guard = sealedkeys._kept
    guard.personal, guard.quiet = personal, quiet
    guard.allowed.update(allowed)
    guard.moved()
    guard.refresh()
    install(guard, screen)


_held: list[Guard] = []


def _before_fork() -> None:
    """A copy of this process has only the thread that made it. A lock that another thread holds would stay shut there for ever."""
    if _guard is not None:
        _guard.lock.acquire()
        _held.append(_guard)


def _after_fork() -> None:
    if _held:
        _held.pop().lock.release()


def _in_the_copy() -> None:
    if _held:
        _held.pop().moved()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(before=_before_fork, after_in_parent=_after_fork, after_in_child=_in_the_copy)


def _cannot_see(module: Any) -> None:
    if _guard is not None:
        _guard.say(f"can't look inside requests made with {module.__name__}, so keys in them stay as they are")


def _watch_lookups() -> None:
    """Before a program connects to a website it looks up its address. If that is an AI service, and none of the libraries above asked for it, say so."""

    def make(original: Any) -> Any:
        def getaddrinfo(host: Any, *args: Any, **kw: Any) -> Any:
            name = host.lower().rstrip(".") if isinstance(host, str) else ""
            if _guard is not None and name and name not in _guard.hosts and is_ai_call(name, "", ""):
                _guard.say(f"can't look inside what goes to {name}, because it doesn't know the package that sends it. Keys in it stay as they are")
            return original(host, *args, **kw)

        return getaddrinfo

    replace(socket, "getaddrinfo", make)


PATCHES: dict[str, Callable[[Any], None]] = {
    "smtplib": _patch_mail,
    "aiosmtplib.protocol": _patch_async_mail,
    "multiprocessing.process": _patch_multiprocessing,
    "concurrent.interpreters": _patch_interpreters,
    "ray._private.worker": _patch_ray,
    "billiard.process": _patch_multiprocessing,  # Celery's own copy of it
    "multiprocess.process": _patch_multiprocessing,  # another copy, which Hugging Face's datasets uses
    "httpx._client": _patch_httpx,
    "httpx2._client": _patch_httpx,
    "urllib3.connectionpool": _patch_urllib3,
    "urllib3._async.connectionpool": _patch_urllib3,
    "urllib3_future.connectionpool": _patch_urllib3,
    "urllib3_future._async.connectionpool": _patch_urllib3,
    "curl_cffi.requests.session": _patch_curl_cffi,
    **{f"{package}.transports.{kind}": _patch_lm15 for package in ("lm15", "dspy._vendor.lm15") for kind in ("_sync", "_async")},
    "tornado.httpclient": _patch_tornado,
    "botocore.auth": _patch_botocore,
    "botocore.crt.auth": _patch_botocore,
    "aiohttp.client_reqrep": _patch_aiohttp,
    "aiohttp.client_ws": _patch_aiohttp_live,
    "websocket._core": _patch_websocket_client,
    "grpc._channel": _patch_grpc,
    "grpc.aio._channel": _patch_grpc,
    "websockets.asyncio.client": _patch_websockets,
    "websockets.sync.client": _patch_websockets,
    "claude_agent_sdk._internal.query": _patch_claude_sdk,
    "claude_agent_sdk._internal.transport.subprocess_cli": _patch_claude_sdk,
}


class _Watcher(importlib.abc.MetaPathFinder):
    """Patches a library at the moment the program imports it, so nothing is imported that the program doesn't use."""

    def __init__(self) -> None:
        self.busy: set[str] = set()

    def find_spec(self, name: str, path: Any = None, target: Any = None) -> Any:
        if name not in PATCHES or name in self.busy:
            return None
        self.busy.add(name)
        try:
            spec = importlib.util.find_spec(name)
        finally:
            self.busy.discard(name)
        if spec is None or spec.loader is None:
            return None
        run = spec.loader.exec_module

        def exec_module(module: Any) -> None:
            run(module)
            if _guard is not None:
                PATCHES[name](module)

        spec.loader.exec_module = exec_module  # type: ignore[method-assign]
        return spec


# Files. An agent that writes a file again only knows the placeholders, so the keys in it are put back.


class _Same:
    """In the place of a function of Python itself. A class that holds it doesn't bind it, and it is found in sets such as os.supports_dir_fd."""

    def __init__(self, original: Any, before: Callable[..., None]) -> None:
        functools.update_wrapper(self, original)
        self._original = original
        self._before = before

    def __call__(self, *args: Any, **kw: Any) -> Any:
        if _guard is not None and _guard.secrets:
            with contextlib.suppress(Exception):  # never in the way of the program
                self._before(_guard, *args, **kw)
        return self._original(*args, **kw)

    def __eq__(self, other: object) -> bool:
        return other is self or other is self._original

    def __hash__(self) -> int:
        return hash(self._original)

    def __reduce__(self) -> Any:  # in another process it is the real one
        return functools.partial, (self._original,)


def _opens(guard: Guard, file: Any, mode: str = "r", *_: Any, **__: Any) -> None:
    if isinstance(file, int) or "a" in mode or "x" in mode:  # what is added at the end takes nothing away
        return
    if "w" in mode or "+" in mode:
        if sys._getframe(2).f_code.co_filename == logging.__file__:  # a log, in which sealedkeys itself puts placeholders
            return
        guard.files.remember(guard, os.path.abspath(os.fsdecode(file)))
    elif guard.files.held:
        guard.files.mend(guard, os.path.abspath(os.fsdecode(file)))


def _moves(guard: Guard, source: Any, to: Any, **_: Any) -> None:
    for path in (source, to):
        guard.files.remember(guard, os.path.abspath(os.fsdecode(path)))


def _patch_files() -> None:
    for owner, name, before in ((builtins, "open", _opens), (io, "open", _opens), (os, "rename", _moves), (os, "replace", _moves)):
        original = getattr(owner, name)
        setattr(owner, name, _Same(original, before))
        _undo.append(functools.partial(setattr, owner, name, original))

    def make(original: Any) -> Any:
        def __init__(self: Any, args: Any, *rest: Any, **kw: Any) -> None:
            if _guard is not None and _guard.secrets:
                with contextlib.suppress(Exception):
                    _runs(_guard, args, kw.get("cwd") or (rest[8] if len(rest) > 8 else None) or os.getcwd())
            original(self, args, *rest, **kw)

        return __init__

    replace(subprocess.Popen, "__init__", make)


def _patch_ipython(module: Any) -> None:
    """In a notebook, open() is IPython's own, and that holds the one of Python."""
    if not isinstance(original := getattr(module, "io_open", None), _Same | None):
        module.io_open = _Same(original, _opens)
        _undo.append(lambda: setattr(module, "io_open", original))


def _runs(guard: Guard, args: Any, folder: Any) -> None:
    text = " ".join(map(os.fsdecode, args)) if isinstance(args, list | tuple) else os.fsdecode(args)
    guard.files.in_command(guard, text, os.path.abspath(os.fsdecode(folder)))
    for name in dict.fromkeys(MARK.findall(text)):
        if name in guard.secrets and name in os.environ:
            guard.say(f'a command has [hidden:{name}] in it, which only works in web requests. In a command, "${name}" works')


def _last() -> None:
    if _guard is not None:
        _guard.files.mend_all(_guard)


# Logs and the screen


def _patch_output(screen: bool) -> None:
    def make_format(original: Any) -> Any:
        def format(self: Any, record: Any) -> Any:
            text = original(self, record)
            return _guard.scrub_output(text, private=True) if _guard is not None and isinstance(text, str) else text

        return format

    replace(logging.Handler, "format", make_format)

    def make_write(original: Any) -> Any:
        def write(text: Any) -> Any:
            if _guard is None or not isinstance(text, str):
                return original(text)
            original(_guard.scrub_output(text, private=False))  # the person at the screen may see their own details
            return len(text)

        return write

    streams = [stream for stream in (sys.stdout, sys.stderr) if stream is not None]

    def make_print(original: Any) -> Any:
        def print(*args: Any, **kw: Any) -> None:
            stream = kw.get("file") or sys.stdout
            if _guard is not None and stream in (sys.stdout, sys.stderr) and all(stream is not known for known in streams):
                streams.append(stream)  # the program made a new one, for example to write UTF-8 on Windows
                with contextlib.suppress(OSError, ValueError, AttributeError):  # not the screen, or it can't be changed
                    if stream.fileno() in (1, 2):
                        replace(stream, "write", make_write)
            original(*args, **kw)

        return print

    if screen:
        for stream in streams:
            replace(stream, "write", make_write)
        replace(builtins, "print", make_print)


_SHOWN = ("stream", "display_data", "update_display_data", "execute_result", "error", "execute_reply")


def _shown(value: Any) -> Any:
    if isinstance(value, str):
        return _guard.scrub_output(value, private=False) if _guard is not None else value
    if isinstance(value, dict):
        return {key: inside if str(key).startswith("image/") and key != "image/svg+xml" else _shown(inside) for key, inside in value.items()}
    return [_shown(inside) for inside in value] if isinstance(value, list | tuple) else value


def _patch_jupyter(module: Any) -> None:
    """What a cell shows is also saved in the notebook's file, and people share those."""

    def make(original: Any) -> Any:
        def send(self: Any, stream: Any, msg_or_type: Any, content: Any = None, *args: Any, **kw: Any) -> Any:
            if _guard is not None and _screen:
                if isinstance(msg_or_type, str):
                    content = _shown(content) if msg_or_type in _SHOWN else content
                elif isinstance(msg_or_type, dict) and (msg_or_type.get("header") or msg_or_type).get("msg_type") in _SHOWN:
                    msg_or_type = {**msg_or_type, "content": _shown(msg_or_type["content"])}
            return original(self, stream, msg_or_type, content, *args, **kw)

        return send

    replace(module.Session, "send", make)


def _patch_marimo(module: Any) -> None:
    """The same for marimo, where everything that a cell shows leaves through this one function."""

    def make(original: Any) -> Any:
        def serialize(message: Any) -> Any:
            data = original(message)
            if _guard is None or not _screen:
                return data
            content = json.loads(data)
            shown = _shown(content)
            return data if shown == content else json.dumps(shown, ensure_ascii=False).encode()

        return serialize

    replace(module, "serialize_kernel_message", make)


PATCHES["jupyter_client.session"] = _patch_jupyter
PATCHES["marimo._messaging.notification_utils"] = _patch_marimo
PATCHES.update(dict.fromkeys(("primp", "pycurl", "rnet", "wreq", "pyreqwest"), _cannot_see))


def _patch_store(module: Any) -> None:
    for place, learn in STORES[module.__name__]:
        owner, _, name = place.rpartition(".")
        owner = getattr(module, owner, None) if owner else module
        if hasattr(owner, name):
            replace(owner, name, functools.partial(learning, learn=learn, current=current))


PATCHES.update(dict.fromkeys(STORES, _patch_store))
PATCHES["IPython.core.interactiveshell"] = _patch_ipython


def install(guard: Guard, screen: bool) -> None:
    global _guard, _screen
    uninstall()
    _guard, _screen = guard, screen
    _patch_http_client(http.client)
    _watch_lookups()
    _patch_files()
    atexit.register(_last)
    _undo.append(lambda: atexit.unregister(_last))
    for name, patch in PATCHES.items():
        if name in sys.modules:
            patch(sys.modules[name])
    watcher = _Watcher()
    sys.meta_path.insert(0, watcher)
    _undo.append(lambda: sys.meta_path.remove(watcher))
    _patch_output(screen)


def uninstall() -> None:
    global _guard
    _last()
    _guard = None
    while _undo:
        _undo.pop()()


def current() -> Guard | None:
    return _guard
