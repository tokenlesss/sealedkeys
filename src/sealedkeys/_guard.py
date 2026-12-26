"""Decides what may leave: which secrets to hide in a request, and which to fill in."""

from __future__ import annotations

import base64
import binascii
import copy
import gzip
import hashlib
import json
import os
import re
import sys
import threading
import time
import zlib
from collections import Counter
from collections.abc import Callable, Container, Iterator
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, NamedTuple
from urllib.parse import quote, urlsplit

from . import _files, _find, _secrets, _usage
from ._index import Index
from ._secrets import Secret

MARK = re.compile(r"(?:\[|%5B)hidden(?::|%3A)(\w+)(?:\]|%5D)", re.IGNORECASE)
AI_HOSTS = [
    "api.openai.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "aiplatform.googleapis.com",
    "*-aiplatform.googleapis.com",
    "api.mistral.ai",
    "api.groq.com",
    "openrouter.ai",
    "api.x.ai",
    "api.deepseek.com",
    "api.cohere.com",
    "api.cohere.ai",
    "api.together.xyz",
    "api.together.ai",
    "api.fireworks.ai",
    "api.perplexity.ai",
    "api.cerebras.ai",
    "router.huggingface.co",
    "api.replicate.com",
    "api.moonshot.ai",
    "*.openai.azure.com",
    "*.services.ai.azure.com",
    "*.cognitiveservices.azure.com",
    "bedrock-runtime*.amazonaws.com",
    "bedrock-runtime*.amazonaws.com.cn",
    "bedrock-agent*.amazonaws.com",
    "bedrock-mantle.*.api.aws",
    "aws-external-anthropic.*.api.aws",
    "runtime.sagemaker.*.amazonaws.com",
    "ai-gateway.vercel.sh",
    "gateway.ai.cloudflare.com",
    "models.github.ai",
    "models.inference.ai.azure.com",
    "api.githubcopilot.com",
    "integrate.api.nvidia.com",
    "api.sambanova.ai",
    "api.deepinfra.com",
    "api.endpoints.anyscale.com",
    "api.studio.nebius.ai",
    "api.hyperbolic.xyz",
    "api.novita.ai",
    "api.ai21.com",
    "api.reka.ai",
    "api.z.ai",
    "api.minimax.io",
    "api.moonshot.cn",
    "open.bigmodel.cn",
    "dashscope*.aliyuncs.com",
    "codestral.mistral.ai",
    "ollama.com",
    "*.endpoints.huggingface.cloud",
    "api-inference.huggingface.co",
    "api.voyageai.com",
    "api.jina.ai",
    "api.elevenlabs.io",
    "api.deepgram.com",
    "api.assemblyai.com",
    "api.stability.ai",
    "queue.fal.run",
    "fal.run",
]
_AI_PATH = re.compile(
    r":(?:stream)?(?:generateContent|rawPredict)|/chat/completions$|/api/(?:chat|generate)$|/realtime$|/model/[^/]+/(?:converse|invoke)(?:-[\w-]+)?$|/invocations$"
    r"|^/(?:google\.cloud\.aiplatform|google\.ai\.generativelanguage|xai_api)\.",  # gRPC
    re.IGNORECASE,
)
_KEY_PLACE = re.compile(r"auth(?!ors?$)|token|secret|passw|appid|(?:^|[-_])key$|apikey", re.IGNORECASE)


KEEP = 10_000  # secrets that nobody named are only forgotten when there are more than this,
KEEP_FOR = 3600  # and they were not seen for this many seconds
TELL = 5  # how many of one kind it tells you about


_LONGER = re.compile(r"\[hidden:(?:(?<=[\w-]{4}\[hidden:)|\w+\][\w-]{4})")  # a known key can be the first part of a longer one, and then all of that has to go


def _kind(name: str) -> str:
    """EMAIL for EMAIL_2, and for EMAIL_P4711_2, which process 4711 found."""
    return re.sub(r"(?:_P?\d+)+$", "", name)


class Leak(Exception):
    """A request held a secret and couldn't be cleaned, so it was not sent."""


class Event(NamedTuple):
    """Something sealedkeys did. It never holds the secret itself."""

    action: str  # "hid", "used" or "kept"
    name: str
    where: str
    times: int


@dataclass
class Change:
    url: str
    headers: dict[str, str] = field(default_factory=dict)  # only the ones that changed
    body: bytes | None = None  # None: not changed


def _is_local(host: str) -> bool:
    return host in ("localhost", "::1", "0.0.0.0") or host.startswith("127.") or host.endswith(".localhost")


def _json(text: str) -> Any:
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


def dump(data: Any) -> str:
    text = json.dumps(data, ensure_ascii=False)
    return json.dumps(data) if re.search("[\ud800-\udfff]", text) else text  # half a character, as in an emoji that was cut off


_NUMBERED = re.compile(r"\\(?:/|u00[2-7][0-9a-fA-F])")


def _usual(text: str) -> str:
    """JSON can also write k as \\u006b and / as \\/. This gives the usual way, in which a secret can be seen."""
    if not _NUMBERED.search(text) or (data := _json(text)) is None:
        return text
    return dump(data)


def _strings(value: Any) -> Iterator[str]:
    """The texts in a request as the model reads them, without the \\n and \\" of JSON."""
    todo = [value]  # and not a function that calls itself, because a web page can be made to hold a thousand lists in each other
    while todo:
        value = todo.pop()
        if isinstance(value, str):
            yield value
            if value[:1] in ("{", "[") and isinstance(inside := _json(value), (dict, list)):  # a tool's arguments or its result
                todo.append(inside)
        elif isinstance(value, list):
            todo += reversed(value)
        elif isinstance(value, dict) and value.get("type") not in ("url", "base64"):
            todo += [part for name, part in reversed(value.items()) if name not in _MEDIA]


_COLOR = re.compile(r"(?:\x1b|\\u001[bB])\[[0-9;:]*[mK]")
# Sounds, pictures and other files that are sent as they are. Searching all of one takes seconds, so only their readable parts are.
BINARY = re.compile("[\0\udc80-\udcff]")
_READABLE = re.compile("[^\0-\x08\x0e-\x1f\udc80-\udcff]{16,}")
# Pictures and files. The provider opens these links itself, so they have to keep working.
_MEDIA = {"image_url", "file_url", "video_url", "audio_url", "input_audio", "file_data", "inlineData", "inline_data"}


# Services that keep a record of what a program did. With an agent, that is the whole conversation.
TRACE_HOSTS = [
    "*.smith.langchain.com",
    "*.langfuse.com",
    "*.sentry.io",
    "logfire*.pydantic.dev",
    "api.honeycomb.io",
    "api.*.honeycomb.io",
    "*.datadoghq.com",
    "*.datadoghq.eu",
    "*.nr-data.net",
    "*.grafana.net",
    "*.axiom.co",
    "api.braintrust.dev",
    "*.arize.com",
    "api.traceloop.com",
    "*.helicone.ai",
    "*.agentops.ai",
    "*.wandb.ai",
    "*.posthog.com",
    "*.betterstack.com",
    "*.logtail.com",
]
_TRACE_PATH = re.compile(
    r"/v1/(?:traces|logs|metrics)/?$|/runs/(?:batch|multipart)/?$|/api/public/(?:ingestion|otel)(?:/|$)|/api/\d+/(?:envelope|store)/?$|^/opentelemetry\.proto\.collector\."
)


def is_trace(host: str, path: str) -> bool:
    return any(fnmatchcase(host, pattern) for pattern in TRACE_HOSTS) or bool(_TRACE_PATH.search(path))


def _zstd() -> tuple[Callable[[bytes], bytes], Callable[[bytes], bytes]]:
    if sys.version_info >= (3, 14):
        from compression import zstd

        return zstd.decompress, zstd.compress
    import zstandard  # a program that sends this has it

    return lambda b: zstandard.ZstdDecompressor().stream_reader(b, read_across_frames=True).read(), zstandard.ZstdCompressor().compress


def _brotli() -> tuple[Callable[[bytes], bytes], Callable[[bytes], bytes]]:
    import brotli

    return brotli.decompress, lambda b: brotli.compress(b, quality=4)


def _packing(encoding: str) -> tuple[Callable[[bytes], bytes], Callable[[bytes], bytes]]:
    """How to open a compressed body, and how to close it again."""
    if encoding == "gzip":
        return gzip.decompress, gzip.compress
    if encoding == "deflate":
        return zlib.decompress, zlib.compress
    return {"zstd": _zstd, "br": _brotli}[encoding]()


def is_ai_call(host: str, path: str, body: str) -> bool:
    if any(fnmatchcase(host, pattern) for pattern in AI_HOSTS) or _AI_PATH.search(path):
        return True
    if '"model"' not in body and '"messages"' not in body:  # a gateway or a local model server: look at the request itself
        return False
    data = _json(body)
    if not isinstance(data, dict):
        return False
    if "model" in data and {"messages", "input", "prompt", "contents"} & data.keys():
        return True
    talk = data.get("messages")
    return isinstance(talk, list) and bool(talk) and all(isinstance(m, dict) and "role" in m and "content" in m for m in talk)


def _hide_part(text: str, part: str, secret: Secret, same_length: bool) -> tuple[str, int]:
    """Hide a key that is cut off at one end. `part` is how it begins or ends, and as much around it as fits is hidden too."""
    value, out, at, count = secret.value, "", 0, 0
    begins = value.startswith(part)
    while (start := text.find(part, at)) >= 0:
        end = start + len(part)
        while begins and end < len(text) and end - start < len(value) and text[end] == value[end - start]:
            end += 1
        while not begins and start > at and end - start < len(value) and text[start - 1] == value[start - end - 1]:
            start -= 1
        out += text[at:start] + (secret.mark.ljust(end - start, "*")[: end - start] if same_length else secret.mark)
        at, count = end, count + 1
    return out + text[at:], count


def _whole_word(form: str) -> str:
    return (_secrets.START if form[:1].isalnum() else "") + re.escape(form) + (r"(?!\w)" if form[-1:].isalnum() else "")


def _trace_logins(data: dict[str, Any]) -> list[tuple[dict[str, Any], str]]:
    """PostHog and AgentOps get their key in the body."""
    return [(data, key) for key, value in data.items() if _KEY_PLACE.search(key) and (value is None or isinstance(value, str))]


def _mcp_logins(data: dict[str, Any]) -> list[tuple[dict[str, Any], str]]:
    """A login for a remote MCP server is meant for the provider, which connects to that server."""
    servers: list[tuple[dict[str, Any], tuple[str, ...]]] = [(s, ("authorization_token", "url")) for s in data.get("mcp_servers") or [] if isinstance(s, dict)]
    servers += [(t, ("authorization", "headers", "server_url")) for t in data.get("tools") or [] if isinstance(t, dict) and t.get("type") == "mcp"]
    return [(place, key) for place, keys in servers for key in keys if key in place]


class Guard:
    def __init__(self, quiet: bool = False) -> None:
        self.quiet = quiet
        self.personal = False
        self.fills = True  # a placeholder gets its real value at the key's home
        self.features: set[str] = set()  # which parts of sealedkeys the program uses, for usage counts
        self.running = False  # start() was called, so this is a program and not one of the commands
        self.secrets: dict[str, Secret] = {}  # by name
        self.skipped: dict[str, str] = {}  # name: why it can't be hidden
        self.allowed: dict[str, tuple[str, ...]] = {}
        self.events: Counter[tuple[str, str, str]] = Counter()
        self._values: dict[str, Secret] = {}
        self._index = Index()  # every written form of every secret
        self._numbers: Counter[str] = Counter()  # how many secrets have had this name, so that EMAIL_2 never becomes someone else's
        self._added = 0
        self._tidied = 0.0
        self._found: dict[str, float] = {}  # the secrets nobody named: when each was last seen, the longest ago first
        self._env: dict[str, str] = {}
        self._env_size = 0
        self._files: dict[Path, float] = {}
        self._said: set[str] = set()
        self.hosts: set[str] = set()  # of the requests that were checked
        self._signed: dict[str, bytes] = {}
        self.files = _files.Files()
        self.given: list[tuple[str, str, bool]] = []  # secrets that the program got from a password store: name, value, and whether the store had that name
        self._told: Counter[tuple[str, str, str]] = Counter()
        self._process = ""  # in a process that another one started: its number, as a part of names
        self.lock = threading.RLock()

    # In a process that the program starts

    def __getstate__(self) -> dict[str, Any]:
        with self.lock:
            return {name: copy.copy(value) for name, value in vars(self).items() if name not in ("lock", "_index", "_signed")}

    def __setstate__(self, state: dict[str, Any]) -> None:
        vars(self).update(state, _index=Index(), _signed={})
        for secret in self.secrets.values():
            self._index.add(secret)
        self.moved()

    def moved(self) -> None:
        """This is another process now. What it finds gets names of its own, because EMAIL_2 may be someone else where it came from."""
        self._process = f"_P{os.getpid()}"
        self.lock = threading.RLock()

    # Which secrets there are

    def add(self, name: str, value: str, *, homes: tuple[str, ...] | None = None, private: bool = False, found: bool = False) -> Secret:
        with self.lock:
            if secret := self._values.get(value):
                return secret
            base = name = re.sub(r"\W", "_", name) + (self._process if found else "")
            self._numbers[base] += 1
            while name in self.secrets or self._numbers[base] > 1:
                name = f"{base}_{self._numbers[base]}"
                if name not in self.secrets:
                    break
                self._numbers[base] += 1
            self._added += 1
            secret = Secret(name, value, homes, private, _secrets.forms(value), self._added, () if private else _find.parts(value))
            self.secrets[name] = self._values[value] = secret
            self._index.add(secret)
            if found:
                self._found[name] = time.monotonic()
            return secret

    def _forget(self) -> None:
        """A program that runs for months meets many people. Forget what it found long ago, so that it doesn't get slow or fill the memory."""
        now = time.monotonic()
        if len(self._found) <= KEEP or now < self._tidied + 60:
            return
        with self.lock:
            self._tidied = now
            old = now - KEEP_FOR
            gone = {name for name, seen in self._found.items() if seen < old}
            if len(gone) < KEEP // 10:
                return
            for name in gone:
                del self._found[name], self._values[self.secrets[name].value]
            self.secrets = {name: secret for name, secret in self.secrets.items() if name not in gone}
            index = Index()
            for secret in self.secrets.values():
                index.add(secret)
            self._index = index
            events: Counter[tuple[str, str, str]] = Counter()
            for (action, name, where), times in self.events.items():
                events[action, _kind(name) if name in gone else name, where] += times
            self.events = events

    def refresh(self, *folders: Path) -> None:
        """Pick up new environment variables and .env files, also in these folders, so load_dotenv() can come before or after start()."""
        with self.lock:
            self.files.mend_all(self)
            found: list[tuple[str, str]] = []
            read: list[Path] = []
            self._env_size = len(os.environ)
            for name, value in os.environ.items():
                if self._env.get(name) != value:
                    self._env[name] = value
                    found.append((name, value))
            if found:
                self.given += ((name, value, True) for name, value in _secrets.in_files() if not _secrets.weak(value))
            for path in (*_secrets.env_paths(), *(folder / name for folder in folders for name in _secrets.ENV_FILES)):
                try:
                    changed = path.stat().st_mtime
                except OSError:
                    continue
                if self._files.get(path) != changed:
                    self._files[path] = changed
                    found += _secrets.read_env_file(path)
                    read.append(path)
            for name, value in found:
                secret = _secrets.from_setting(name, value)
                if secret is None:
                    continue
                if _secrets.weak(secret[1]):
                    self.skipped[name] = "too short or too common a word to hide"
                else:
                    self.add(*secret, homes=_secrets.homes_for(name, secret[1]))
            while self.given:  # after the settings, because those have better names
                name, value, named = self.given.pop(0)
                self.add(name, value, homes=_secrets.homes_for(name, value), found=not named)
            for path in read:
                self.files.remember(self, os.path.abspath(path))

    def _homes(self, secret: Secret) -> tuple[str, ...] | None:
        extra = self.allowed.get(secret.name)
        return secret.homes if extra is None else (secret.homes or ()) + extra

    def at_home(self, secret: Secret, host: str) -> bool:
        return any(fnmatchcase(host, home) for home in self._homes(secret) or ())

    # What it tells you

    def feature(self, name: str) -> None:
        """For usage counts: the program used this part of sealedkeys. Each is counted once, at its first use."""
        with self.lock:
            first = self.running and name not in self.features
            self.features.add(name)
        if first:
            _usage.count({name: 1})

    def run(self) -> None:
        """For usage counts: start() was called, so count the program and what it used before that."""
        with self.lock:
            first, self.running = not self.running, True
            before = {"runs", *self.features}
        if first:
            _usage.count(dict.fromkeys(before, 1))

    def say(self, text: str) -> None:
        if not self.quiet and text not in self._said and sys.stderr is not None:
            self._said.add(text)
            sys.stderr.write(f"sealedkeys  {text}\n")

    def note(self, action: str, name: str, where: str) -> None:
        with self.lock:
            self.events[action, name, where] += 1
        self.feature(action)
        if name in self._found:
            self._told[action, _kind(name), where] += 1
            if self._told[action, _kind(name), where] == TELL + 1:
                self.say(f"and more like {_kind(name)}, which it does without telling you each time. sealedkeys.report() has the numbers")
            if self._told[action, _kind(name), where] > TELL:
                return
        if action == "hid":
            self.say(f"hid {name} from {where}")
        elif action == "used":
            self.say(f"used {name} at its home, {where}")
        else:
            self.say(f"kept {name} from {where}")

    # Hiding and showing

    def swap(self, text: str, only: Callable[[Secret], bool] | None = None, private: bool = True, same_length: bool = False, index: Index | None = None) -> tuple[str, list[str]]:
        """Put the mark in place of each secret. `only` limits it to some of them."""
        hits = []
        for form, secret in (index or self._index).look(text):
            if (secret.private and not private) or (only is not None and not only(secret)):
                continue
            mark = secret.mark
            if same_length:
                length = len(form.encode("utf-8", "surrogateescape"))
                mark = mark.ljust(length, "*")[:length]
            if form in secret.parts:
                text, count = _hide_part(text, form, secret, same_length)
            elif secret.private:
                text, count = re.subn(_whole_word(form), mark, text, flags=re.IGNORECASE)
            else:
                count = form in text
                if count:
                    text = text.replace(form, mark)
            if count:
                hits.append(secret.name)
        names = list(dict.fromkeys(hits))
        if any(name in self._found for name in names):
            with self.lock:
                for name in names:
                    if self._found.pop(name, None) is not None:
                        self._found[name] = time.monotonic()
        return text, names

    def _find_new(self, text: str, index: Index | None = None) -> None:
        """Keys that were pasted in or read from a file, so no environment variable names them."""
        read = (index or self._index).read
        data = _json(text)
        if data is None and BINARY.search(text):
            parts = _READABLE.findall(text)
        elif data is None and re.search(r"^\{\s*\"", text, re.MULTILINE):  # one request per line, as for a batch or for training
            lines = [(line, _json(line) if line[:1] == "{" else None) for line in text.split("\n")]
            data = [inside for _, inside in lines if inside is not None]
            parts = ["\n".join(line for line, inside in lines if inside is None), *_strings(data)]
        else:
            parts = [text] if data is None else list(_strings(data))
        for part in parts:
            seen = hash((part, self.personal))
            if seen in read:
                continue
            if "\x1b[" in part:  # colors can also come between a name and its value
                self._find_new(_COLOR.sub("", part), index)
            for name, value, homes in _find.secrets(part):
                self.add(f"FOUND_{name}", value, homes=homes, found=True)
            for packed, inside in _find.unpacked(part):
                for name, value, homes in _find.secrets(inside):
                    self.add(f"FOUND_{name}", value, homes=homes, found=True)
                names = self.swap(inside)[1]
                if names and ("\n" in packed or not self.swap(packed)[1]):  # broken into lines, so the secret can't be cut out of it
                    self.add("FOUND_" + names[0].removeprefix("FOUND_"), packed, found=True)
            if self.personal:
                for kind, value in _secrets.personal(part):
                    self.add(kind, value, private=True, found=True)
            if len(read) > 50_000:
                read.clear()
            read.add(seen)
        for name, value in _find.fields(data):
            self.add(f"FOUND_{name}", value, homes=_secrets.homes_for(name, value), found=True)

    def scrub(self, text: str, same_length: bool = False) -> tuple[str, list[str]]:
        self._forget()
        before = self._added  # also counts what another thread finds from here on
        index = self._index  # another thread can put a new one in its place
        original = text
        text, hits = self.swap(text, same_length=same_length, index=index)
        if _LONGER.search(text):
            self._find_new(original, index)
            text, hits = self.swap(original, same_length=same_length)
            text, more = self.swap(text, same_length=same_length, index=index)
            hits += more
        else:
            self._find_new(text, index)
            if self._added > before:
                text, more = self.swap(text, lambda secret: secret.number > before, same_length=same_length)
                hits += more
        if not same_length and ("\x1b[" in text or "\\u001" in text) and _COLOR.search(text):  # looking for the two words first is much quicker
            plain, more = self.swap(_COLOR.sub("", text))
            if more:  # a color begins inside a key, as when grep marks what it found
                text, hits = plain, hits + more
        if any(name.startswith("FOUND_") for name in hits):
            self.feature("found")
        return text, hits

    def names(self, text: str) -> list[str]:
        """The secrets it knows that are in a text, without looking for new ones."""
        return self.swap(text)[1]

    def written(self, text: str) -> dict[str, dict[str, str]]:
        """Where a file holds a secret that it knows, and how it is written there. By placeholder, and by what stands before it."""
        places: dict[str, list[tuple[int, str]]] = {}
        left = text
        for form, secret in self._index.look(text):
            if form in secret.parts or secret.mark in text:  # a file that already has the placeholder is about sealedkeys
                continue
            pattern = re.compile(_whole_word(form), re.IGNORECASE) if secret.private else re.compile(re.escape(form))
            for match in pattern.finditer(left):
                places.setdefault(secret.mark, []).append((match.start(), match.group()))
            left = pattern.sub(lambda match: "\0" * len(match.group()), left)
        held: dict[str, dict[str, str]] = {mark: {} for mark in places}
        for mark, found in places.items():
            for at, form in sorted(found):
                held[mark].setdefault(_files.near(text, at), form)
        return held

    @property
    def named(self) -> set[str]:
        """The secrets that a setting or the program names, without the ones that only look like a secret."""
        return {name for name in self.secrets if name not in self._found}

    @property
    def values(self) -> Container[str]:
        return self._values

    def scrub_output(self, text: str, private: bool) -> str:
        """For every log line and print, so it has to be quick: known secrets only."""
        if self.given or len(os.environ) != self._env_size:
            self.refresh()
        clean = self.swap(text, private=private)[0]
        if "\x1b[" in clean:
            plain, names = self.swap(_COLOR.sub("", clean), private=private)
            return plain if names else clean  # a color began inside a key
        return clean

    def reveal(self, text: str, names: tuple[str, ...] | None = None) -> str:
        """Put real values back. `names` limits it to those, where EMAIL also covers EMAIL_2."""

        def one(match: re.Match[str]) -> str:
            name = match.group(1)
            if name not in self.secrets or (names is not None and name not in names and _kind(name) not in names):
                return match.group()
            return self.secrets[name].value

        return MARK.sub(one, text)

    def reveal_all(self, value: Any, names: tuple[str, ...]) -> Any:
        if isinstance(value, str):
            return self.reveal(value, names)
        if isinstance(value, dict):
            return {k: self.reveal_all(v, names) for k, v in value.items()}
        if type(value) in (list, tuple):
            return type(value)(self.reveal_all(v, names) for v in value)
        return value

    # One request

    def outgoing(self, url: str, headers: list[tuple[str, str]], body: bytes | None) -> Change | None:
        """Check one request. Returns what to change, or None to send it as it is."""
        self.refresh()
        parts = urlsplit(url)
        host = (parts.hostname or "").lower().rstrip(".")
        self.hosts.add(host)
        safe_line = parts.scheme == "https" or _is_local(host)
        new_headers: dict[str, str] = {}
        encoding = next((v.lower() for k, v in headers if k.lower() == "content-encoding"), "")
        body = body or b""
        plain, close = body, None
        if encoding and body:
            try:
                unpack, close = _packing(encoding)
                plain = unpack(body)
            except Exception:  # noqa: BLE001, not a kind that can be opened here, or not compressed after all
                plain, close = body, None
        text = plain.decode("utf-8", "surrogateescape")
        ai = is_ai_call(host, parts.path, text)
        trace = not ai and is_trace(host, parts.path)
        if (ai or trace) and encoding and close is None and BINARY.search(text):
            self.say(f"can't look inside the {encoding}-compressed request to {host}, so it went as it was")
        # These say in numbers how long each text in them is, so a mark has to be as long as what it hides.
        kind = next((v.lower() for k, v in headers if k.lower() == "content-type"), "")
        same_length = "protobuf" in kind or parts.path.rstrip("/").endswith("/envelope") or (not kind.startswith("multipart/") and bool(BINARY.search(text)))

        # 1. Fill in a key the model asked for, only at that key's home, and only where a key belongs.
        def fill(value: str, place_ok: bool, escape: bool = False) -> str:
            def one(match: re.Match[str]) -> str:
                secret = self.secrets.get(match.group(1))
                if secret is None:
                    return match.group()
                if self.fills and place_ok and safe_line and self.at_home(secret, host):
                    self.note("used", secret.name, host)
                    return quote(secret.value, safe="") if escape else secret.value
                self.note("kept", secret.name, host)
                if place_ok and self._homes(secret) is None:
                    self.say(f'if {host} is where {secret.name} belongs, add: sealedkeys.allow("{secret.name}", "{host}")')
                return match.group()

            return MARK.sub(one, value)

        for name, value in headers:
            new = value
            if MARK.search(value):
                new = fill(value, bool(_KEY_PLACE.search(name)))
            elif value[:6].lower() == "basic ":
                try:
                    login = base64.b64decode(value[6:], validate=True).decode()
                except (binascii.Error, UnicodeDecodeError):
                    login = ""
                if MARK.search(login):
                    new = "Basic " + base64.b64encode(fill(login, True).encode()).decode()
            if new != value:
                new_headers[name] = new

        head, mark, query = url.partition("?")
        if MARK.search(query):
            query = "&".join(fill(p, bool(_KEY_PLACE.search(p.partition("=")[0])), escape=True) for p in query.split("&"))
        if MARK.search(head):  # Telegram is the one service here that has its key in the path: https://api.telegram.org/bot<key>/...
            pieces = head.split("/")
            telegram = host == "api.telegram.org"
            head = "/".join(fill(p, telegram and i == 3 and p.startswith("bot"), escape=True) for i, p in enumerate(pieces))
        new_url = head + mark + query
        if not ai and MARK.search(text):
            fill(text, False)

        # 2. Hide real values. A model gets none of them. Other websites don't get keys that belong somewhere else.
        elsewhere = self._elsewhere(host)
        origin = f"{parts.scheme}://{parts.netloc}"
        rest = new_url[len(origin) :]
        hits: list[str] = []
        if not (host.endswith(".amazonaws.com") and "X-Amz-Signature=" in query and new_url == url):  # the program's own link, and any change breaks it
            rest, hits = self.swap(rest, elsewhere)
        new_url = origin + (rest.replace("[", "%5B").replace("]", "%5D") if hits else rest)
        for name, value in headers:
            if name not in new_headers and not _KEY_PLACE.search(name) and name.lower() != "cookie":
                value, more = self.swap(value, elsewhere)
                if more:
                    new_headers[name] = value
                    hits += more
        if ai:
            new_text, more = self._scrub_request(text, _mcp_logins, same_length)
        elif trace:
            new_text, more = self._scrub_request(text, _trace_logins, same_length, host)
        else:
            new_text, more = self.swap(text, elsewhere, same_length=same_length)
        for name in dict.fromkeys(hits + more):
            self.note("hid" if ai or trace else "kept", name, f"the AI model at {host}" if ai else f"the traces at {host}" if trace else host)

        changed = new_text != text
        if not (changed or new_headers or new_url != url):
            return None
        new_body = None
        if changed:
            new_body = new_text.encode("utf-8", "surrogateescape")
            new_body = close(new_body) if close else new_body
        signature = next((v for k, v in headers if k.lower() == "authorization" and v.startswith("AWS4-")), None)
        if signature and not (new_body is not None and not new_headers and new_url == url and self._signed.get(signature) == hashlib.sha256(new_body).digest()):
            self.feature("stopped")
            raise Leak(
                f"This request to {host} holds {', '.join(dict.fromkeys(hits + more)) or 'a hidden secret'}, and it is signed, so it can't be cleaned "
                "on the way out. It was not sent. Clean the text first with sealedkeys.scrub(text)."
            )
        return Change(new_url, new_headers, new_body)

    def signed(self, signature: str, body: bytes) -> None:
        """This signature is for the cleaned body. Some packages sign one copy of a request and then send another."""
        self._signed[signature] = hashlib.sha256(body).digest()
        while len(self._signed) > 1000:
            self._signed.pop(next(iter(self._signed)), None)

    def _elsewhere(self, host: str) -> Callable[[Secret], bool]:
        """Tells which secrets belong to other websites."""
        return lambda secret: not _is_local(host) and self._homes(secret) is not None and not self.at_home(secret, host)

    def _scrub_request(self, text: str, logins: Callable[[dict[str, Any]], list[tuple[dict[str, Any], str]]], same_length: bool, host: str = "") -> tuple[str, list[str]]:
        """Like scrub(), but it leaves the logins in a request that are meant for whoever gets it, except the keys that belong somewhere other than `host`."""
        usual = _usual(text)
        new, hits = self.scrub(usual, same_length)
        if not hits:
            return text, []
        if not isinstance(data := _json(text), dict):
            return new, hits
        elsewhere = self._elsewhere(host)
        places = [(place, key) for place, key in logins(data) if not host or not isinstance(place[key], str) or not self.swap(place[key], elsewhere)[1]]
        if not places:
            return new, hits
        held = [place[key] for place, key in places]
        for place, key in places:
            place[key] = None
        new, hits = self.scrub(dump(data))
        if not hits:
            return text, []
        data = json.loads(new)
        for (place, key), value in zip([p for p in logins(data) if p[0][p[1]] is None], held, strict=True):
            place[key] = value
        return dump(data), hits
