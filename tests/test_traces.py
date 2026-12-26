"""What services such as LangSmith, Langfuse and Sentry get: the record of what a program did, which holds the whole conversation."""

import gzip
import importlib.util
import io
import json
import sys
import zlib

import pytest
from conftest import DB_PASSWORD, GITHUB, SAFE, TEXT

import sealedkeys
from sealedkeys import _guard

LANGSMITH = "https://api.smith.langchain.com/runs/batch"
FOUND = "gsk_" + "Zt5Wq2Kx" * 6


@pytest.fixture(autouse=True)
def on():
    sealedkeys.start(quiet=True)


def sent(url, body, **headers):
    change = sealedkeys._kept.outgoing(url, [(k.replace("_", "-"), v) for k, v in headers.items()], body)
    return change.body if change and change.body is not None else body


@pytest.mark.parametrize(
    "url",
    [
        LANGSMITH,
        "https://cloud.langfuse.com/api/public/ingestion",
        "https://traces.mycompany.test/v1/traces",
        "http://localhost:4318/v1/logs",
        "https://logfire-us.pydantic.dev/anything",
        "https://sentry.mycompany.test/api/7/store/",
    ],
)
def test_a_trace_holds_no_secret(url):
    out = json.loads(sent(url, json.dumps({"runs": [{"id": "7", "outputs": {"text": f"{TEXT}, key {FOUND}"}}]}).encode()))
    assert out == {"runs": [{"id": "7", "outputs": {"text": f"{SAFE}, key [hidden:FOUND_GROQ]"}}]}
    assert DB_PASSWORD in json.loads(sent("https://shop.example/api", json.dumps({"p": DB_PASSWORD}).encode()))["p"]  # your own services are not traces


def test_the_login_of_the_trace_service_stays():
    change = sealedkeys._kept.outgoing(LANGSMITH, [("x-api-key", "lsv2_pt_" + "a1" * 20)], json.dumps({"t": TEXT}).encode())
    assert change.headers == {}


def test_a_login_in_the_body_stays(monkeypatch):
    key = "phc_" + "aB3" * 14
    monkeypatch.setenv("POSTHOG_API_KEY", key)
    out = json.loads(sent("https://us.i.posthog.com/batch/", json.dumps({"api_key": key, "batch": [{"properties": {"text": TEXT, "copy": key}}]}).encode()))
    assert out == {"api_key": key, "batch": [{"properties": {"text": SAFE, "copy": "[hidden:POSTHOG_API_KEY]"}}]}


def test_a_key_that_belongs_elsewhere_is_no_login():
    out = json.loads(sent("https://us.i.posthog.com/batch/", json.dumps({"api_key": "phc_" + "aB3" * 14, "token": GITHUB, "secret": FOUND, "auth": None, "text": GITHUB}).encode()))
    assert out == {"api_key": "phc_" + "aB3" * 14, "token": "[hidden:GITHUB_TOKEN]", "secret": "[hidden:FOUND_GROQ]", "auth": None, "text": "[hidden:GITHUB_TOKEN]"}


def test_the_address_of_a_sentry_project_stays():
    line = json.dumps({"dsn": f"https://{'a1b2c3d4' * 4}@o12.ingest.us.sentry.io/4507", "trace": {"public_key": "a1b2c3d4" * 4}}).encode()
    assert sent("https://o12.ingest.us.sentry.io/api/4507/envelope/", line) == line


def test_it_says_where_from():
    sent(LANGSMITH, json.dumps({"t": GITHUB}).encode())
    assert ("hid", "GITHUB_TOKEN", "the traces at api.smith.langchain.com") in [(e.action, e.name, e.where) for e in sealedkeys.report()]


@pytest.mark.parametrize(("encoding", "pack", "unpack"), [("gzip", gzip.compress, gzip.decompress), ("deflate", zlib.compress, zlib.decompress)])
def test_a_compressed_trace_is_opened_and_closed_again(encoding, pack, unpack):
    out = sent(LANGSMITH, pack(json.dumps({"t": TEXT}).encode()), content_encoding=encoding)
    assert json.loads(unpack(out)) == {"t": SAFE}


@pytest.mark.parametrize("encoding", ["zstd", "br"])
def test_other_kinds_of_compression(encoding, capsys):
    package = {"zstd": "zstandard", "br": "brotli"}[encoding]
    if importlib.util.find_spec(package) is None and not (encoding == "zstd" and sys.version_info >= (3, 14)):
        sealedkeys._kept.quiet = False
        body = b"\xb5\x00\x80 packed"
        assert sent(LANGSMITH, body, content_encoding=encoding) == body
        assert f"can't look inside the {encoding}-compressed request" in capsys.readouterr().err
        return
    unpack, pack = _guard._packing(encoding)
    assert json.loads(unpack(sent(LANGSMITH, pack(json.dumps({"t": TEXT}).encode()), content_encoding=encoding))) == {"t": SAFE}


def field(number, value):
    size, out = len(value), b""
    while size > 127:
        out, size = out + bytes([size % 128 + 128]), size // 128
    return bytes([number << 3 | 2]) + out + bytes([size]) + value


def fields(raw):
    at = 0
    while at < len(raw):
        number, size, shift, at = raw[at] >> 3, 0, 0, at + 1
        while True:
            size, shift, at = size | (raw[at] & 127) << shift, shift + 7, at + 1
            if raw[at - 1] < 128:
                break
        yield number, raw[at : at + size]
        at += size


@pytest.mark.parametrize("url", ["https://collector.test/v1/traces", "https://shop.example/rpc"])
def test_opentelemetry_messages_stay_whole(url):
    span = field(1, b"\x00\xff" * 8) + field(5, b"tool") + field(9, f"token {GITHUB}!".encode() * 9)
    out = sent(url, field(1, span), content_type="application/x-protobuf")
    parts = dict(fields(dict(fields(out))[1]))
    assert parts[1] == b"\x00\xff" * 8
    assert parts[5] == b"tool"
    assert parts[9] == ("token " + "[hidden:GITHUB_TOKEN]".ljust(len(GITHUB), "*") + "!").encode() * 9


def test_sentry_messages_stay_whole():
    item = json.dumps({"message": TEXT, "key": FOUND}).encode()
    body = b'{"event_id":"9"}\n' + json.dumps({"type": "event", "length": len(item)}).encode() + b"\n" + item + b"\n"
    out = gzip.decompress(sent("https://o1.ingest.sentry.io/api/1/envelope/", gzip.compress(body), content_encoding="gzip"))
    _, head, rest = out.split(b"\n", 2)
    message = json.loads(rest[: json.loads(head)["length"]])
    assert rest[json.loads(head)["length"] :] == b"\n"
    assert GITHUB not in str(message)
    assert FOUND not in str(message)
    assert message["message"].startswith("the token is [hidden:GITHUB_TOKEN]")


def test_an_upload_from_a_file_is_checked(service):
    requests = pytest.importorskip("requests")
    requests.post(service.url + "/runs/multipart", data=io.BytesIO(json.dumps({"t": TEXT}).encode()))
    assert json.loads(service.last[2]) == {"t": SAFE}
    big = io.BytesIO(f"{TEXT} plain".encode())
    big.seek(4)
    requests.post(service.url + "/v1/chat/completions", data=big)
    assert service.last[2] == f"{SAFE} plain"[4:]


def test_personal_details_are_hidden_in_traces():
    sealedkeys.start(personal=True, quiet=True)
    assert json.loads(sent(LANGSMITH, b'{"t": "write to mira@shop.example.com"}')) == {"t": "write to [hidden:EMAIL]"}
