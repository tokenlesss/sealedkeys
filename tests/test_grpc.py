"""gRPC, which OpenTelemetry, Google's Vertex AI and xAI use. The messages say in numbers how long each text is."""

import asyncio
from concurrent import futures

import pytest
from conftest import DB_PASSWORD, GITHUB, TEXT

import sealedkeys

grpc = pytest.importorskip("grpc")
TRACE = "/opentelemetry.proto.collector.trace.v1.TraceService/Export"


@pytest.fixture
def server():
    got = []

    class Handler(grpc.GenericRpcHandler):
        def service(self, details):
            def answer(messages, context):
                for message in messages:
                    got.append((details.method, message))
                yield b""

            return grpc.stream_stream_rpc_method_handler(answer)

    server = grpc.server(futures.ThreadPoolExecutor(2))
    server.add_generic_rpc_handlers((Handler(),))
    port = server.add_insecure_port("127.0.0.1:0")
    server.start()
    yield f"127.0.0.1:{port}", got
    server.stop(None)


def message(text):
    """What protobuf makes of a message with a text in it."""
    raw = text.encode()
    return b"\x0a" + bytes([len(raw)]) + raw


def check(data):
    assert GITHUB.encode() not in data
    assert DB_PASSWORD.encode() not in data
    assert len(data) == len(message(TEXT))
    assert data[:2] == message(TEXT)[:2]
    assert b"the token is [hidden:GITHUB_TOKEN]" in data


@pytest.mark.parametrize("method", [TRACE, "/google.cloud.aiplatform.v1.PredictionService/GenerateContent", "/xai_api.Chat/GetCompletion"])
def test_what_goes_to_a_model_or_a_trace_is_clean(server, method):
    sealedkeys.start()
    with grpc.insecure_channel(server[0]) as channel:
        channel.unary_unary(method, request_serializer=message)(TEXT, timeout=10)
        list(channel.unary_stream(method)(message(TEXT), timeout=10))
        channel.stream_unary(method, message)(iter([TEXT, "hi"]), timeout=10)
        list(channel.stream_stream(method, request_serializer=message)(iter([TEXT]), timeout=10))
    texts = [data for _, data in server[1]]
    assert len(texts) == 5
    assert texts.pop(3) == message("hi")
    for data in texts:
        check(data)


def test_async(server):
    aio = pytest.importorskip("grpc.aio")
    sealedkeys.start()

    async def run():
        async with aio.insecure_channel(server[0]) as channel:
            await channel.unary_unary(TRACE, request_serializer=message)(TEXT, timeout=10)

    asyncio.run(run())
    check(server[1][0][1])


def test_other_services_get_what_the_program_sends(server):
    sealedkeys.start()
    with grpc.insecure_channel(server[0]) as channel:
        channel.unary_unary("/shop.Orders/Add", message)(TEXT, timeout=10)
        assert server[1][0][1] == message(TEXT)
        send = channel.unary_unary(TRACE, message)
        sealedkeys.stop()
        send(TEXT, timeout=10)
    assert server[1][1][1] == message(TEXT)


@pytest.mark.parametrize("target", ["api.x.ai:443", "dns:///us-central1-aiplatform.googleapis.com:443", "dns://8.8.8.8/api.x.ai", b"api.x.ai:443"])
def test_the_address_tells_it_is_a_model(target):
    sealedkeys.start()
    seen = []

    class Base:
        def __init__(self, target):
            pass

        def unary_unary(self, method, request_serializer=None):
            return lambda message: seen.append(request_serializer(message))

        unary_stream = stream_unary = stream_stream = unary_unary

    from types import SimpleNamespace

    from sealedkeys import _hooks

    _hooks._patch_grpc(SimpleNamespace(Channel=Base))
    Base(target).unary_unary("/any.Service/Call", message)(TEXT)
    check(seen[0])
