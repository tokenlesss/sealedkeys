"""The real Anthropic, OpenAI and Google packages, talking to a stand-in server on this machine."""

import asyncio
import hashlib
import hmac
import json
import sys
from urllib.parse import quote

import pytest
from conftest import BODY, OPENAI, SAFE, TEXT, content

import sealedkeys


def test_anthropic(service):
    anthropic = pytest.importorskip("anthropic")
    sealedkeys.start()
    client = anthropic.Anthropic(api_key="k", base_url=service.url)
    client.messages.create(model="m", max_tokens=9, messages=BODY["messages"], system=TEXT)
    assert content(service) == SAFE
    assert json.loads(service.last[2])["system"] == SAFE
    result = {"type": "tool_result", "tool_use_id": "t", "content": json.dumps({"env": TEXT})}
    client.messages.create(model="m", max_tokens=9, messages=[{"role": "user", "content": [result]}])
    assert content(service)[0]["content"] == json.dumps({"env": SAFE})


def test_openai(service):
    openai = pytest.importorskip("openai")
    sealedkeys.start()
    openai.OpenAI(base_url=service.url + "/v1").chat.completions.create(model="m", messages=BODY["messages"])
    assert content(service) == SAFE
    assert service.last[1]["authorization"] == f"Bearer {OPENAI}"

    async def run():
        await openai.AsyncOpenAI(base_url=service.url + "/v1").chat.completions.create(model="m", messages=BODY["messages"])

    asyncio.run(run())
    assert content(service) == SAFE


@pytest.mark.parametrize("is_async", [False, True])
def test_google(service, is_async):
    genai = pytest.importorskip("google.genai")
    sealedkeys.start()
    client = genai.Client(api_key="k", http_options={"base_url": service.url})
    if is_async:

        async def run():
            await client.aio.models.generate_content(model="m", contents=TEXT)

        asyncio.run(run())
    else:
        client.models.generate_content(model="m", contents=TEXT)
    assert json.loads(service.last[2])["contents"][0]["parts"][0]["text"] == SAFE


# Amazon Bedrock, where every request is signed

AWS_ID, AWS_KEY = "AKIA" + "MADEUPKEY2345672", "MadeUp/" + "wJalrXUtnFEMI7MDENGbPxRfiCYzEXAMPL"


def signature_is_right(service):
    """Works out the signature again from what arrived, as Amazon does."""
    path, headers, body = service.last
    scheme, *parts = headers["authorization"].replace(",", " ").split()
    given = dict(part.split("=", 1) for part in parts)
    scope = given["Credential"].split("/")[1:]
    names = given["SignedHeaders"].split(";")
    canonical = "\n".join(["POST", quote(path), "", *(f"{n}:{headers[n].strip()}" for n in names), "", ";".join(names), hashlib.sha256(body.encode()).hexdigest()])
    text = "\n".join([scheme, headers["x-amz-date"], "/".join(scope), hashlib.sha256(canonical.encode()).hexdigest()])
    key = b"AWS4" + AWS_KEY.encode()
    for part in [*scope, text]:
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    return key.hex() == given["Signature"]


@pytest.mark.parametrize("early", [True, False])
def test_bedrock_with_boto3(service, early, monkeypatch):
    if early:
        for name in [name for name in sys.modules if name.partition(".")[0] in ("boto3", "botocore")]:
            monkeypatch.delitem(sys.modules, name)
        sealedkeys.start()
    boto3 = pytest.importorskip("boto3")
    sealedkeys.start()
    client = boto3.client("bedrock-runtime", region_name="us-east-1", endpoint_url=service.url, aws_access_key_id=AWS_ID, aws_secret_access_key=AWS_KEY)
    result = {"toolResult": {"toolUseId": "t", "content": [{"text": TEXT}]}}
    client.converse(modelId="amazon.nova-lite-v1:0", system=[{"text": TEXT}], messages=[{"role": "user", "content": [{"text": TEXT}, result]}])
    sent = json.loads(service.last[2])
    assert sent["system"] == [{"text": SAFE}]
    assert sent["messages"][0]["content"] == [{"text": SAFE}, {"toolResult": {"toolUseId": "t", "content": [{"text": SAFE}]}}]
    assert signature_is_right(service)
    client.invoke_model(modelId="m", body=json.dumps({"inputText": TEXT}))
    assert json.loads(service.last[2]) == {"inputText": SAFE}
    assert signature_is_right(service)
    client.converse(modelId="m", messages=[{"role": "user", "content": [{"text": "hi"}]}])
    assert signature_is_right(service)


@pytest.mark.parametrize("is_async", [False, True])
def test_bedrock_with_anthropic(service, is_async):
    anthropic = pytest.importorskip("anthropic")
    pytest.importorskip("boto3")
    sealedkeys.start()
    make = anthropic.AsyncAnthropicBedrock if is_async else anthropic.AnthropicBedrock
    client = make(aws_access_key=AWS_ID, aws_secret_key=AWS_KEY, aws_region="us-east-1", base_url=service.url, max_retries=0)
    call = client.messages.create(model="m", max_tokens=9, messages=BODY["messages"])
    if is_async:
        asyncio.run(call)
    assert content(service) == SAFE
    assert signature_is_right(service)


def test_a_secret_kept_in_amazon_is_not_changed(service):
    boto3 = pytest.importorskip("boto3")
    sealedkeys.start()
    client = boto3.client("secretsmanager", region_name="us-east-1", endpoint_url=service.url, aws_access_key_id=AWS_ID, aws_secret_access_key=AWS_KEY)
    client.put_secret_value(SecretId="x", SecretString=TEXT)
    assert json.loads(service.last[2])["SecretString"] == TEXT
    assert signature_is_right(service)
