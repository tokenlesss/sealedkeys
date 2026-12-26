"""What sealedkeys counts, once someone has turned usage counts on. The shared part is tested in test_usage.py."""

import inspect
import json
import re
import subprocess
import sys

import pytest
from conftest import BODY, GITHUB

import sealedkeys
from sealedkeys import _files, _guard, _launch, _usage


@pytest.fixture
def on(tmp_path):
    """Usage counts are on. Returns the totals so far."""
    folder = tmp_path / "config" / "sealedkeys" / "usage"
    folder.mkdir(parents=True)
    (folder / "agreed").write_text("")
    return lambda: dict(_usage._read(folder / "counts")[1]) if (folder / "counts").exists() else {}


def use(service):
    httpx = pytest.importorskip("httpx")
    sealedkeys.start(personal=True, quiet=True)
    sealedkeys.hide("Mira Solberg", "a_private_name")
    sealedkeys.allow("WEATHER_KEY", "private-host.test")
    for _ in range(3):
        httpx.post(service.url + "/v1/chat/completions", json=BODY)
    httpx.get(service.url + "/x", headers={"Authorization": "[hidden:GITHUB_TOKEN]"})


def test_off_means_nothing_is_stored(tmp_path, service):
    use(service)
    sealedkeys.stop()
    assert not (tmp_path / "config").exists()


def test_each_thing_is_counted_once_and_nothing_private_is(on, tmp_path, service, capsys):
    use(service)
    assert on() == dict.fromkeys(("runs", "hid", "kept", "personal", "hide", "allow"), 1)  # already, before the end
    sealedkeys.stop()
    use(service)
    assert on() == dict.fromkeys(("runs", "hid", "kept", "personal", "hide", "allow"), 2)
    capsys.readouterr()
    _usage.command([])
    shown = capsys.readouterr().out + (tmp_path / "config/sealedkeys/usage/counts").read_text()
    assert not any(word in shown for word in (GITHUB, "GITHUB_TOKEN", "private-host", "a_private_name", "Mira", "127.0.0.1"))


def test_a_pasted_key_and_a_stopped_request(on):
    sealedkeys.start(quiet=True)
    signed = [("Authorization", "AWS4-HMAC-SHA256 Credential=x")]
    with pytest.raises(sealedkeys.Leak):
        sealedkeys._kept.outgoing("https://bedrock-runtime.us-east-1.amazonaws.com/model/x/converse", signed, json.dumps({"text": GITHUB}).encode())
    sealedkeys.scrub("ghp_" + "b7Kq2" * 7 + "x")
    assert on()["stopped"] == on()["found"] == on()["runs"] == 1


def test_a_program_that_is_stopped_is_counted(on, tmp_path):
    (tmp_path / "program.py").write_text("import os, sealedkeys\nenv = sealedkeys.clean_env()\nsealedkeys.start(quiet=True)\nsealedkeys.start(quiet=True)\nos._exit(1)\n")
    subprocess.run([sys.executable, "program.py"], check=False, cwd=tmp_path)
    assert on() == {"runs": 1, "clean_env": 1}


def test_the_commands(on, tmp_path):
    def run(*args):
        return subprocess.run([sys.executable, "-m", "sealedkeys", *args], check=False, cwd=tmp_path, capture_output=True, text=True, input="y\n")

    run()
    run("demo")
    assert on() == {}
    run("scan")
    (tmp_path / "old.log").write_text(GITHUB)
    run("scan")
    assert on() == {"scans": 2, "scans_found": 1}
    assert "Usage counts are on" in run("usage").stdout
    assert run("usage", "on").returncode == 1  # a yes that no person typed
    assert run("usage", "off").returncode == 0
    assert "Usage counts are off" in run("usage").stdout and not (tmp_path / "config/sealedkeys/usage").exists()


def test_every_name_the_code_counts_is_explained():
    code = inspect.getsource(sealedkeys) + inspect.getsource(_guard) + inspect.getsource(_launch) + inspect.getsource(_files)
    names = set(re.findall(r'\.feature\("(\w+)"\)', code)) | set(re.findall(r'self\.note\("(\w+)"', code))
    assert names | {"runs", "scans", "scans_found", "claude", "claude_sdk", "codex", "gemini", "opencode", "copilot", "qwen", "mcp", "proxy"} == set(_usage.COUNTS)
