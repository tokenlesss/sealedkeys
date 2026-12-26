"""sealedkeys scan, in old versions and in sessions. Every key is made up."""

import contextlib
import json
import os
import sqlite3
import subprocess
import sys

import pytest
from conftest import GITHUB

OTHER = "sk-ant-api03-" + "Zk3vQ9xT7mB2" * 7 + "AA"


@pytest.fixture
def place(tmp_path, monkeypatch):
    for name in list(os.environ):
        if name.startswith("GIT_") or name in ("GITHUB_TOKEN", "DB_PASSWORD"):
            monkeypatch.delenv(name)
    folder = tmp_path / "shop"
    folder.mkdir()
    monkeypatch.chdir(folder)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "claude"))
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "codex"))
    monkeypatch.setenv("GEMINI_CLI_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("COPILOT_HOME", str(tmp_path / "copilot"))
    monkeypatch.setenv("QWEN_HOME", str(tmp_path / "qwen"))
    for name, value in (("NAME", "Ada"), ("EMAIL", "ada@example.com")):
        monkeypatch.setenv(f"GIT_AUTHOR_{name}", value)
        monkeypatch.setenv(f"GIT_COMMITTER_{name}", value)
    (folder / ".env").write_text(f"GITHUB_TOKEN={GITHUB}\n")
    return folder


def scan(*args):
    done = subprocess.run([sys.executable, "-m", "sealedkeys", "scan", *args], capture_output=True, text=True, encoding="utf-8", check=False, env=os.environ | {"PYTHONUTF8": "1"})
    assert GITHUB not in done.stdout + done.stderr and OTHER not in done.stdout + done.stderr
    return done


def git(*args):
    subprocess.run(["git", "-c", "commit.gpgsign=false", *args], check=True, capture_output=True)


def commit(message):
    git("add", "-A")
    git("commit", "-q", "-m", message)


def test_a_key_in_an_old_version(place):
    git("init", "-q")
    (place / ".gitignore").write_text(".env\n")
    (place / "app.py").write_text("print(1)\n")
    commit("start")
    assert scan("--history").returncode == 0
    (place / "app.py").write_text(f"key = '{GITHUB}'\n")
    (place / "caf\u00e9 notes.txt").write_text(f"++ line\nclaude: {OTHER}\n", encoding="utf-8")
    commit("add a key")
    (place / "app.py").write_text("key = None\n")
    (place / "caf\u00e9 notes.txt").unlink()
    commit("take it out")
    assert scan().returncode == 0
    out = scan("--history")
    assert out.returncode == 1
    lines = out.stdout.splitlines()
    assert len(lines) == 3 and "Checked 3 commits" in lines[2]
    assert any(line.startswith("app.py  GITHUB_TOKEN  since ") for line in lines)
    assert any(line.startswith("caf\u00e9 notes.txt  ANTHROPIC  since ") for line in lines)


def test_env_files_and_git(place):
    out = scan()
    assert out.returncode == 0 and "Checked 0 files: no secrets found." in out.stdout and "didn't look inside 1 .env file," in out.stdout
    (place / "web").mkdir()
    (place / "web/.env.local").write_text(f"KEY={OTHER}\n")
    (place / "web/.env.development").write_text("PORT=3000\nNAME=shop\n")
    git("init", "-q")
    out = scan()
    assert out.returncode == 1 and out.stdout.count("isn't ignored by Git") == 2 and "Checked 0 files: 2 to look at." in out.stdout
    commit("too much")
    out = scan()
    assert out.returncode == 1 and out.stdout.count("is in Git with keys in it") == 2 and "development" not in out.stdout
    git("rm", "-q", "--cached", ".env", "web/.env.local")
    (place / ".gitignore").write_text(".env\n.env.local\n")
    out = scan()
    assert out.returncode == 0 and "Checked 1 file: no secrets found." in out.stdout and "3 .env files" in out.stdout


def test_a_folder_without_git(place):
    done = scan("--history")
    assert done.returncode == 1 and "isn't in a Git repository" in done.stderr


def test_keys_that_an_agent_has_seen(place, tmp_path):
    out = scan("--sessions")
    assert out.returncode == 0 and "Checked 0 sessions: no secrets found." in out.stdout
    for name, text in (
        ("claude/projects/a/1.jsonl", GITHUB),
        ("claude/projects/a/2.jsonl", GITHUB),
        ("claude/projects/b/3.jsonl", "nothing"),
        ("codex/sessions/2026/12/4.jsonl", OTHER),
        ("home/.gemini/tmp/shop/chats/5.jsonl", GITHUB),
        ("copilot/session-state/6/events.jsonl", GITHUB),
        ("qwen/projects/shop/chats/7.jsonl", GITHUB),
    ):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"type": "user", "text": "hello"}) + "\n" + json.dumps({"type": "tool", "text": f"the key is\n{text}"}) + "\n")
    (tmp_path / "data/opencode").mkdir(parents=True)
    with contextlib.closing(sqlite3.connect(tmp_path / "data/opencode/opencode.db")) as database:
        database.execute("create table part (id, session_id, time_updated, data)")
        database.execute("create table session_message (id, session_id, time_updated, data)")
        rows = [(1, "a", 1798191500000, json.dumps({"text": GITHUB})), (2, "a", 1798191400000, "{}"), (3, "b", 1798191400000, "{}")]
        database.executemany("insert into part values (?, ?, ?, ?)", rows)
        database.executemany("insert into session_message values (?, ?, ?, ?)", [(4, "c", 1798191500000, json.dumps({"output": f"x={GITHUB}"}))])
        database.commit()
    out = scan("--sessions")
    assert out.returncode == 1
    lines = out.stdout.splitlines()
    assert lines[0].startswith("Claude Code has seen GITHUB_TOKEN in 2 sessions, last on 20")
    assert lines[1].startswith("Codex has seen a key that looks like ANTHROPIC in 1 session, last on 20")
    assert lines[2].startswith("Gemini CLI has seen GITHUB_TOKEN in 1 session, last on 20")
    assert lines[3].startswith("OpenCode has seen GITHUB_TOKEN in 2 sessions, last on 2026-12-25")
    assert lines[4].startswith("Copilot CLI has seen GITHUB_TOKEN in 1 session, last on 20")
    assert lines[5].startswith("Qwen Code has seen GITHUB_TOKEN in 1 session, last on 20")
    assert lines[6].startswith("Checked 10 sessions: ") and len(lines) == 7


def test_what_scan_does_not_know(place):
    assert "sealedkeys scan --history" in scan("-h").stdout and scan("-h").returncode == 0
    assert "sealedkeys scan --history" in scan("--histroy").stderr
    assert "doesn't exist" in scan("nowhere").stderr
