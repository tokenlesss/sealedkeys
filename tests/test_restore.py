"""An agent that writes a file again only knows the placeholders. The keys go back into that file, and into no other."""

import base64
import json
import logging
import os
import pickle
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

import sealedkeys
from sealedkeys import _files

TOKEN = "ghp_Md8UpT7kenF0rATestq9Zr2Xw4Lb6Nc3Vh5J"
PASSWORD = "Kx9vQ2mmZt7r"
KEPT = f"GITHUB_TOKEN={TOKEN}\nSHOP_DB_PASSWORD={PASSWORD}\nDEBUG=1\n"
WRITTEN = "GITHUB_TOKEN=[hidden:GITHUB_TOKEN]\nSHOP_DB_PASSWORD=[hidden:SHOP_DB_PASSWORD]\nDEBUG=0\n"
AFTER = KEPT.replace("DEBUG=1", "DEBUG=0")


@pytest.fixture(autouse=True)
def on(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    Path(".env").write_text(KEPT)
    sealedkeys.start(quiet=True)
    yield
    sealedkeys.stop()


def asks_model():
    """What happens before every request."""
    sealedkeys._kept.refresh()


def by_open(path, text):
    with open(path, "w") as file:
        file.write(text)


def by_path(path, text):
    Path(path).write_text(text)


def by_bytes(path, text):
    Path(path).write_bytes(text.encode())


def by_update(path, text):
    with open(path, "r+") as file:
        file.read()
        file.seek(0)
        file.write(text)
        file.truncate()


def by_replace(path, text):
    Path(f"{path}.tmp").write_text(text)
    os.replace(f"{path}.tmp", path)


def by_move(path, text):
    Path(f"{path}.tmp").write_text(text)
    shutil.move(f"{path}.tmp", path)


def by_new_file(path, text):
    os.replace(path, f"{path}.old")
    Path(path).write_text(text)


def by_command(path, text):
    code = f"import sys; open({str(path)!r}, 'w').write({text!r})"
    subprocess.run([sys.executable, "-I", "-c", code], check=True)


WAYS = [by_open, by_path, by_bytes, by_update, by_replace, by_move, by_new_file, by_command]


@pytest.mark.parametrize("name", [".env", "config.yml"])
@pytest.mark.parametrize("write", WAYS)
def test_the_keys_go_back(write, name):
    Path(name).write_text(KEPT)
    asks_model()
    write(name, WRITTEN)
    assert Path(name).read_text() == AFTER  # the program can read it right away
    write(name, WRITTEN)
    write(name, WRITTEN)  # twice before anyone looks
    asks_model()
    with _files._open(name) as file:
        assert file.read() == AFTER


def test_at_the_end_of_the_program(tmp_path):
    code = f"import sealedkeys; sealedkeys.start(); open('.env', 'w').write({WRITTEN!r})"
    done = subprocess.run([sys.executable, "-c", code], check=False, capture_output=True, text=True)
    assert Path(".env").read_text() == AFTER
    assert "sealedkeys  put GITHUB_TOKEN, SHOP_DB_PASSWORD back into .env\n" in done.stderr


def test_a_key_goes_into_no_other_file():
    asks_model()
    for name in ("new.yml", "other.yml"):
        Path(name).write_text("color: green\n")
        Path(name).write_text("token: [hidden:GITHUB_TOKEN]\n")
    asks_model()
    assert Path("new.yml").read_text() == Path("other.yml").read_text() == "token: [hidden:GITHUB_TOKEN]\n"


def test_a_key_that_someone_took_out_stays_out():
    asks_model()
    Path(".env").write_text("DEBUG=1\n")
    asks_model()
    Path(".env").write_text(WRITTEN)
    asks_model()
    assert Path(".env").read_text() == WRITTEN


def test_a_key_is_written_as_it_was():
    packed = base64.b64encode(TOKEN.encode()).decode()
    first, second = f"data:\n  token: {packed}\n", f"plain:\n  raw: {TOKEN}\n"
    Path("secret.yml").write_text(first + second)
    Path("secret.yml").write_text(sealedkeys._kept.scrub(second)[0] + sealedkeys._kept.scrub(first)[0])  # what the agent saw, the other way round
    assert Path("secret.yml").read_text() == second + first
    value = 'pa"ss\\w0rd-äö/9'
    sealedkeys.hide(value, "ODD")
    Path("odd.json").write_text(json.dumps({"key": value}))
    Path("odd.json").write_text('{"key": "[hidden:ODD]", "more": 1}')
    assert json.loads(Path("odd.json").read_text()) == {"key": value, "more": 1}


def test_private_details_too():
    sealedkeys.hide("mira@example.com", "customer")
    Path("people.csv").write_text("name,mail\nMira,Mira@Example.com\n")
    Path("people.csv").write_text("name,mail,age\nMira,[hidden:customer],30\n")
    assert Path("people.csv").read_text() == "name,mail,age\nMira,Mira@Example.com,30\n"


@pytest.mark.parametrize("name", ["agent.log", "notes.ipynb", "logs/today.txt", "page.html", "app.log.1"])
def test_what_sealedkeys_cleaned_stays_clean(name):
    Path("logs").mkdir()
    Path(name).write_text(f"old line with {TOKEN}\n")
    Path(name).write_text("[hidden:GITHUB_TOKEN]\n")
    asks_model()
    assert Path(name).read_text() == "[hidden:GITHUB_TOKEN]\n"


def test_a_log_with_another_name_and_a_line_at_the_end():
    Path("output.txt").write_text(f"{TOKEN}\n")
    handler = logging.FileHandler("output.txt", mode="w")
    handler.emit(logging.LogRecord("a", 20, "a.py", 1, f"using {TOKEN}", None, None))
    handler.close()
    asks_model()
    assert Path("output.txt").read_text() == "using [hidden:GITHUB_TOKEN]\n"
    Path("notes.txt").write_text(f"{TOKEN}\n")
    with open("notes.txt", "a") as file:
        file.write("[hidden:GITHUB_TOKEN]\n")
    asks_model()
    assert Path("notes.txt").read_text() == f"{TOKEN}\n[hidden:GITHUB_TOKEN]\n"


def test_a_file_that_the_program_cleans_stays_clean(capsys):
    sealedkeys.start()
    Path("history.json").write_text(json.dumps([f"it is {TOKEN}"]))
    Path("history.json").write_text(json.dumps([sealedkeys.scrub(text) for text in json.loads(Path("history.json").read_text())]))
    asks_model()
    assert Path("history.json").read_text() == '["it is [hidden:GITHUB_TOKEN]"]'
    assert "left GITHUB_TOKEN as a placeholder in history.json, because your program uses scrub()" in capsys.readouterr().err
    Path(".env").write_text(WRITTEN)  # but this is where the key is kept
    asks_model()
    assert Path(".env").read_text() == AFTER


def test_open_in_a_notebook():
    shell = pytest.importorskip("IPython.core.interactiveshell")
    Path("config.yml").write_text(KEPT)
    with shell.InteractiveShell.__init__.__globals__["io_open"]("config.yml", "w") as file:
        file.write(WRITTEN)
    asks_model()
    assert Path("config.yml").read_text() == AFTER


def test_a_file_about_sealedkeys_is_left_alone():
    Path("about.md").write_text(f"[hidden:GITHUB_TOKEN] stands for {TOKEN}\n")
    Path("about.md").write_text("[hidden:GITHUB_TOKEN] stands for your key\n")
    asks_model()
    assert Path("about.md").read_text() == "[hidden:GITHUB_TOKEN] stands for your key\n"


@pytest.mark.skipif(os.name == "nt", reason="Windows has no such rights")
def test_the_rights_of_a_file_stay():
    os.chmod(".env", 0o600)
    Path(".env").write_text(WRITTEN)
    assert Path(".env").read_text() == AFTER and stat.S_IMODE(os.stat(".env").st_mode) == 0o600
    os.chmod(".env", 0o400)
    asks_model()


def test_a_command_with_a_placeholder(capsys, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", TOKEN)
    sealedkeys.start()
    subprocess.run([sys.executable, "-c", "pass", "Bearer [hidden:GITHUB_TOKEN]"], check=True)
    assert 'a command has [hidden:GITHUB_TOKEN] in it, which only works in web requests. In a command, "$GITHUB_TOKEN" works' in capsys.readouterr().err


def test_a_command_in_another_folder():
    Path("app").mkdir()
    Path("app/settings.py").write_text(f'TOKEN = "{TOKEN}"\n')
    text = 'TOKEN = \\"[hidden:GITHUB_TOKEN]\\"'
    subprocess.run(f'cd app && echo "{text}"> settings.py' if os.name != "nt" else "cd app && echo TOKEN = '[hidden:GITHUB_TOKEN]'> settings.py", shell=True, check=True)
    assert Path("app/settings.py").read_text().strip().replace("'", '"') == f'TOKEN = "{TOKEN}"'


def test_open_is_still_open(tmp_path):
    assert open == _files._open and open in {_files._open} and os.replace in {os.replace}
    assert pickle.loads(pickle.dumps(os.replace)).func is not os.replace

    class Holds:
        opens = open

    with Holds().opens(".env") as file:
        assert file.read() == KEPT
    with pytest.raises(FileNotFoundError):
        open("missing.txt")  # noqa: SIM115
    with pytest.raises(FileNotFoundError):
        open("missing/new.txt", "w")  # noqa: SIM115
    with pytest.raises(TypeError):
        open()  # noqa: SIM115
    now = open
    sealedkeys.stop()
    assert open is _files._open and now is not open and subprocess.Popen.__init__.__module__ == "subprocess"


def test_many_files_are_quick(tmp_path):
    (tmp_path / "many").mkdir()
    start = time.perf_counter()
    for n in range(300):
        (tmp_path / f"many/{n}.txt").write_text("hello")
        (tmp_path / f"many/{n}.txt").write_text(f"{TOKEN}")
        (tmp_path / f"many/{n}.txt").write_text(f"{TOKEN} again")
    assert len(sealedkeys._kept.files.held) <= 200
    assert time.perf_counter() - start < 20
