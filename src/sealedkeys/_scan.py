"""sealedkeys scan: where a secret already is. In files, in old versions that Git keeps, and in what coding agents have read."""

from __future__ import annotations

import contextlib
import os
import re
import subprocess
import sys
import time
from collections.abc import Iterable, Iterator
from datetime import date
from pathlib import Path

from ._guard import Guard
from ._judge import EXAMPLE
from ._secrets import ENV_FILES, SHAPES, from_setting, read_env_file

SKIP = {".git", ".hg", ".venv", "venv", "env", "node_modules", "__pycache__", ".mypy_cache", ".ruff_cache", ".pytest_cache", ".tox"}
HELP = """sealedkeys scan [folder]     find files that hold a secret
sealedkeys scan --history    find secrets in old versions of the files, which Git keeps
sealedkeys scan --sessions   find your keys in what Claude Code, Codex, Copilot CLI, Gemini CLI, OpenCode and Qwen Code have kept of your sessions

It prints names and places, never values."""
NEW_KEY = "If a key was shared, get a new one."


def _files(place: Path, left_out: list[Path]) -> Iterator[Path]:
    if place.is_file():
        yield place
        return
    for folder, inside, names in os.walk(place):
        inside[:] = sorted(name for name in inside if name not in SKIP)
        for name in sorted(names):
            if name in ENV_FILES:  # that's where secrets belong
                left_out.append(Path(folder, name))
            else:
                yield Path(folder, name)


def _git(folder: Path, *command: str) -> int:
    try:
        return subprocess.run(["git", "-C", str(folder), *command], capture_output=True, check=False).returncode
    except OSError:
        return -1


def _shown(names: Iterable[str]) -> list[str]:
    """FOUND_PASSWORD_7 is only what it is called in here."""
    return list(dict.fromkeys(re.sub(r"_\d+$", "", name.removeprefix("FOUND_")) if name.startswith("FOUND_") else name for name in names))


def _plural(count: int, word: str) -> str:
    return f"{count} {word}{'s' * (count != 1)}"


def files(place: Path) -> int:
    """Print each line that holds a secret, by name only. Returns how many problems there are."""
    guard = Guard(quiet=True)
    guard.refresh()
    checked = problems = 0
    left_out: list[Path] = []
    for path in _files(place, left_out):
        try:
            if path.stat().st_size > 5_000_000:
                continue
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        checked += 1
        found = guard.scrub(text)[1]
        for number, line in enumerate(text.splitlines() if found else [], 1):
            names = guard.scrub(line)[1]
            if names:
                problems += 1
                found = [name for name in found if name not in names]
                print(f"{path}:{number}  {', '.join(_shown(names))}")
        if found:  # it runs over several lines, like a private key
            problems += 1
            print(f"{path}  {', '.join(_shown(found))}")
    for path in left_out:
        if not any(from_setting(*line) for line in read_env_file(path)):  # some teams share one with only harmless settings
            continue
        if _git(path.parent, "ls-files", "--error-unmatch", path.name) == 0:
            problems += 1
            print(f"{path}  is in Git with keys in it. Type `git rm --cached {path.name}` in its folder, and add {path.name} to .gitignore.")
        elif _git(path.parent, "check-ignore", "-q", path.name) == 1:
            problems += 1
            print(f"{path}  isn't ignored by Git, so it could end up online. Add {path.name} to .gitignore.")
    print(f"Checked {_plural(checked, 'file')}: " + (f"{problems} to look at. {NEW_KEY}" if problems else "no secrets found."))
    if left_out:
        print(f"It didn't look inside {_plural(len(left_out), '.env file')}, because keys belong there.")
    return problems


def _versions(folder: Path) -> Iterator[tuple[str, str, str]]:
    """What each commit added to each file, the newest first, as (commit and day, file, text)."""
    command = [
        "git",
        "-C",
        str(folder),
        "-c",
        "core.quotePath=false",
        "log",
        "--all",
        "-p",
        "-U0",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--format=%x00%h (%as)",
        "--",
        ".",
    ]
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as git:
        assert git.stdout
        commit = path = ""
        added: list[str] = []
        head = True
        for raw in git.stdout:
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            if line[:1] == "\0" or line.startswith("diff --git "):
                if added:
                    yield commit, path, "\n".join(added)
                added, head = [], True
                commit = line[1:] if line[:1] == "\0" else commit
            elif head and line.startswith("+++ "):
                path = line[4:].removeprefix("b/").rstrip("\t")
            elif line.startswith("@@"):
                head = False
            elif not head and line[:1] == "+" and len(line) < 1_000_000:
                added.append(line[1:])
        if added:
            yield commit, path, "\n".join(added)


def history(folder: Path) -> int:
    if _git(folder, "rev-parse", "--is-inside-work-tree") != 0:
        sys.exit(f"{folder} isn't in a Git repository.")
    guard = Guard(quiet=True)
    guard.refresh()
    commits = set()
    found: dict[tuple[str, str], str] = {}
    told = time.monotonic()
    for commit, path, text in _versions(folder):
        commits.add(commit)
        if time.monotonic() > told + 10:
            told = time.monotonic()
            print(f"{_plural(len(commits), 'commit')} so far, back to {commit}", file=sys.stderr)
        for name in _shown(guard.scrub(text)[1]):
            found[path, name] = commit  # the last one is the oldest
    for (path, name), commit in found.items():
        print(f"{path}  {name}  since {commit}")
    print(
        f"Checked {_plural(len(commits), 'commit')}: "
        + ("Git keeps these also after you take them out of the file. If anyone else has a copy of this repository, get new keys." if found else "no secrets found.")
    )
    return len(found)


def _logs(place: Path) -> Iterator[tuple[float, Iterable[str]]]:
    """When each session last changed, and what is in it."""
    for path in sorted(place.rglob("*.jsonl")):
        try:
            with path.open(encoding="utf-8", errors="replace") as lines:
                yield path.stat().st_mtime, lines
        except OSError:
            continue


def _database(file: Path) -> Iterator[tuple[float, Iterable[str]]]:
    """The same from OpenCode, which has one database for all sessions."""
    if not file.is_file():
        return
    import sqlite3

    with contextlib.closing(sqlite3.connect(f"{file.as_uri()}?mode=ro", uri=True)) as database:
        database.text_factory = lambda data: data.decode("utf-8", "replace")
        changed: dict[str, float] = {}
        tables = []
        for table in ("part", "session_message", "session_part"):  # the first is from version 1, the others from version 2
            with contextlib.suppress(sqlite3.Error):
                for session, last in database.execute(f"select session_id, max(time_updated) from {table} group by session_id"):
                    changed[session] = max(changed.get(session, 0), last / 1000)
                tables.append(table)
        for session, last in changed.items():
            yield last, (str(row[0]) for table in tables for row in database.execute(f"select data from {table} where session_id = ?", (session,)))


def sessions() -> int:
    """These agents keep every session in a file, with all they have read."""
    guard = Guard(quiet=True)
    guard.refresh()
    checked = problems = 0
    for agent, place in (
        ("Claude Code", Path(os.environ.get("CLAUDE_CONFIG_DIR") or "~/.claude").expanduser() / "projects"),
        ("Codex", Path(os.environ.get("CODEX_HOME") or "~/.codex").expanduser()),
        ("Gemini CLI", Path(os.environ.get("GEMINI_CLI_HOME") or "~").expanduser() / ".gemini" / "tmp"),
        ("OpenCode", Path(os.environ.get("XDG_DATA_HOME") or "~/.local/share").expanduser() / "opencode" / "opencode.db"),
        ("Copilot CLI", Path(os.environ.get("COPILOT_HOME") or "~/.copilot").expanduser() / "session-state"),
        ("Qwen Code", Path(os.environ.get("QWEN_HOME") or "~/.qwen").expanduser() / "projects"),
    ):
        seen: dict[str, list[float]] = {}
        for changed, lines in _database(place) if place.suffix == ".db" else _logs(place):
            names: set[str] = set()
            for line in lines:
                names.update(guard.names(line))
                kinds = {str(match.lastgroup) for match in SHAPES.finditer(line) if match.group() not in guard.values and not EXAMPLE.search(match.group())}
                names.update(f"a key that looks like {kind}" for kind in kinds)
            checked += 1
            for name in names:
                seen.setdefault(name, []).append(changed)
        for name, times in sorted(seen.items(), key=lambda item: (item[0].startswith("a key "), item[0])):
            problems += 1
            print(f"{agent} has seen {name} in {_plural(len(times), 'session')}, last on {date.fromtimestamp(max(times))}")
    print(
        f"Checked {_plural(checked, 'session')}: "
        + (
            "what an agent has seen normally also went to the company that runs the model. If that worries you, get new keys. `sealedkeys setup claude` keeps the next ones out."
            if problems
            else "no secrets found."
        )
    )
    return problems


def main(args: list[str]) -> int:
    if args in (["-h"], ["--help"]):
        print(HELP)
        sys.exit()
    if args == ["--sessions"]:
        return sessions()
    past = "--history" in args
    args = [arg for arg in args if arg != "--history"]
    if len(args) > 1 or args[:1] and args[0].startswith("-"):
        sys.exit(HELP)
    place = Path(args[0] if args else ".")
    if not place.exists():
        sys.exit(f"{place} doesn't exist.")
    return history(place if place.is_dir() else place.parent) if past else files(place)
