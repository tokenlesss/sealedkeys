"""Puts a key back into the file it was in.

An agent only knows the placeholder. When it writes a file such as .env again, it writes the placeholder into it, and the
real key would be gone. So this remembers which keys a file holds before it changes, and puts them back afterwards. A key
goes into no other file.
"""

from __future__ import annotations

import io
import os
import re
import stat
import time
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ._guard import Guard

LARGEST = 1_000_000  # bytes of a file that it looks into
MOST = 200  # files that it remembers
# What a program shows or records. sealedkeys itself puts placeholders in there, and those have to stay.
_RECORD = re.compile(r"\.(?:log|out|jsonl|ndjson|ipynb|html?|har)(?:\.\d+)?$|[/\\](?:logs?|__marimo__|\.ipynb_checkpoints)[/\\]", re.IGNORECASE)
_SETTINGS = re.compile(r"(?:^|[/\\])(?:\.env[^/\\]*|\.streamlit[/\\]secrets\.toml)$")
_CD = re.compile(r"""\bcd\s+(?:"([^"]+)"|'([^']+)'|([^\s;&|]+))""")
_open = io.open  # the real one, because start() puts another in its place


def _look(path: str) -> tuple[int, int] | None:
    """When a file changed and how long it is, if it is one to look into."""
    try:
        now = os.stat(path)
    except (OSError, ValueError):
        return None
    return (now.st_mtime_ns, now.st_size) if stat.S_ISREG(now.st_mode) and 0 < now.st_size <= LARGEST else None


def _read(path: str) -> str:
    try:
        with _open(path, "rb") as file:
            return file.read().decode("utf-8", "surrogateescape")
    except OSError:
        return ""


def near(text: str, at: int) -> str:
    """What stands before a value on its line, such as TOKEN=, to tell two places in a file apart."""
    return text[max(0, at - 16) : at].rsplit("\n", 1)[-1].lstrip()


def _fill(text: str, mark: str, places: dict[str, str]) -> str:
    first = next(iter(places.values()))
    return re.sub(re.escape(mark), lambda match: places.get(near(text, match.start()), first), text)


def _names(marks: list[str]) -> str:
    return ", ".join(mark[8:-1] for mark in marks)


def _short(path: str) -> str:
    return os.path.relpath(path) if path.startswith(os.getcwd() + os.sep) else path


class Files:
    def __init__(self) -> None:
        self.held: dict[str, dict[str, dict[str, str]]] = {}  # file: placeholder: what stands before it: what was in its place
        self.cleaned: set[str] = set()  # placeholders that the program itself asked for with scrub(), maybe to clean a file
        self._seen: dict[str, tuple[int, int]] = {}  # file: when it was last found in order

    def __getstate__(self) -> dict[str, Any]:  # for a process that the program starts, while another thread may change these
        return {"held": dict(self.held), "cleaned": set(self.cleaned), "_seen": dict(self._seen)}

    def remember(self, guard: Guard, path: str) -> None:
        """This file is about to change, or may be."""
        if not guard.secrets or (_RECORD.search(path) and not _SETTINGS.search(path)):
            return
        with guard.lock:
            self.mend(guard, path)  # first, because it may still have the placeholders of the last time
            if _look(path) is None:
                return  # gone, or emptied just now, so what it held before still counts
            held = guard.written(_read(path))
            self.held.pop(path, None)
            if held:
                self.held[path] = held  # at the end, so that the oldest is first
                if len(self.held) > MOST:
                    self._seen.pop(gone := next(iter(self.held)), None)
                    del self.held[gone]

    def mend(self, guard: Guard, path: str) -> None:
        now = _look(path) if path in self.held else None
        if now is None or self._seen.get(path) == now:
            return
        with guard.lock:
            text, held = _read(path), self.held.get(path, {})
            if not _SETTINGS.search(path) and (left := [mark for mark in held if mark in self.cleaned and mark in text]):
                held = {mark: places for mark, places in held.items() if mark not in self.cleaned}
                guard.say(f"left {_names(left)} as a placeholder in {_short(path)}, because your program uses scrub()")
            if any(mark in text for mark in held):
                if abs(time.time_ns() - now[0]) < 50_000_000:  # someone may still be writing it
                    time.sleep(0.05)
                    text = _read(path)
                back = [mark for mark in held if mark in text]
                for mark in back:
                    text = _fill(text, mark, held[mark])
                try:
                    with _open(path, "r+b") as file:
                        file.write(text.encode("utf-8", "surrogateescape"))
                        file.truncate()
                except OSError:
                    guard.say(f"can't put {_names(back)} back into {_short(path)}, which has the placeholder now")
                else:
                    guard.say(f"put {_names(back)} back into {_short(path)}")
                    guard.feature("files")
                now = _look(path)
            if now is not None:
                self._seen[path] = now

    def mend_all(self, guard: Guard) -> None:
        for path in list(self.held):
            self.mend(guard, path)

    def in_command(self, guard: Guard, text: str, folder: str) -> None:
        """A command may write the files it names."""
        folders = [folder, *(os.path.join(folder, os.path.expanduser(a or b or c)) for a, b, c in _CD.findall(text))]
        for word in list(dict.fromkeys(re.split(r"""[\s"'`<>|;&()=,]+""", text)))[:300]:
            if word and len(word) < 300:
                for start in folders:
                    path = os.path.abspath(os.path.join(start, os.path.expanduser(word)))
                    if _look(path) is not None:
                        self.remember(guard, path)
