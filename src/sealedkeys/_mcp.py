"""sealedkeys mcp: stands between an app and an MCP server, and takes the secrets out of what the server answers."""

from __future__ import annotations

import json
import shutil
import signal
import subprocess
import sys
import threading
from typing import IO, Any

from . import _usage
from ._guard import Guard, dump

HELP = """sealedkeys mcp <command>   start an MCP server, and take the secrets out of what it answers

Put it in front of the command in the settings of your app, such as Cursor or Claude Desktop:

  "database": {"command": "sealedkeys", "args": ["mcp", "npx", "-y", "some-database-server"]}

--personal   also hide email addresses, phone numbers and card numbers"""


def clean(guard: Guard, line: bytes) -> bytes:
    """One line is one message. A message that can't be checked isn't passed on."""
    message: Any = None
    try:
        text = line.decode()
        guard.refresh()
        try:
            message = json.loads(text)
        except ValueError:  # not a message, but something the server prints
            return guard.scrub(text)[0].encode()
        new, hits = guard.scrub(text)
        if not hits:
            return line
        after = json.loads(new)
        result, before = (m.get("result") if isinstance(m, dict) else None for m in (after, message))
        if isinstance(result, dict) and isinstance(before, dict):
            if "nextCursor" in before:  # the app has to send this back as it is
                result["nextCursor"] = before["nextCursor"]
            if isinstance(result.get("content"), list):
                names = ", ".join(dict.fromkeys(hits))
                result["content"].append(
                    {"type": "text", "text": f"\n(sealedkeys hid {names}. Text like [hidden:NAME] stands for a value you can't see. Don't try to get the value.)"}
                )
        return dump(after).encode() + b"\n"
    except Exception as e:  # noqa: BLE001, what wasn't checked must not go on
        print(f"sealedkeys  couldn't check a message of this MCP server ({type(e).__name__}), so it was not passed on", file=sys.stderr)
        if not isinstance(message, dict) or "id" not in message:
            return b""
        error = {"code": -32603, "message": "sealedkeys couldn't check this answer, so it was not passed on"}
        return json.dumps({"jsonrpc": "2.0", "id": message["id"], "error": error}).encode() + b"\n"


def _pass_on(guard: Guard, source: IO[bytes], to: IO[bytes], child: subprocess.Popen[bytes]) -> None:
    try:
        for line in source:
            to.write(clean(guard, line))
            to.flush()
    except (OSError, ValueError):  # the app is gone
        child.terminate()


def main(args: list[str]) -> int:
    guard = Guard(quiet=True)
    while args and args[0] == "--personal":
        guard.personal, args = True, args[1:]
    if not args or args[0] in ("-h", "--help"):
        print(HELP)
        return 0 if args else 2
    guard.refresh()
    guard.scrub(" ".join(args))  # a password in the command is one to look out for
    program = shutil.which(args[0])
    if program is None:
        print(f"sealedkeys  can't find the program {args[0]}", file=sys.stderr)
        return 127
    child = subprocess.Popen([program, *args[1:]], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert child.stdout and child.stderr
    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGTERM, lambda *_: child.terminate())
    _usage.count({"mcp": 1})
    log = threading.Thread(target=_pass_on, args=(guard, child.stderr, sys.stderr.buffer, child), daemon=True)
    log.start()
    try:
        _pass_on(guard, child.stdout, sys.stdout.buffer, child)
        code = child.wait()
        log.join(1)
    except KeyboardInterrupt:
        child.terminate()
        code = 130
    return code if code >= 0 else 128 - code
