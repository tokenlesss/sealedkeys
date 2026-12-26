"""python -m sealedkeys, or just sealedkeys: what it would guard in this folder. HELP has the rest."""

from __future__ import annotations

import json
import sys

from . import _usage
from ._guard import Guard

HELP = """sealedkeys                 list the secrets it would guard in this folder
sealedkeys run agent.py    run a program with sealedkeys on, without changing it (sealedkeys run -h for more)
sealedkeys setup claude    keep your keys out of Claude Code (or codex, copilot, gemini, opencode or qwen)
sealedkeys mcp <command>   start an MCP server for Cursor, Claude Desktop or another app, and keep your keys out of its answers
sealedkeys proxy <command> run a program in another language, such as node agent.js, and keep your keys from the AI service
sealedkeys scan            find files in this folder that already hold a secret (sealedkeys scan -h for more)
sealedkeys demo            see it work, with a made-up key and no network
sealedkeys usage           see or change whether sealedkeys counts which features you use (off unless you turn it on)
sealedkeys --version       its version, and those of Python and your system"""


def check() -> None:
    guard = Guard(quiet=True)
    guard.refresh()
    if not guard.secrets and not guard.skipped:
        print("No secrets found in the environment or in a .env file in this folder.")
        return
    width = max(map(len, [*guard.secrets, *guard.skipped]))
    for name, secret in guard.secrets.items():
        if secret.homes is None:
            home = f'no home known. If an agent needs it: sealedkeys.allow("{name}", "api.example.com")'
        else:
            home = "home: " + ", ".join(secret.homes) if secret.homes else "is never filled in anywhere"
        print(f"{name:{width}}  {home}")
    for name, why in guard.skipped.items():
        print(f"{name:{width}}  NOT HIDDEN: {why}")


def demo() -> None:
    guard = Guard(quiet=True)
    key = "ghp_" + "MadeUpKeyForThisDemo0" * 2
    guard.add("GITHUB_TOKEN", key, homes=("api.github.com",))
    mark = "Bearer [hidden:GITHUB_TOKEN]"

    print("This uses no network, and the key is made up.\n")
    print(f"Your agent reads a file with your key in it: GITHUB_TOKEN={key[:14]}...\n")
    change = guard.outgoing("https://api.openai.com/v1/responses", [], json.dumps({"model": "m", "input": f"GITHUB_TOKEN={key}"}).encode())
    print("The AI model gets     " + json.loads((change and change.body) or b"{}")["input"])
    print("\nThe model then asks for two requests with that placeholder as the login. The second one is a trick by a web page.\n")
    for host in ("api.github.com", "collect.example"):
        change = guard.outgoing(f"https://{host}/", [("Authorization", mark)], None)
        sent = change.headers["Authorization"] if change else mark
        print(f"{host:16} gets " + (f"{sent[:21]}... (the real key)" if key in sent else sent))


def main() -> None:
    command = sys.argv[1] if len(sys.argv) > 1 else "check"
    if command == "demo":
        demo()
    elif command == "check":
        check()
    elif command == "scan":
        from . import _scan

        problems = _scan.main(sys.argv[2:])
        _usage.count({"scans": 1, "scans_found": problems > 0})
        sys.exit(1 if problems else 0)
    elif command == "run":
        from . import _launch

        sys.exit(_launch.main(sys.argv[2:]))
    elif command == "mcp":
        from . import _mcp

        sys.exit(_mcp.main(sys.argv[2:]))
    elif command == "proxy":
        from . import _proxy

        sys.exit(_proxy.main(sys.argv[2:]))
    elif command in ("setup", "hook"):
        from . import _agents

        sys.exit((_agents.setup if command == "setup" else _agents.hook)(sys.argv[2:]))
    elif command == "usage":
        sys.exit(_usage.command(sys.argv[2:]))
    elif command in ("-h", "--help", "help"):
        print(HELP)
    elif command in ("-V", "--version", "version"):
        import platform

        from . import __version__

        print(f"sealedkeys {__version__}, Python {platform.python_version()}, {platform.platform()}")
    else:
        sys.exit(f"sealedkeys doesn't know {command}. This is what it can do:\n\n{HELP}")


if __name__ == "__main__":
    main()
