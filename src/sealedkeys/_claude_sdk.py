"""The Claude Agent SDK. It starts Claude Code, a program of its own that reads files, runs commands and calls the model, where the rest of
sealedkeys doesn't see it. So the same checks as in `sealedkeys setup claude` go along as hooks, which Claude Code asks this program about."""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from typing import Any

from . import _agents, _hooks
from ._guard import Guard, Leak

_WHERE = "Claude Code"
_PROMPTS = ("--system-prompt", "--append-system-prompt")


def _clean(guard: Guard, value: Any) -> Any:
    if isinstance(value, str):
        value, names = guard.scrub(value)
        for name in dict.fromkeys(names):
            guard.note("hid", name, _WHERE)
    elif isinstance(value, dict) and value.get("type") != "base64":  # not in a picture
        return {key: _clean(guard, inside) for key, inside in value.items()}
    elif isinstance(value, list):
        return [_clean(guard, inside) for inside in value]
    return value


def _clean_line(guard: Guard, line: str) -> str:
    """One message to Claude Code. A key has to stay in some of them, such as in what goes back into a file."""
    try:
        data = json.loads(line)
    except ValueError:
        return line
    guard.refresh()
    inside = data.get("message") if data.get("type") == "user" else data.get("request") or (data.get("response") or {}).get("response")
    if not isinstance(inside, dict):
        return line
    if data["type"] == "user":
        inside["content"] = _clean(guard, inside.get("content"))
    elif isinstance(inside.get("agents"), dict):
        for agent in inside["agents"].values():
            agent.update({key: _clean(guard, agent[key]) for key in ("description", "prompt") if key in agent})
    elif "mcp_response" in inside:  # from a tool in this program
        inside["mcp_response"] = _clean(guard, inside["mcp_response"])
    elif isinstance(extra := inside.get("hookSpecificOutput"), dict) and "additionalContext" in extra:
        extra["additionalContext"] = _clean(guard, extra["additionalContext"])
    else:
        return line
    return json.dumps(data) + "\n"


def _hook(asks: bool, copy_of: str) -> Callable[..., Any]:
    async def look(event: dict[str, Any], tool_use_id: str | None, context: Any) -> dict[str, Any]:
        guard = _hooks.current()
        if guard is None:
            return {}
        try:
            return _agents.Inside(guard, event, asks, copy_of).answer()
        except Exception as e:  # noqa: BLE001, a result that wasn't checked must not go on
            answer = _agents.stop(f"couldn't check this ({type(e).__name__}), so it stopped Claude.")
            return answer | ({"decision": "block", "reason": answer["stopReason"]} if event.get("hook_event_name") == "PreCompact" else {})

    return look


def patch_query(module: Any) -> None:
    def make(original: Any) -> Any:
        def __init__(self: Any, *args: Any, **kw: Any) -> None:
            original(self, *args, **kw)
            guard = _hooks.current()
            if guard is None:
                return
            if "on_failure" not in sys.modules["claude_agent_sdk.types"].HookMatcher.__dataclass_fields__:
                raise Leak("This claude-agent-sdk is too old for sealedkeys to keep your keys out of Claude Code. Update it: pip install -U claude-agent-sdk")
            guard.feature("claude_sdk")
            options = getattr(getattr(self, "transport", None), "_options", None)
            copy_of = (options.resume or "*") if getattr(options, "fork_session", False) else ""  # which conversation it goes on with, in a new file
            look = _hook(getattr(self, "can_use_tool", None) is not None, copy_of)
            ours = {event: [{"matcher": tools or None, "hooks": [look], "on_failure": "block"}] for event, tools in _agents.EVENTS["claude"].items() if event != "SessionStart"}
            self.hooks = {event: [*ours.get(event, ()), *self.hooks.get(event, ())] for event in (*ours, *(e for e in self.hooks if e not in ours))}

        return __init__

    _hooks.replace(module.Query, "__init__", make)


def patch_transport(module: Any) -> None:
    def make_write(original: Any) -> Any:
        async def write(self: Any, data: str) -> None:
            guard = _hooks.current()
            await original(self, data if guard is None else _clean_line(guard, data))

        return write

    def make_command(original: Any) -> Any:
        def _build_command(self: Any) -> list[str]:
            words, guard = original(self), _hooks.current()
            if guard is None:
                return words
            guard.refresh()
            for at, word in enumerate(words):
                if word.startswith(tuple(f"{flag}=" for flag in _PROMPTS)) or (at and words[at - 1] in _PROMPTS):
                    words[at] = _clean(guard, word)
            return words

        return _build_command

    _hooks.replace(module.SubprocessCLITransport, "write", make_write)
    _hooks.replace(module.SubprocessCLITransport, "_build_command", make_command)
