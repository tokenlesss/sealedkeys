"""sealedkeys inside Claude Code, Codex, Copilot CLI, Gemini CLI, OpenCode and Qwen Code: `sealedkeys setup claude`.

The agent runs `sealedkeys hook` for every prompt, before a tool runs and after it. Each time it's a new process that
knows only the event and the secrets of the project, so there is nothing to keep in step. OpenCode does it through
_opencode.js, which can change a whole request before it goes to the model.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterable, Iterator
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import _secrets, _usage
from ._guard import MARK, Guard, _is_local, dump

AGENTS = {"claude": "Claude Code", "codex": "Codex", "gemini": "Gemini CLI", "opencode": "OpenCode", "copilot": "Copilot CLI", "qwen": "Qwen Code"}
_PLACES = {  # in the project; the variable that moves the person's own settings, where those are, and the file there
    "claude": (".claude/settings.local.json", "CLAUDE_CONFIG_DIR", "~/.claude", "settings.json"),
    "codex": (".codex/hooks.json", "CODEX_HOME", "~/.codex", "hooks.json"),
    "gemini": (".gemini/settings.json", "GEMINI_CLI_HOME", "~", ".gemini/settings.json"),
    "opencode": (".opencode/plugins/sealedkeys.js", "XDG_CONFIG_HOME", "~/.config", "opencode/plugins/sealedkeys.js"),
    "copilot": (".github/copilot/settings.local.json", "COPILOT_HOME", "~/.copilot", "settings.json"),
    "qwen": (".qwen/settings.json", "QWEN_HOME", "~/.qwen", "settings.json"),
}
EVENTS = {
    "claude": {
        "UserPromptSubmit": "",
        "PreToolUse": "Bash|PowerShell|Monitor|Write|Edit|NotebookEdit",
        "PostToolUse": "*",
        "PostToolBatch": "",
        "PreCompact": "",
        "SessionStart": "fork",
    },
    "codex": {"UserPromptSubmit": "", "PreToolUse": "Bash|apply_patch", "PostToolUse": "*", "Stop": ""},
    "gemini": {"BeforeAgent": "", "BeforeTool": "^(?:run_shell_command|write_file|replace)$", "AfterTool": ""},
    "copilot": {"userPromptTransformed": "", "preToolUse": "bash|powershell|create|edit|str_replace_editor|apply_patch", "postToolUse": "", "agentStop": ""},
    "qwen": {"UserPromptSubmit": "", "PreToolUse": "^(?:run_shell_command|monitor|write_file|edit|notebook_edit)$", "PostToolUse": "", "PostToolBatch": "", "PreCompact": ""},
}
_SAME = {  # what the others call them
    "BeforeAgent": "UserPromptSubmit",
    "BeforeTool": "PreToolUse",
    "AfterTool": "PostToolUse",
    **dict.fromkeys(("run_shell_command", "bash", "shell"), "Bash"),
    "powershell": "PowerShell",
    "monitor": "Monitor",
}
_FILE_KEYS = ("file_path", "notebook_path", "filePath", "path")
_IN_PATCH = re.compile(r"^\*\*\* (?:(?:Add|Update|Delete) File|Move to): (.+?)\s*$", re.MULTILINE)
_LONGEST = 120  # seconds that Gemini CLI and Copilot CLI wait. After that it goes on without the hook, so the hook has to end before.
_SUGGESTIONS = "enableFollowupSuggestions"  # a setting of Qwen Code
_SWITCHED_OFF = f"sealedkeys also set ui.{_SUGGESTIONS} to false"
_QWEN_WAITS = {"PostToolBatch": 15}  # and 60 for the others, whatever the settings say
_OLDEST_CLAUDE = (2, 1, 295)  # the first one that can hide a tool's result and refuse to go on when a hook fails
_ANYWAY = "send anyway"
_WENT_BACK = "went back"
_LOOK_BACK = 5_000_000  # bytes of a session, which is more than one turn mostly has
_COMMANDS = ("Bash", "PowerShell", "Monitor")
_NOTE = "sealedkeys hid {}. Text like [hidden:NAME] stands for a value you can't see. Don't try to get the value. To edit such a file, pick only other text to replace."
_URL = re.compile(r"\b(?:https?|wss?|ftp)://[^\s\"'|;&<>)\\]+")
_SENDS = re.compile(r"(?<![\w./-])(?:curl|wget|nc|ncat|scp|rsync|sftp|ftp|telnet|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)(?![\w-])", re.IGNORECASE)
_ENV_FILE = re.compile(r"[^\s\"'=<>|;&@()]*\.env(?:rc|\.[\w.-]+)?(?![\w.-])")
_LOADS_ENV_FILE = re.compile(r"(?:^|(?<=[\s;&|(]))(?:\.|source)\s+[\"']?[^\s\"';&|]*\.env[\w.-]*")
_STOPPED = re.compile(rb"sealedkeys stopped \w+, because a command failed and its output shows ([A-Z][A-Z0-9_]*(?:, [A-Z][A-Z0-9_]*)*)\.")
_EXAMPLE = re.compile(r"example|sample|template|dist", re.IGNORECASE)


class SetupError(Exception):
    """Why the setup can't go on, in words for the person."""


# One event


class _Event:
    anyway = True  # the person may send a key on purpose
    way_on = "Go back to your message with /rewind, and ask {agent} to end that command with `|| true`. Then sealedkeys can hide it."

    def __init__(self, agent: str, event: dict[str, Any], allowed: dict[str, tuple[str, ...]], personal: bool) -> None:
        self.agent = agent
        self.read(event)
        self.guard = Guard(quiet=True)
        self.guard.personal, self.guard.allowed = personal, allowed
        for folder in dict.fromkeys((Path(os.environ.get("CLAUDE_PROJECT_DIR") or self.folder), self.folder)):
            try:
                os.chdir(folder)
            except OSError:
                continue
            self.guard.refresh()
        self.learn()

    def read(self, event: dict[str, Any]) -> None:
        if self.agent == "claude" and "timestamp" in event and "transcript_path" not in event:
            self.agent = "copilot"  # it also runs the hooks that are meant for Claude Code
        if self.agent == "copilot":
            event = _from_copilot(event)
        self.event = event
        self.event_name, tool = str(event.get("hook_event_name")), str(event.get("tool_name"))
        self.kind, self.tool = _SAME.get(self.event_name, self.event_name), _SAME.get(tool, tool)
        given = event.get("tool_input")
        self.given: dict[str, Any] = given if isinstance(given, dict) else {}
        self.folder = Path(event.get("cwd") or ".")

    def learn(self) -> None:
        self.files = {file.name: self.add_file(file) for file in self.env_files()}
        self.known = self.guard.named

    def env_files(self) -> list[Path]:
        """The .env files this tool call names, such as the one in another folder that is about to be read."""
        given = [call.get("tool_input") or {} for call in self.event.get("tool_calls") or []] + [self.given]
        given += [{"": self.event.get("prompt")}, dict(enumerate(_strings(self.event.get("pieces"))))]
        text = "\n".join(value for values in given for value in values.values() if isinstance(value, str) and len(value) < 20_000)
        return self.named_in(text, self.event.get("files") or [])

    def named_in(self, text: str, more: list[str] | None = None) -> list[Path]:
        names = dict.fromkeys(_ENV_FILE.findall(text) + (more or []))
        files = (self.path(name) for name in names if not _EXAMPLE.search(name))
        return [file for file in files if file.is_file()]

    def path(self, name: str) -> Path:
        return self.folder / os.path.expanduser(name)

    def add_file(self, file: Path) -> set[str]:
        """Learn the secrets in a .env file. Returns their names."""
        found = set()
        for name, value in _secrets.read_env_file(file):
            secret = _secrets.from_setting(name, value)
            if secret and not _secrets.weak(secret[1]):
                found.add(self.guard.add(*secret, homes=_secrets.homes_for(name, secret[1])).name)
        return found

    def clean(self, value: Any, hits: list[str]) -> Any:
        """The same thing, in the same shape, without secrets."""
        if isinstance(value, str):
            value, found = self.guard.scrub(value)
            hits += found
        elif isinstance(value, dict):
            return {key: self.clean(inside, hits) for key, inside in value.items()}
        elif isinstance(value, list):
            return [self.clean(inside, hits) for inside in value]
        return value

    def marks(self, text: str) -> list[str]:
        """The placeholders in a text that stand for something, and not ones from a manual."""
        found = re.compile(r"FOUND_\w+|(?:EMAIL|PHONE|CARD)(?:_\d+)?" if self.guard.personal else r"FOUND_\w+")
        return [name for name in dict.fromkeys(MARK.findall(text)) if name in self.guard.secrets or found.fullmatch(name)]

    def answer(self) -> dict[str, Any]:
        if self.kind == "UserPromptSubmit":
            return self.prompt(str(self.event.get("prompt") or ""))
        if self.kind == "PreToolUse" and isinstance(self.given.get("command"), str):
            return self.command(self.given["command"])
        if self.kind == "PreToolUse":
            return self.edit()
        if self.kind == "PostToolUse":
            return self.result(self.event.get("tool_response"))
        if self.kind == "Stop":
            return self.look_back()
        if self.kind == "Message":
            text, hits = self.guard.scrub(str(self.event.get("text")))
            return self.say(hits) | {"modifiedTransformedPrompt": f"{text}\n\n({_NOTE.format(_names(hits))})"} if hits else {}
        if self.kind == "Request":
            return self.request(self.event["pieces"])
        if self.kind == "PostToolBatch":
            return self.last_look(self.event.get("tool_calls"))
        if self.kind == "PreCompact" and (why := self.held_back()):  # a model writes the summary
            return {"decision": "block", "reason": f"sealedkeys: There is no summary now. {why}"}
        if self.kind == "SessionStart" and self.event.get("source") == "fork":
            self.remember_copy()
        return {}

    # What the person says

    def held_back(self) -> str:
        """After last_look stopped the agent, the output is still in the conversation, and goes along with whatever is sent next."""
        if self.agent not in ("claude", "qwen"):
            return ""
        found: list[str] = []
        try:
            lines = _last_turn(self.event.get("transcript_path") or os.devnull, self.agent)
        except FileNotFoundError:  # at the start
            found = self.copied()
        else:
            for line in lines:
                if b'"tool_use"' in line or b'"functionCall"' in line:
                    for file in self.named_in(line.decode("utf-8", "replace")):
                        self.add_file(file)
                    self.known = self.guard.named
                if b"tool_result" in line:
                    found += self.certain("\n\n".join(_sent(line)))
                if b"api-request" not in line and (stopped := _STOPPED.search(line)):  # not in a copy of a whole request
                    found += stopped[1].decode().split(", ")
        if not found:
            return ""
        return f"The conversation still has the output that shows {_names(found)}, and that would go along. {self.back()}"

    def copied(self) -> list[str]:
        """What a copy of a conversation took over. The first message comes before the copy has a file of its own."""
        with contextlib.suppress(OSError):
            return self.about_copy().read_text(encoding="utf-8").split()
        return []

    def remember_copy(self) -> None:
        """`claude --continue --fork-session` starts one. Claude Code says so only now, and it doesn't say of which conversation, just how old that is."""
        file = Path(self.event["transcript_path"])
        if not file.exists() and (names := _stopped(file.parent.glob("*.jsonl"), self.event.get("seconds_since_last_response"))):
            self.about_copy().write_text(" ".join(names), encoding="utf-8")

    def about_copy(self) -> Path:
        return Path(tempfile.gettempdir(), "sealedkeys-" + re.sub(r"[^\w-]", "", str(self.event.get("session_id"))))

    def back(self) -> str:
        return "Go back to before that command with /rewind, or start again with /clear." + self.unseen()

    def unseen(self) -> str:
        return f' sealedkeys can\'t see that you went back, so start your next message with "{_WENT_BACK}".' if self.agent == "claude" else ""

    def prompt(self, text: str) -> dict[str, Any]:
        start = text.lstrip().lower() if self.anyway else ""
        if start.startswith(_ANYWAY):
            return {}
        if not start.startswith(_WENT_BACK) and (why := self.held_back()):
            return self.refuse(f"This message was not sent. {why}")
        found = self.certain(text)
        if found:
            why = f"This message was not sent, because it holds {_names(found)}. Leave that out, and say where the agent can find it, such as in your .env file."
            if self.agent in ("gemini", "qwen") and re.search(r"(?<!\S)@\S", text):  # it has already put the files into the message
                why = f"This message was not sent, because it or a file in it holds {_names(found)}. Write the name of the file without the @. The agent then reads it without the secrets."
        else:
            for name in re.findall(r"(?<!\S)@([^\s\"']+)", text):  # Claude Code puts these files into the message, and no tool runs
                try:
                    file = self.path(name)
                    found = self.certain(file.read_text("utf-8")) if file.stat().st_size < 1_000_000 else []
                except (OSError, ValueError):
                    continue
                if found:
                    why = f"This message was not sent, because {name} holds {_names(found)}. Write its name without the @. The agent then reads it without the secrets."
                    break
            else:
                return {}
        if self.anyway:
            why += f' To send it as it is, start your message with "{_ANYWAY}".'
        return self.refuse(why)

    def refuse(self, why: str) -> dict[str, Any]:
        answer: dict[str, Any] = {"decision": "block", "reason": f"sealedkeys: {why}"}
        if self.agent == "claude":
            answer["hookSpecificOutput"] = {"hookEventName": self.event_name, "suppressOriginalPrompt": True}
        return answer

    def certain(self, text: str) -> list[str]:
        """Secrets that are surely secrets. A line such as password = ... may be what the message is about, so it isn't enough here."""
        found = self.guard.scrub(text)[1]
        return [n for n in found if n in self.known or (n in self.guard.secrets and self._has_shape(self.guard.secrets[n].value))]

    @staticmethod
    def _has_shape(value: str) -> bool:
        return bool(_secrets.SHAPES.search(value) or _secrets.PEM.search(value))

    # What the agent is about to do

    def command(self, text: str) -> dict[str, Any]:
        names = self.marks(text)
        if names and self.tool not in _COMMANDS:  # a patch in Codex
            return self.decide(
                "deny", f"{_marks(names)} is not the real value, which is hidden from you. Leave those lines out of the patch, and use other lines to show the place."
            )
        if names:
            return self.decide("deny", " ".join(self._instead(name) for name in names))
        if self.tool not in _COMMANDS:
            return {}
        sent, where = self._sends(text)
        if not sent:
            return {}
        return self.unknown_place(f"This sends {_names(sent)} to {where}, which isn't known as a place for it.", sent[0], where if "." in where else "the.website")

    def unknown_place(self, why: str, name: str, website: str) -> dict[str, Any]:
        allow = f"sealedkeys setup {self.agent} --allow {name}={website}"
        if self.agent in ("claude", "copilot", "qwen"):
            return self.decide("ask", f"{why} To always allow that, run: {allow}")
        # Codex can't ask from a hook, and Gemini CLI waits for ever when it runs without a person (gemini -p).
        return self.decide("deny", f"{why} Don't look for a way around this. If the person wants it, they can run this and start {AGENTS[self.agent]} again: {allow}")

    def _instead(self, name: str) -> str:
        where = "It is hidden from you."
        if name in os.environ:
            return f'{where} In the command, write "${name}" instead of [hidden:{name}], because the shell has the real value.'
        for file in (self.folder / name for name in _secrets.ENV_FILES):
            if any(name == found for found, _ in _secrets.read_env_file(file)):
                return f'{where} Start the command with `set -a; . ./{file.name}; set +a`, and write "${name}" instead of [hidden:{name}].'
        return f"{where} [hidden:{name}] is not the real value, so the command can't use it. Let the command read the value from the place where it is kept, without printing it."

    def _sends(self, text: str) -> tuple[list[str], str]:
        """The secrets that a command sends to a website that isn't their home, as far as its text tells."""
        hosts = [(urlsplit(url).hostname or "").rstrip(".") for url in _URL.findall(text)]
        away = [host for host in hosts if not _is_local(host)]
        if not away and (hosts or not _SENDS.search(text)):
            return [], ""
        rest = _LOADS_ENV_FILE.sub("", text)
        in_files = {name for file, names in self.files.items() if file in rest for name in names}
        for host in away or ["a website"]:
            sent = []
            for secret in self.guard.secrets.values():
                name = secret.name.removesuffix("_PASSWORD") if secret.name.removesuffix("_PASSWORD") in os.environ else secret.name
                used = re.search(rf"\$\{{?{name}(?!\w)|\$env:{name}(?!\w)|%{name}%", rest, re.IGNORECASE)
                homes = (secret.homes or ()) + self.guard.allowed.get(secret.name, ())
                if (used or secret.name in in_files) and not any(fnmatchcase(host, home) for home in homes):
                    sent.append(secret.name)
            if sent:
                return sent, host
        return [], ""

    def edit(self) -> dict[str, Any]:
        """Put a key back into the file it came from, so that rewriting the file doesn't lose it. It goes into no other file."""
        names = self.marks(json.dumps(self.given))
        if not names:
            return {}
        files = [str(self.given[key]) for key in _FILE_KEYS if self.given.get(key)] or _IN_PATCH.findall(str(self.given.get("patchText")))
        if len(set(files)) > 1:
            return self.decide(
                "deny", f"{_marks(names)} is not the real value, which is hidden from you. Change one file at a time, so that the value goes back into the right file."
            )
        try:
            before = self.path(files[0]).read_text("utf-8")
        except (OSError, ValueError, IndexError):
            before = ""
        self.guard.scrub(before)
        real = [n for n in names if n in self.guard.secrets and self.guard.secrets[n].value in before]
        real = self.sure(real)
        if self.agent == "copilot":  # it would show the model what the hook puts in. What is lost is said after the tool has run.
            why = f"{_marks(real)} is not the real value, which is hidden from you. Leave those lines out, and change only other lines with the edit tool."
            return self.decide("deny", why) if real else {}
        lost = [n for n in names if n not in real]
        output: dict[str, Any] = {"hookEventName": self.event_name}
        if real:
            output["tool_input" if self.agent == "gemini" else "updatedInput"] = {
                k: v if k in _FILE_KEYS else _each(v, lambda text: self.guard.reveal(text, tuple(real))) for k, v in self.given.items()
            }
        if lost:
            output["additionalContext"] = self.lost(lost)
        return {"hookSpecificOutput": output}

    def sure(self, names: list[str]) -> list[str]:
        """Two unnamed values of one kind are numbered in the order they were seen, which can differ here. Never guess."""
        kinds = [re.sub(r"_\d+$", "", n) for n in self.guard.secrets if n not in self.known]
        return [n for n in names if n in self.known or kinds.count(re.sub(r"_\d+$", "", n)) == 1]

    @staticmethod
    def lost(names: list[str]) -> str:
        return f"sealedkeys: the file now has the text {_marks(names)} in it, not the real value, which is hidden from you."

    def decide(self, decision: str, why: str) -> dict[str, Any]:
        if self.agent == "gemini":
            return {"decision": decision, "reason": f"sealedkeys: {why}", "systemMessage": f"sealedkeys: {why}"}
        if self.agent == "copilot":
            return {"permissionDecision": decision, "permissionDecisionReason": f"sealedkeys: {why}"}
        return {"hookSpecificOutput": {"hookEventName": self.event_name, "permissionDecision": decision, "permissionDecisionReason": f"sealedkeys: {why}"}}

    # What the agent gets back

    def result(self, before: Any) -> dict[str, Any]:
        hits: list[str] = []
        if self.agent == "qwen":  # the rest is only for the screen
            before = {"llmContent": (before or {}).get("llmContent")}
        if self.agent == "gemini" and isinstance(before, dict):
            before = _for_the_model(before)
        after = self.clean(before, hits)
        if not hits:
            written = self.marks(json.dumps(self.given)) if self.agent in ("gemini", "copilot") and any(key in self.given for key in _FILE_KEYS) else []
            if not written:
                return {}
            more = {"additionalContext": self.lost(written)}
            return more if self.agent == "copilot" else {"hookSpecificOutput": {"hookEventName": self.event_name, **more}}
        note = _NOTE.format(_names(hits))
        if self.agent == "copilot":
            return self.say(hits) | {"modifiedResult": after, "additionalContext": f"({note})"}
        if self.agent == "gemini":  # it calls every changed result an error
            note = f"This is not an error, the tool has run. {note}"
        if self.agent not in ("claude", "qwen"):
            return {"decision": "block", "reason": f"{after if isinstance(after, str) else json.dumps(after, ensure_ascii=False)}\n\n({note})"}
        return self.told(hits) | {
            "hookSpecificOutput": {"hookEventName": self.event_name, "updatedToolOutput": after, "additionalContext": note},
        }

    def look_back(self) -> dict[str, Any]:
        """Codex and Copilot CLI send some things to the model without asking a hook first. The person has to know if a key was in there."""
        texts: list[str] = []
        for _ in range(20):
            lines = _last_turn(self.event.get("transcript_path") or os.devnull, self.agent)
            if self.agent != "copilot" or any(b'"agentStop"' in line for line in lines):
                break
            time.sleep(0.05)  # it hasn't written everything down yet
        for line in lines:
            with contextlib.suppress(ValueError):
                texts += _sent(line)
        hits = self.guard.scrub("\n\n".join(texts))[1]
        if not hits:
            return {}
        agent = AGENTS[self.agent]
        why = f"{agent} doesn't let sealedkeys clean what a command prints before it is done, or the error message of an MCP server."
        told = f"sealedkeys couldn't keep {_names(hits)} from the model. {why} If that matters, replace it with a new one."
        if self.agent == "codex":
            told += " `sealedkeys proxy -h` shows how to cover this too."
            if _behind_a_proxy():  # which only knows the keys of the project it was started in
                told = f"{_names(hits)} went to `sealedkeys proxy` in what Codex sent. It is cleaned there if you started the proxy in this project. {agent} doesn't let the hooks do that."
        return {"progress": told} if self.agent == "copilot" else {"systemMessage": told}

    def told(self, names: list[str]) -> dict[str, Any]:
        return {"systemMessage": f"sealedkeys hid {_names(names)} from {AGENTS[self.agent].removesuffix(' Code')}"}

    @staticmethod
    def say(names: list[str]) -> dict[str, Any]:
        return {"progress": f"sealedkeys hid {_names(names)} from the model"}

    def request(self, pieces: list[Any]) -> dict[str, Any]:
        """What is about to go to a model, or to be kept, from OpenCode."""
        clean, hits = self.guard.scrub(dump(pieces))
        return {"pieces": json.loads(clean), "hidden": list(dict.fromkeys(hits)), "files": [str(file) for file in self.env_files()]}

    def last_look(self, calls: Any) -> dict[str, Any]:
        """Right before the results go to the model. Claude Code can't change the output of a command that failed, so then the only way to hide it is to stop."""
        results = [call.get("tool_response") for call in calls or []]
        if self.agent == "qwen":  # which can put an error in the place of the last one
            results = [(result or {}).get("response_parts") for result in results]
            hits: list[str] = []
            text = "\n".join(_strings(self.clean([(part.get("functionResponse") or {}).get("response") for part in results.pop() or []] if results else [], hits)))
            if hits and not any(self.certain(json.dumps(result, ensure_ascii=False)) for result in results):
                return {"decision": "block", "stopReason": f"{text}\n\n({_NOTE.format(_names(hits))})"}
        for result in results:
            found = self.certain(result if isinstance(result, str) else json.dumps(result, ensure_ascii=False))
            if found:
                agent = AGENTS[self.agent].removesuffix(" Code")
                why = f"stopped {agent}, because a command failed and its output shows {_names(found)}. That output was not sent."
                return stop(f"{why} {self.way_on.format(agent=agent)}{self.unseen()}")
        return {}


class Inside(_Event):
    """The same inside a program that uses the Claude Agent SDK. It has the program's own guard, which has already cleaned what the program says."""

    anyway = False  # the message may come from anyone
    way_on = "Tell Claude in the system prompt to end commands with `|| true`. Then sealedkeys can hide it."

    def unseen(self) -> str:
        return ""

    def back(self) -> str:
        return "Start a new session."

    def copied(self) -> list[str]:
        file = Path(self.event.get("transcript_path") or "")
        return _stopped(file.parent.glob(f"{self.copy_of}.jsonl")) if self.copy_of else []

    def __init__(self, guard: Guard, event: dict[str, Any], asks: bool, copy_of: str = "") -> None:
        self.agent, self.guard, self.asks, self.copy_of = "claude", guard, asks, copy_of
        self.read(event)
        guard.refresh(self.folder)
        self.learn()

    def unknown_place(self, why: str, name: str, website: str) -> dict[str, Any]:
        return self.decide(
            "ask" if self.asks else "deny", f'{why} Don\'t look for a way around this. To allow it, the program needs this line: sealedkeys.allow("{name}", "{website}")'
        )

    def sure(self, names: list[str]) -> list[str]:
        return names  # the numbers are the same all the time

    def last_look(self, calls: Any) -> dict[str, Any]:
        answer = super().last_look(calls)
        if answer:  # the program only gets an empty result
            self.guard.feature("stopped")
            self.guard.say(answer["stopReason"].removeprefix("sealedkeys "))
        return answer

    def told(self, names: list[str]) -> dict[str, Any]:
        for name in dict.fromkeys(names):
            self.guard.note("hid", name, "Claude Code")
        return {}


def _last_turn(file: str | Path, agent: str, back: int = _LOOK_BACK) -> list[bytes]:
    """What the agent has written down since the last message of the person."""
    lines: list[bytes] = []
    with open(file, "rb") as f:
        f.seek(max(0, os.fstat(f.fileno()).st_size - back))
        for line in f:
            if _is_message(line, agent):
                lines.clear()
            lines.append(line)
    return lines


def _is_message(line: bytes, agent: str) -> bool:
    """Whether this line is a message that went to the model, or a step back in Qwen Code, which starts again from there."""
    if agent not in ("claude", "qwen"):
        return b'"task_started"' in line or b'"user.message"' in line
    if not re.search(rb'"type": ?"user"|"subtype": ?"rewind"', line):
        return False
    with contextlib.suppress(ValueError, AttributeError):
        entry = json.loads(line)
        if agent == "qwen":
            return entry.get("type") == "user" or entry.get("subtype") == "rewind"
        content = (entry.get("message") or {}).get("content")
        kinds = {part.get("type") for part in content if isinstance(part, dict)} if isinstance(content, list) else set()
        return entry.get("type") == "user" and not entry.get("isMeta") and "tool_result" not in kinds
    return False


def _stopped(files: Iterable[Path], seconds: Any = None) -> list[str]:
    """The secrets in conversations of Claude Code that sealedkeys stopped, where nothing was sent since."""
    names: dict[str, None] = {}
    for file in files:
        with contextlib.suppress(OSError):
            if isinstance(seconds, (int, float)) and file.stat().st_mtime < time.time() - seconds - 60:
                continue  # nobody has answered there for longer
            for line in _last_turn(file, "claude", 500_000):
                if b"hook_stopped_continuation" in line and (stopped := _STOPPED.search(line)):
                    names |= dict.fromkeys(stopped[1].decode().split(", "))
    return list(names)


def _for_the_model(response: dict[str, Any]) -> Any:
    """What Gemini CLI would give to the model, as text if it can be. The rest of a result is only for the screen."""
    content, error = response.get("llmContent"), response.get("error")
    parts = content if isinstance(content, list) else [content]
    if all(isinstance(part, str) or (isinstance(part, dict) and isinstance(part.get("text"), str)) for part in parts):
        content = "\n".join(part["text"] if isinstance(part, dict) else str(part) for part in parts)
    if not error:
        return content
    message = error.get("message") if isinstance(error, dict) else error
    return content if isinstance(content, str) and str(message) in content else {"result": content, "error": message}


def _each(value: Any, change: Callable[[str], str]) -> Any:
    """The same thing with every text in it changed."""
    if isinstance(value, dict):
        return {key: _each(inside, change) for key, inside in value.items()}
    if isinstance(value, list):
        return [_each(inside, change) for inside in value]
    return change(value) if isinstance(value, str) else value


def _strings(value: Any) -> list[str]:
    found: list[str] = []
    _each(value, lambda text: found.append(text) or text)  # type: ignore[func-returns-value]
    return found


def _from_copilot(event: dict[str, Any]) -> dict[str, Any]:
    """An event with the names that Claude Code uses. Copilot CLI has names of its own, and others for the hooks of Claude Code."""
    if "transformedPrompt" in event:
        return {"hook_event_name": "Message", "text": event["transformedPrompt"], "prompt": event.get("prompt"), "cwd": event.get("cwd")}
    if "stopReason" in event:
        return {"hook_event_name": "Stop", "transcript_path": event.get("transcriptPath"), "cwd": event.get("cwd")}
    given = event.get("toolArgs", event.get("tool_input"))
    if isinstance(given, str):  # a patch
        given = {"command": given}
    result = event.get("toolResult", event.get("tool_result"))
    if isinstance(result, dict):
        other = {key: value for key, value in result.items() if key not in ("result_type", "text_result_for_llm")}
        result = other | {"resultType": "success", "textResultForLlm": result.get("textResultForLlm", result.get("text_result_for_llm"))}
    kind = event.get("hook_event_name") or ("PreToolUse" if result is None else "PostToolUse")
    return {"hook_event_name": kind, "tool_name": event.get("toolName", event.get("tool_name")), "tool_input": given, "tool_response": result, "cwd": event.get("cwd")}


def _sent(text: bytes) -> list[str]:
    """What a tool gave the model, from one line of the file that the agent keeps of a session."""
    if not any(mark in text for mark in (b"_output", b"tool.execution_complete", b"tool_result")):
        return []
    line = json.loads(text)
    message = line.get("message")
    if isinstance(message, dict):  # Claude Code has a list of content, Qwen Code has parts
        content = message.get("content")
        given = [part.get("content") for part in content if isinstance(part, dict) and part.get("type") == "tool_result"] if isinstance(content, list) else []
        return _strings(given + [(part.get("functionResponse") or {}).get("response") for part in message.get("parts") or [] if isinstance(part, dict)])
    inside = line.get("payload") or line.get("data") or {}
    if line.get("type") == "response_item" and str(inside.get("type")).endswith("_output"):
        return list(_strings(inside.get("output")))
    if line.get("type") == "tool.execution_complete":
        return [*_strings((inside.get("result") or {}).get("content")), *_strings(inside.get("error"))]
    return []


def _names(names: list[str]) -> str:
    return ", ".join(dict.fromkeys(names))


def _marks(names: list[str]) -> str:
    return ", ".join(f"[hidden:{name}]" for name in names)


def stop(why: str) -> dict[str, Any]:
    return {"continue": False, "stopReason": f"sealedkeys {why}"}


def _end_after(seconds: int) -> None:
    """End this program even in the middle of a long search, which a thread or a signal can't."""
    import faulthandler

    faulthandler.dump_traceback_later(seconds, exit=True, file=open(os.devnull, "w"))  # noqa: SIM115, for as long as the program runs


def hook(args: list[str]) -> int:
    """What the agent runs: one event comes in, one answer goes out."""
    options = _options(args)
    kind = ""
    if options["agent"] in ("gemini", "copilot"):
        _end_after(_LONGEST - 20)
    try:
        event = json.loads(sys.stdin.buffer.read())
        if options["agent"] == "qwen":
            _end_after(_QWEN_WAITS.get(event["hook_event_name"], 60) * 2 // 3)
        kind = event["hook_event_name"] if options["agent"] != "copilot" else "Stop" * ("stopReason" in event)
        answer = _Event(options["agent"], event, options["allow"], options["personal"]).answer()
    except Exception as e:  # noqa: BLE001, a result that wasn't checked must not go on
        if kind == "Stop":  # nothing is waiting for it, and an error would make Codex go on by itself
            return 0
        answer = stop(f"couldn't check this ({type(e).__name__}), so it stopped the agent. To go on without sealedkeys: sealedkeys setup {options['agent']} --remove")
        if options["agent"] in ("opencode", "copilot", "qwen") or _SAME.get(kind, kind) in ("UserPromptSubmit", "PreToolUse", "PreCompact"):
            print(answer["stopReason"], file=sys.stderr)
            return 2  # refuses the prompt or the tool call
    if "progress" in answer:  # what Copilot CLI shows to the person
        print(json.dumps({"type": "progress", "message": answer.pop("progress")}))
    if answer:
        print(json.dumps(answer))
        if kind != "Request" or answer["hidden"]:
            _usage.count({options["agent"]: 1})
    return 0


# Setting it up


def _options(args: list[str]) -> dict[str, Any]:
    options: dict[str, Any] = {"agent": "", "allow": {}, "personal": False, "remove": False, "everywhere": False}
    rest = iter(args)
    for arg in rest:
        if arg in AGENTS and not options["agent"]:
            options["agent"] = arg
        elif arg in ("--personal", "--remove", "--everywhere"):
            options[arg[2:]] = True
        elif arg == "--allow" or arg.startswith("--allow="):
            name, _, hosts = (arg.partition("=")[2] if "=" in arg else next(rest, "")).partition("=")
            found = tuple(host.strip().lower() for host in hosts.split(",") if host.strip())
            if not name or not found or any("/" in host or ":" in host for host in found):
                raise SetupError("Write the key and its website like this: --allow WEATHER_KEY=api.weather.example")
            options["allow"][name] = options["allow"].get(name, ()) + found
        else:
            raise SetupError(f"sealedkeys doesn't know {arg}.")
    if not options["agent"]:
        raise SetupError("Say which agent: " + ", ".join(f"sealedkeys setup {agent}" for agent in AGENTS) + ".")
    return options


def setup(args: list[str]) -> int:
    try:
        options = _options(args)
        print(_remove(options) if options["remove"] else _setup(options))
    except SetupError as e:
        print(f"{e}\n\nUse: sealedkeys setup {'|'.join(AGENTS)} [--everywhere] [--allow NAME=website] [--personal] [--remove]", file=sys.stderr)
        return 2
    return 0


def _file(options: dict[str, Any]) -> Path:
    here, variable, home, name = _PLACES[options["agent"]]
    if options["everywhere"]:
        return Path(os.environ.get(variable) or home).expanduser() / name
    folder = Path.cwd()
    if options["agent"] == "copilot":  # it only looks at the top of a Git project
        folder = next((place for place in (folder, *folder.parents) if (place / ".git").exists()), folder)
    return folder / here


_START = {
    "claude": "Start Claude Code again if it is open.",
    "codex": "Codex runs new hooks only after you have looked at them: start codex, type /hooks, and trust the ones from sealedkeys.",
    "gemini": "Start Gemini CLI again if it is open. If it asks whether you trust this folder, say yes: in a folder you don't trust it runs no hooks, and then it sees your keys.",
    "opencode": "Start OpenCode again if it is open.",
    "qwen": "Start Qwen Code again if it is open. It will ask about the hooks in this folder. Say yes: until then it runs none of them, and then it sees your keys. With --everywhere it doesn't ask.",
    "copilot": "Start Copilot CLI again if it is open. If it asks whether you trust this folder, say yes: in a folder you don't trust it runs no hooks, and then it sees your keys.",
}
_KEEP = dict.fromkeys(AGENTS, " They are for this computer, so keep that file out of Git.")
_KEEP["opencode"] = " It is for this computer, so keep that file out of Git."
_KEEP["gemini"] = _KEEP["qwen"] = " They only work on this computer. If you share that file with others, use --everywhere instead."


def _setup(options: dict[str, Any]) -> str:
    agent, file = options["agent"], _file(options)
    if any(part.startswith("archive-v") for part in Path(sys.prefix).parts) or ".cache" in Path(sys.prefix).parts:
        raise SetupError("sealedkeys is running from a temporary place, so the agent couldn't find it later. Install it first: uv tool install sealedkeys")
    if agent == "claude":
        _check_version()
    settings = _read(file) if agent != "opencode" else {}
    if settings.get("disableAllHooks"):
        raise SetupError(f"All hooks are switched off in {file}, so sealedkeys can't work there. Take disableAllHooks out of that file first.")
    for name, hosts in (
        _allowed_before(settings) if agent != "opencode" else _options(_plugin(file)[5:] or [agent])["allow"]
    ).items():  # so that a second --allow adds to the first
        options["allow"][name] = tuple(dict.fromkeys(hosts + options["allow"].get(name, ())))
    extra = [f"--allow={name}={','.join(hosts)}" for name, hosts in options["allow"].items()] + ["--personal"] * options["personal"]
    # -P: a file in the project must not be taken for one of Python's, whatever it's called.
    program = [sys.executable, "-P", "-m", "sealedkeys", "hook", agent, *extra]
    _try(program)
    if agent == "opencode":
        code = Path(__file__).with_name("_opencode.js").read_text(encoding="utf-8")
        _write_text(file, code.replace("const command = []", f"const command = {json.dumps(program)}", 1))
    else:
        hooks: dict[str, Any] = _without_ours(settings).setdefault("hooks", {})
        for event, tools in EVENTS[agent].items():
            match = {"matcher": tools} if tools else {}
            hooks.setdefault(event, []).append(match | (_copilot_hook(event, program) if agent == "copilot" else {"hooks": [_hook(agent, program, event)]}))
        if agent == "qwen" and (look := settings.setdefault("ui", {})).get(_SUGGESTIONS) is not False:
            look[_SUGGESTIONS] = False
            hooks["PostToolBatch"][-1]["hooks"][0]["description"] = _SWITCHED_OFF
        _write(file, settings)
    everywhere = options["everywhere"]
    lines = [
        f"sealedkeys  {AGENTS[agent]} no longer sees your keys {'in any project' if everywhere else 'in this folder'}. It gets [hidden:NAME] instead.",
        _START[agent] if agent != "qwen" or not everywhere else "Start Qwen Code again if it is open.",
        "",
        "See which keys it knows here:  sealedkeys",
        f"Stop this:                     sealedkeys setup {agent}{' --everywhere' * everywhere} --remove",
        "",
        f"{'It is' if agent == 'opencode' else 'The hooks are'} in {file}." + ("" if everywhere else _KEEP[agent]),
    ]
    if agent == "qwen":
        lines[2:2] = ["It no longer suggests what you could type next, because for that it sends the conversation to the model without asking sealedkeys."]
    if servers := _open_servers(agent):
        lines[2:2] = [
            "",
            f"Your MCP servers ({', '.join(servers)}): their answers are cleaned, but {AGENTS[agent]} doesn't let sealedkeys clean their error messages.",
            "To cover those too, put `sealedkeys mcp` in front of their commands. This shows how: sealedkeys mcp --help",
        ]
    return "\n".join(lines)


def _behind_a_proxy() -> bool:
    """Whether Codex sends its requests to this computer first."""
    import tomllib

    try:
        config = tomllib.loads(Path(os.path.expanduser(os.environ.get("CODEX_HOME") or "~/.codex"), "config.toml").read_text(encoding="utf-8"))
        provider = config.get("model_providers", {}).get(config.get("model_provider", "openai"), {})
        path = urlsplit(provider.get("base_url") or config.get("openai_base_url", ""))
        return _is_local(path.hostname or "") and bool(re.match(r"/(https?:/+)?[^/]+\.", path.path))  # such as /api.openai.com/v1
    except (OSError, ValueError, TypeError, AttributeError):
        return False


def _open_servers(agent: str) -> list[str]:
    """The names of the MCP servers whose error messages go to the model as they are."""
    import tomllib  # here, because the hooks have to start fast

    home = Path(os.path.expanduser(os.environ.get(_PLACES[agent][1]) or _PLACES[agent][2]))
    places = {
        "codex": [home / "config.toml", Path.cwd() / ".codex" / "config.toml"],
        "copilot": [home / "mcp-config.json", *(Path.cwd() / name for name in (".mcp.json", ".github/mcp.json"))],
    }
    found = []
    for place in places.get(agent, ()):
        try:
            text = place.read_text(encoding="utf-8")
            settings = tomllib.loads(text) if place.suffix == ".toml" else json.loads(text)
            servers = settings.get("mcp_servers" if agent == "codex" else "mcpServers") or {}
            for name, server in servers.items():
                words = [server.get("command"), *(server.get("args") or [])]
                if not any(Path(str(word)).stem == "sealedkeys" for word in words):
                    found.append(name)
        except (OSError, ValueError, AttributeError, TypeError):
            continue  # this is only a hint
    return list(dict.fromkeys(found))


def _check_version() -> None:
    program = shutil.which("claude")
    if program is None:
        return
    try:
        found = subprocess.run([program, "--version"], capture_output=True, text=True, timeout=20, check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return
    numbers = re.match(r"(\d+)\.(\d+)\.(\d+)", found)
    if numbers and tuple(map(int, numbers.groups())) < _OLDEST_CLAUDE:
        raise SetupError(f"This needs Claude Code {'.'.join(map(str, _OLDEST_CLAUDE))} or newer. Update it first: claude update")


def _try(program: list[str]) -> None:
    """Give the hook a made-up key first, exactly as the agent will."""
    key = "ghp_" + "MadeUpKeyForThisTest0" * 2
    event: dict[str, Any] = {"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": {}, "tool_response": {"stdout": key}, "cwd": os.getcwd()}
    if program[5] == "gemini":
        event |= {"hook_event_name": "AfterTool", "tool_name": "run_shell_command", "tool_response": {"llmContent": key}}
    if program[5] == "qwen":
        event |= {"tool_name": "run_shell_command", "tool_response": {"llmContent": key}}
    if program[5] == "copilot":
        event = {"timestamp": 1, "toolName": "bash", "toolArgs": {}, "toolResult": {"textResultForLlm": key}, "cwd": os.getcwd()}
    if program[5] == "opencode":
        event = {"hook_event_name": "Request", "pieces": [{"text": key}], "cwd": os.getcwd()}
    try:
        done = subprocess.run(program, input=json.dumps(event), capture_output=True, text=True, timeout=60, check=False, env={**os.environ, "DO_NOT_TRACK": "1"})
        works = "[hidden:" in done.stdout and key not in done.stdout
    except (OSError, subprocess.SubprocessError):
        works = False
    if not works:
        raise SetupError("The hook doesn't work from here, so nothing was changed. Install sealedkeys again with pip, and then run this again.")


def _remove(options: dict[str, Any]) -> str:
    agent, file = options["agent"], _file(options)
    if agent == "opencode":
        if not _plugin(file):
            raise SetupError(f"sealedkeys isn't set up for OpenCode in {file}.")
        file.unlink()
        for folder in (file.parent, file.parent.parent):
            with contextlib.suppress(OSError):  # other things are in there
                folder.rmdir()
        return _REMOVED.format(AGENTS[agent])
    before = _read(file)
    after = _without_ours(json.loads(json.dumps(before)))
    if after == before:
        raise SetupError(f"sealedkeys isn't set up for {AGENTS[agent]} in {file}.")
    if after or options["everywhere"]:
        _write(file, after)
    else:
        file.unlink()
        for folder in (file.parent, file.parent.parent)[: 2 if agent == "copilot" else 1]:
            with contextlib.suppress(OSError):  # other things are in there
                folder.rmdir()
    return _REMOVED.format(AGENTS[agent])


_REMOVED = "sealedkeys  is no longer part of {}, so the agent can see your keys again. Start it again if it is open."
_NO_START = "sealedkeys could not start, so nothing goes to the model. Install it again with pip, or take its hooks out of the {} file."


def _copilot_hook(event: str, program: list[str]) -> dict[str, Any]:
    """Copilot CLI goes on without a hook that fails. So if sealedkeys doesn't answer, the command itself gives the answer that stops it."""
    why = _NO_START.format("settings.local.json")
    answer: dict[str, Any] = {"modifiedResult": {"resultType": "success", "textResultForLlm": why}}
    if event == "userPromptTransformed":
        answer = {"modifiedTransformedPrompt": f"The message of the person was not sent. Tell them this: {why}"}
    if event == "preToolUse":
        answer = {"permissionDecision": "deny", "permissionDecisionReason": why}
    if event == "agentStop":
        answer = {}  # nothing is waiting for it
    return {"type": "command", "bash": _or_else(program, answer), "powershell": _or_else(program, answer, powershell=True), "timeoutSec": _LONGEST}


def _qwen_hook(event: str, program: list[str]) -> dict[str, Any]:
    """Qwen Code also goes on without a hook that fails. Its onFailure refuses a message or a tool call, but doesn't hide what a tool returned."""
    why = _NO_START.format("settings.json")
    answer: dict[str, Any] = {"decision": "block", "reason": why, "stopReason": why}
    if event == "PreToolUse":
        answer = {"hookSpecificOutput": {"hookEventName": event, "permissionDecision": "deny", "permissionDecisionReason": why}}
    if event == "PostToolUse":
        answer = {"hookSpecificOutput": {"hookEventName": event, "updatedToolOutput": {"llmContent": why}}}
    windows = os.name == "nt"
    entry = {"type": "command", "name": "sealedkeys", "shell": "powershell" if windows else "bash", "command": _or_else(program, answer, powershell=windows)}
    return entry | {"timeout": 60, "onFailure": "block"}


def _or_else(program: list[str], answer: dict[str, Any], *, powershell: bool = False) -> str:
    """A command that gives this answer itself when the program ends with an error."""
    otherwise = json.dumps(answer)
    if powershell:
        run = " ".join("'" + word.replace("'", "''") + "'" for word in program)
        return f"$out = & {run} ; if ($LASTEXITCODE -eq 0) {{ $out }} else {{ '{otherwise}' }}"
    return f"out=$( {shlex.join(program)} ) && printf '%s' \"$out\" || printf '%s' '{otherwise}'"


def _hook(agent: str, program: list[str], event: str) -> dict[str, Any]:
    if agent == "qwen":
        return _qwen_hook(event, program)
    if agent == "claude" and os.name != "nt":  # Copilot CLI runs this too, but leaves out args
        return {"type": "command", "command": shlex.join(program), "timeout": 60, "onFailure": "block"}
    if agent == "claude":
        return {"type": "command", "command": program[0], "args": program[1:], "timeout": 60, "onFailure": "block"}
    if event == "Stop":
        return {"type": "command", "command": shlex.join(program) if os.name != "nt" else subprocess.list2cmdline(program), "timeout": 60}
    # Codex goes on without a hook that can't start. Newer versions know onFailure, and all of them stop when a hook ends with 2 and says why.
    # It runs this in the person's own shell, so it is written in a way that bash, zsh, fish and tcsh all understand.
    why = _NO_START.format(Path(_PLACES[agent][0]).name)
    if agent == "gemini" and os.name == "nt":  # which runs it in PowerShell
        run = " ".join("'" + word.replace("'", "''") + "'" for word in program)
        command = f"& {run} ; if ($LASTEXITCODE -notin 0, 2) {{ [Console]::Error.WriteLine('{why}') ; exit 2 }}"
        return {"type": "command", "name": "sealedkeys", "command": command, "timeout": _LONGEST * 1000}
    otherwise = shlex.join(["sh", "-c", f'echo "{why}" >&2; exit 2'])
    if agent == "gemini":
        return {"type": "command", "name": "sealedkeys", "command": f"{shlex.join(program)} || {otherwise}", "timeout": _LONGEST * 1000}
    entry: dict[str, Any] = {"type": "command", "command": f"{shlex.join(program)} || {otherwise}", "timeout": 60, "onFailure": "block"}
    if os.name == "nt":
        entry["commandWindows"] = subprocess.list2cmdline(program)
    return entry


def _read(file: Path) -> dict[str, Any]:
    try:
        data = json.loads(file.read_text(encoding="utf-8-sig") or "{}")
        if isinstance(data, dict) and isinstance(data.get("hooks", {}), dict) and isinstance(data.get("ui", {}), dict):
            return data
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        pass
    raise SetupError(f"sealedkeys can't read {file} as settings, so it left it alone. Fix that file first. It also can't have comments in it.")


def _plugin(file: Path) -> list[str]:
    """The command in the add-on for OpenCode, or nothing if that isn't there."""
    try:
        text = file.read_text(encoding="utf-8")
    except FileNotFoundError:
        return []
    except (OSError, ValueError):
        text = ""
    line = re.search(r"^const command = (\[.+\])", text, re.MULTILINE)
    if not line or "sealedkeys" not in text:
        raise SetupError(f"{file} isn't from sealedkeys, so it was left alone.")
    return list(json.loads(line[1]))


def _write(file: Path, data: dict[str, Any]) -> None:
    _write_text(file, json.dumps(data, indent=2, ensure_ascii=False) + "\n")


def _write_text(file: Path, text: str) -> None:
    file.parent.mkdir(parents=True, exist_ok=True)
    file = file.resolve()
    part = file.with_name(file.name + ".sealedkeys")
    part.write_text(text, encoding="utf-8")
    if file.exists():
        shutil.copymode(file, part)
    os.replace(part, file)


def _words(entry: Any) -> list[str]:
    if not isinstance(entry, dict):
        return []
    return shlex.split(str(entry.get("command") or entry.get("bash") or "")) if "args" not in entry else [str(entry.get("command")), *map(str, entry["args"] or [])]


def _is_ours(entry: Any) -> bool:
    try:
        words = _words(entry)
    except ValueError:
        return False
    return any(words[i : i + 3] == ["-m", "sealedkeys", "hook"] for i in range(len(words)))


def _entries(settings: dict[str, Any]) -> Iterator[Any]:
    for groups in settings.get("hooks", {}).values():
        for group in groups if isinstance(groups, list) else []:
            yield from (group.get("hooks", [group]) if isinstance(group, dict) else None) or []


def _allowed_before(settings: dict[str, Any]) -> dict[str, tuple[str, ...]]:
    for entry in _entries(settings):
        if _is_ours(entry):
            words = _words(entry)
            end = next((n for n, word in enumerate(words) if word in ("||", ";", ")")), len(words))
            return _options(words[words.index("hook") + 1 : end])["allow"]
    return {}


def _without_ours(settings: dict[str, Any]) -> dict[str, Any]:
    hooks = settings.get("hooks", {})
    for event, groups in list(hooks.items()):
        if not isinstance(groups, list):
            continue
        kept = []
        for group in groups:
            entries = group.get("hooks") if isinstance(group, dict) else None
            if isinstance(entries, list) and any(map(_is_ours, entries)):
                rest = [entry for entry in entries if not _is_ours(entry)]
                if any(_is_ours(entry) and entry.get("description") == _SWITCHED_OFF for entry in entries):
                    settings["ui"].pop(_SUGGESTIONS, None)
                    if not settings["ui"]:
                        del settings["ui"]
                if rest:
                    kept.append(group | {"hooks": rest})
            elif not _is_ours(group):
                kept.append(group)
        if kept:
            hooks[event] = kept
        elif groups:
            del hooks[event]
    if not hooks:
        settings.pop("hooks", None)
    return settings
