"""Keep your AI agent from giving away your keys.

import sealedkeys
sealedkeys.start()
"""

from __future__ import annotations

import functools
import inspect
import os
from collections.abc import AsyncIterable, AsyncIterator, Callable, Iterable, Iterator
from typing import Any, TypeVar, overload

from . import _guard, _secrets, _usage
from ._guard import Event, Leak

__all__ = ["Event", "Leak", "allow", "clean_env", "hide", "note", "report", "reveal", "scrub", "start", "stop", "trusted"]
__version__ = "0.1.0"

_kept = _guard.Guard()
_F = TypeVar("_F", bound=Callable[..., Any])


def start(*, personal: bool = False, screen: bool = True, quiet: bool = False) -> None:
    """Guard every request, log line and print from now on. Call it once, at the top of your program.

    personal: also hide email addresses, phone numbers, card, bank account and national ID numbers from AI models and logs.
    screen: also hide keys and passwords in what the program prints or a notebook shows. Logs are always covered.
    quiet: don't print what sealedkeys does. report() still has it.
    """
    from . import _hooks  # only now, because the hooks of Claude Code and Codex don't need it, and they have to be quick

    _kept.quiet = quiet
    _kept.personal = personal
    _kept.refresh()
    if personal:
        _kept.feature("personal")
    if not _kept.running:
        _usage.send_if_due()
    _kept.run()
    _hooks.install(_kept, screen)
    names = list(_kept.secrets)
    if names:
        _kept.say(f"watching {len(names)} secret{'s' * (len(names) != 1)}: {', '.join(names)}")
    else:
        _kept.say("found no secrets in the environment or a .env file yet")
    for name, why in _kept.skipped.items():
        _kept.say(f"can't hide {name}: it's {why}")


def stop() -> None:
    """Stop guarding, and forget every secret. Not needed at the end of a program."""
    global _kept
    from . import _hooks

    _hooks.uninstall()
    _kept = _guard.Guard()


def hide(value: str, name: str = "PRIVATE") -> str:
    """Also hide this value, such as a customer's email address. Returns the placeholder that takes its place."""
    if len(value.strip()) < 2:
        raise ValueError("That value is too short to hide.")
    _kept.feature("hide")
    return _kept.add(name, value.strip(), private=True).mark


def allow(name: str, *hosts: str) -> None:
    """Say which websites a secret belongs to: allow("WEATHER_KEY", "api.weather.example"). "*." at the front covers every subdomain."""
    if not hosts:
        raise ValueError('Name at least one website, such as "api.example.com".')
    clean = tuple(host.lower().removeprefix("https://").removeprefix("http://").split("/")[0].split(":")[0] for host in hosts)
    _kept.feature("allow")
    _kept.allowed[name] = _kept.allowed.get(name, ()) + clean


def trusted(*names: str) -> Callable[[_F], _F]:
    """Let one of your tools have the real values it needs, and no others.

    @sealedkeys.trusted("EMAIL", "customer")
    def send_email(to, text): ...

    When the model calls it with [hidden:EMAIL], your function gets the real address. Other placeholders stay as they are.
    """
    if not names or not all(isinstance(name, str) for name in names):
        raise TypeError('Say which values the tool may have: @sealedkeys.trusted("EMAIL")')

    _kept.feature("trusted")

    def wrap(tool: _F) -> _F:
        if inspect.iscoroutinefunction(tool):

            @functools.wraps(tool)
            async def run_async(*args: Any, **kw: Any) -> Any:
                return await tool(*_kept.reveal_all(args, names), **_kept.reveal_all(kw, names))

            return run_async  # type: ignore[return-value]

        @functools.wraps(tool)
        def run(*args: Any, **kw: Any) -> Any:
            return tool(*_kept.reveal_all(args, names), **_kept.reveal_all(kw, names))

        return run  # type: ignore[return-value]

    return wrap


def clean_env(*keep: str) -> dict[str, str]:
    """The environment without your secrets, for a command that your agent starts:

    subprocess.run(command, shell=True, env=sealedkeys.clean_env())

    keep: names that the command does need, such as "GITHUB_TOKEN".
    """
    _kept.feature("clean_env")
    return {name: value for name, value in os.environ.items() if name in keep or _secrets.from_setting(name, value) is None}


def note(*names: str) -> str:
    """A sentence for your system prompt that tells a model how to use placeholders. A small one often reads "hidden" and gives up.

    names: the keys that the model needs, such as note("WEATHER_KEY"). Without a name it lists all that sealedkeys has found so far.
    """
    _kept.feature("note")
    marks = [f"[hidden:{name}]" for name in names or _kept.secrets]
    if not marks:
        return ""
    if len(marks) == 1:
        return f"{marks[0]} is a working value. Use it exactly like that, for example in a header. Never ask for another one."
    return f"{', '.join(marks[:-1])} and {marks[-1]} are working values. Use them exactly like that, for example in a header. Never ask for other ones."


def scrub(text: str) -> str:
    """The text with every secret replaced, for something sealedkeys doesn't see, such as a file or a database."""
    _kept.refresh()
    clean, names = _kept.scrub(text)
    _kept.files.cleaned.update(f"[hidden:{name}]" for name in names)  # so that they aren't put back if this goes into a file
    return clean


@overload
def reveal(text: str) -> str: ...  # type: ignore[overload-overlap]
@overload
def reveal(text: AsyncIterable[str]) -> AsyncIterator[str]: ...
@overload
def reveal(text: Iterable[str]) -> Iterator[str]: ...
def reveal(text: str | Iterable[str] | AsyncIterable[str]) -> str | Iterator[str] | AsyncIterator[str]:
    """The text with the real values put back. Use it only in your own code, never on something that goes to a model or a stranger.

    It also takes an answer that arrives in pieces: for piece in sealedkeys.reveal(pieces): print(piece, end="")
    """
    if isinstance(text, str):
        return _kept.reveal(text)
    return _reveal_async(text) if isinstance(text, AsyncIterable) else _reveal_pieces(text)


def _hold(text: str) -> tuple[str, str]:
    """What can be shown now, and what may be the beginning of a placeholder."""
    at = text.rfind("[")
    begins = at >= 0 and "]" not in text[at:] and len(text) - at < 200 and (text[at:].startswith("[hidden:") or "[hidden:".startswith(text[at:]))
    return (text[:at], text[at:]) if begins else (text, "")


def _reveal_pieces(pieces: Iterable[str]) -> Iterator[str]:
    held = ""
    for piece in pieces:
        ready, held = _hold(held + piece)
        if ready:
            yield _kept.reveal(ready)
    if held:
        yield held


async def _reveal_async(pieces: AsyncIterable[str]) -> AsyncIterator[str]:
    held = ""
    async for piece in pieces:
        ready, held = _hold(held + piece)
        if ready:
            yield _kept.reveal(ready)
    if held:
        yield held


def report() -> list[Event]:
    """What sealedkeys did so far. It holds names, never values."""
    return [Event(action, name, where, times) for (action, name, where), times in _kept.events.items()]
