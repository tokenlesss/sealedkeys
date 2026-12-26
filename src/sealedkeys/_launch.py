"""sealedkeys run: guard a program without changing it."""

from __future__ import annotations

import argparse
import builtins
import functools
import os
import re
import runpy
import shlex
import shutil
import subprocess
import sys
import sysconfig
import types
from collections.abc import Callable
from importlib import metadata
from pathlib import Path
from typing import Any

import sealedkeys


def _installed(program: str) -> metadata.EntryPoint | None:
    """A command that came with a package in this environment, such as uvicorn or streamlit."""
    return next(iter(metadata.entry_points(group="console_scripts", name=program)), None)


_NOT_THESE = {"sealedkeys", "pip", "venv", "ensurepip", "joblib"}  # joblib's helpers are guarded in another way


def _go_along(options: list[str], program: str, module: bool, installed: bool) -> None:
    """Have sealedkeys in the Python programs that this one starts too, first of all in itself: Django starts itself again when a file has changed."""
    first = _place(sys.argv[0])

    def itself(command: Any) -> Any:
        at, rest = _parts(command)
        if (module or installed) and rest[:2] in (["-m", program], ["-m", f"{program}.__main__"]):
            args = rest[2:]
        elif rest and _place(rest[0]) in (first, _place(sys.argv[0])):
            args = rest[1:]
        else:
            return command
        name = ["-m", program] if module else [program if installed else rest[0]]
        return [*(at or [sys.executable]), "-m", "sealedkeys", "run", *options, *name, *args]

    def another(command: Any, folder: Any = None, piped: bool = False) -> Any:
        at, rest = _parts(command)
        if not rest or "-S" in at or not _same((at or rest)[0]):
            return command
        if not at:  # a command from a package, as when `jupyter lab` starts jupyter-lab
            name = os.path.basename(_place(rest[0]))
            if name in _NOT_THESE or not _installed(name):
                return command
            at, rest = [sys.executable], [name, *rest[1:]]
        elif rest[0] == "-m" and len(rest) > 1:
            if rest[1].partition(".")[0] in _NOT_THESE:
                return command
        elif not Path(os.fsdecode(folder or "."), rest[0]).is_file():
            return command
        return [*at, "-m", "sealedkeys", "run", *options, *["--no-screen"] * piped, *rest]

    popen = subprocess.Popen.__init__

    @functools.wraps(popen)
    def start(self: Any, args: Any, *more: Any, **kw: Any) -> None:
        fixed = itself(args)
        if fixed is args and not more:
            fixed = another(args, kw.get("cwd"), kw.get("stdout") is not None)
        popen(self, fixed, *more, **kw)

    subprocess.Popen.__init__ = start  # type: ignore[method-assign]
    for name in ("execv", "execve", "posix_spawn"):  # execvp and the like end up in the first two
        if hasattr(os, name):
            setattr(os, name, _with_fixed(getattr(os, name), lambda command: another(itself(command))))


def _place(path: str) -> str:
    """To compare with. On Windows a command can also be called C:\\Tools\\pytest.EXE."""
    return os.path.normcase(os.path.abspath(path)).removesuffix(".exe")


def _parts(command: Any) -> tuple[list[str], list[str]]:
    """Python with its own options, and the program with its. The first is empty if the command doesn't begin with Python."""
    if not isinstance(command, (list, tuple)):
        return [], []
    words = [os.fspath(part) if isinstance(part, os.PathLike) else part for part in command]
    if not words or not all(isinstance(word, str) for word in words):
        return [], []
    at = 0
    if words[0] == sys.executable or os.path.basename(_place(words[0])).startswith("python"):
        at = 1
        while at < len(words) and words[at].startswith("-") and words[at] not in ("-m", "-c", "-"):
            at += 2 if words[at] in ("-X", "-W") else 1
    return words[:at], words[at:]


def _same(program: str) -> bool:
    """Is it from this environment? sealedkeys may not be installed in another."""
    where = shutil.which(program)
    return program == sys.executable or (where is not None and os.path.dirname(_place(where)) == _place(sysconfig.get_path("scripts")))


def _with_fixed(original: Callable[..., Any], fix: Callable[[Any], Any]) -> Callable[..., Any]:
    @functools.wraps(original)
    def run(path: Any, command: Any, *more: Any, **kw: Any) -> Any:
        fixed = fix(command)
        return original(path if fixed is command or Path(path).name.startswith("python") else sys.executable, fixed, *more, **kw)

    return run


def _missing(program: str, args: list[str]) -> str:
    from ._agents import AGENTS

    if program in AGENTS:
        return f"This is for programs written in Python. For {AGENTS[program]}, type: sealedkeys setup {program}"
    if program in ("uv", "poetry", "pdm", "hatch", "pipenv", "rye") and args[:1] == ["run"]:
        rest = args[1:] if args[1:] and not args[1].startswith("-") else ["agent.py"]
        return f"Put {program} first, so that sealedkeys runs in your project's environment: {program} run sealedkeys run {shlex.join(rest)}"
    if where := shutil.which(program):
        return f"{where} isn't a Python program in the same environment as sealedkeys. If it is written in Python, install sealedkeys where it is installed. For a program in another language, type: sealedkeys proxy {shlex.join([program, *args])}"
    return f"There is no file {program} in {os.getcwd()}, and no command {program}."


def _explain_missing_packages(program: str) -> None:
    """sealedkeys may be in an environment of its own, for example after `pipx install sealedkeys`."""
    show = sys.excepthook

    def hook(kind: type[BaseException], error: BaseException, trace: Any) -> None:
        show(kind, error, trace)
        if isinstance(error, ModuleNotFoundError) and error.name:
            package = error.name.partition(".")[0]
            print(f"sealedkeys  ran {program} with {sys.executable}. If {package} is installed for another Python, install sealedkeys there too and use that one", file=sys.stderr)

    sys.excepthook = hook


def _python_in(folder: Path) -> Path | None:
    """The Python of a virtual environment, if this folder is one."""
    python = folder / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    return python if (folder / "pyvenv.cfg").is_file() and python.exists() else None


def _alone(packages: Path) -> bool:
    """Whether this is an environment just for sealedkeys, as `uv tool install` and `pipx install` make it. Then the program's packages are somewhere else."""
    ours = re.compile(r"sealedkeys|_?virtualenv|pip|setuptools|wheel|pkg_resources|_distutils_hack|distutils-precedence|__pycache__|CACHEDIR")
    return packages.name == "site-packages" and all(ours.match(entry.name) for entry in packages.iterdir())


def _project_python(argv: list[str]) -> Path | None:
    """The Python that has the program's packages: of the environment that is switched on, or of one in the project's folder, or the usual one."""
    if active := os.environ.get("VIRTUAL_ENV"):
        return _python_in(Path(active))
    files = [Path(word) for word in argv if Path(word).is_file()][:1]
    home = os.path.expanduser("~")
    for start in dict.fromkeys([*(file.resolve().parent for file in files), Path.cwd()]):
        for folder in (start, *start.parents):
            for name in (".venv", "venv", "env"):
                if python := _python_in(folder / name):
                    return python
            if str(folder) == home:
                break
    usual = shutil.which("python") or shutil.which("python3")
    return Path(usual) if usual else None


def _hand_over(argv: list[str]) -> int | None:
    """Run in the project's environment instead, without installing anything there. None: stay here."""
    packages = Path(__file__).resolve().parent.parent
    if sys.prefix == sys.base_prefix or not _alone(packages):
        return None
    python = _project_python(argv)
    if python is None or _python_in(Path(sys.prefix)) == python:
        return None
    try:
        version = subprocess.run([python, "-c", "import sys; print(*sys.version_info[:2])"], capture_output=True, text=True, check=True, timeout=20).stdout.split()
        old = (int(version[0]), int(version[1])) < (3, 11)
    except (OSError, subprocess.SubprocessError, ValueError, IndexError):
        return None
    if old:
        if python.parent.parent.joinpath("pyvenv.cfg").is_file():
            print(f"sealedkeys  {python} is Python {'.'.join(version)}, and sealedkeys needs 3.11 or newer. Make that environment again with a newer Python", file=sys.stderr)
            return 2
        return None
    command = [str(python), "-m", "sealedkeys", "run", *argv]
    env = os.environ | {"PYTHONPATH": os.pathsep.join([str(packages), *filter(None, [os.environ.get("PYTHONPATH")])])}
    if os.name == "nt":  # there, a program that takes the place of another ends the first one early
        return subprocess.call(command, env=env)
    os.execve(command[0], command, env)


def main(argv: list[str]) -> int:
    if argv and (code := _hand_over(argv)) is not None:
        return code
    p = argparse.ArgumentParser(prog="sealedkeys run", description="Run a Python program with sealedkeys on, without changing the program.")
    p.add_argument("--allow", action="append", default=[], metavar="NAME=WEBSITE", help="the website a key may go to, if sealedkeys doesn't know it")
    p.add_argument("--personal", action="store_true", help="also hide email addresses, phone numbers and card numbers")
    p.add_argument("--quiet", action="store_true", help="don't print what was hidden")
    p.add_argument("--no-screen", dest="screen", action="store_false", help="leave what the program prints as it is")
    p.add_argument("-m", dest="module", action="store_true", help="the program is a module, as in python -m")
    p.add_argument("program", help="the file to run, such as agent.py, or a command such as uvicorn or streamlit")
    p.add_argument("args", nargs=argparse.REMAINDER, help="passed on to the program")
    options = p.parse_args(argv)
    program, args, module = options.program, options.args, options.module
    if Path(program).name in ("python", "python3", "python.exe") and args:  # sealedkeys run python agent.py
        program, args = args[0], args[1:]
        if program == "-m" and args:
            program, args, module = args[0], args[1:], True
    installed = None if module or Path(program).is_file() else _installed(program)
    if installed is None and not module and not Path(program).is_file():
        print(_missing(program, args), file=sys.stderr)
        return 2
    for text in options.allow:
        name, _, hosts = text.partition("=")
        if not name or not hosts:
            p.error("write the key and its website like this: --allow WEATHER_KEY=api.weather.example")
        sealedkeys.allow(name, *hosts.split(","))
    sealedkeys._kept.feature("run_command")
    _explain_missing_packages(program)

    ours = [*(f"--allow={text}" for text in options.allow), *["--personal"] * options.personal, *["--quiet"] * options.quiet, *["--no-screen"] * (not options.screen)]
    if installed:  # the same as typing its name
        scripts = sysconfig.get_path("scripts")
        sys.argv = [str(Path(scripts, program)), *args]
        _go_along(ours, program, module, True)
        if not sys.flags.safe_path:
            sys.path[0] = scripts
        sealedkeys.start(personal=options.personal, screen=options.screen, quiet=options.quiet)
        sys.exit(installed.load()())

    # From here on, the same as `python program args`, in this process.
    sys.argv = [program, *args]
    if not sys.flags.safe_path:
        sys.path[0] = os.getcwd() if module else str(Path(program).resolve().parent)
    if module:
        _go_along(ours, program, module, False)
        sealedkeys.start(personal=options.personal, screen=options.screen, quiet=options.quiet)
        runpy.run_module(program, run_name="__main__", alter_sys=True)
        return 0
    _go_along(ours, program, module, False)
    main_module = types.ModuleType("__main__")
    main_module.__dict__.update(__file__=program, __builtins__=builtins)
    sys.modules["__main__"] = main_module  # before start(), which also looks for a .env file next to the program
    sealedkeys.start(personal=options.personal, screen=options.screen, quiet=options.quiet)
    exec(compile(Path(program).read_bytes(), program, "exec"), main_module.__dict__)  # noqa: S102, running the program is the point
    return 0
