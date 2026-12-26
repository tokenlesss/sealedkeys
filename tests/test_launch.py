"""sealedkeys run, with programs that start themselves again and with commands that a package brought along."""

import os
import shutil
import subprocess
import sys
import sysconfig
import venv
from pathlib import Path

import pytest
from conftest import GITHUB

import sealedkeys
from sealedkeys import _launch

HIDDEN = "[hidden:GITHUB_TOKEN]"
SHOW = "import os, subprocess, sys\nprint(__name__, sys.argv[1:], os.environ['GITHUB_TOKEN'], flush=True)\n"


@pytest.fixture
def run(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    def run(*args):
        env = os.environ | {"GITHUB_TOKEN": GITHUB, "PYTHONUTF8": "1", "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1", "PYTHONPATH": os.pathsep.join(sys.path)}
        return subprocess.run([sys.executable, "-m", "sealedkeys", "run", "--quiet", *args], capture_output=True, text=True, encoding="utf-8", check=False, env=env)

    return run


@pytest.mark.parametrize(
    "again",
    [
        "subprocess.run([sys.executable, *sys.argv, 'x'], check=True)",
        "subprocess.run([sys.executable, '-X', 'utf8', '-u', os.path.abspath(__file__), 'x'], check=True)",
        pytest.param("os.execv(sys.executable, [sys.executable, *sys.argv, 'x'])", marks=pytest.mark.skipif(os.name == "nt", reason="the first one ends before the second")),
    ],
)
def test_a_program_that_starts_itself_again(run, tmp_path, again):
    (tmp_path / "agent.py").write_text(f"{SHOW}if 'x' not in sys.argv:\n    {again}\n")
    out = run("--allow=A=a.example", "agent.py", "one")
    assert out.returncode == 0, out.stderr
    assert GITHUB not in out.stdout
    first, second = out.stdout.splitlines()
    assert first == f"__main__ ['one'] {HIDDEN}"
    assert second.startswith("__main__ [") and second.endswith(f"'x'] {HIDDEN}")


def test_a_module_that_starts_itself_again(run, tmp_path):
    (tmp_path / "shop").mkdir()
    (tmp_path / "shop" / "__init__.py").touch()
    (tmp_path / "shop" / "__main__.py").write_text(
        f"{SHOW}if len(sys.argv) == 1:\n    subprocess.run([sys.executable, '-m', 'shop', 'x'], check=True)\n    subprocess.run([sys.executable, *sys.argv, 'y'], check=True)\n"
    )
    out = run("-m", "shop")
    assert out.stdout.splitlines() == [f"__main__ [] {HIDDEN}", f"__main__ ['x'] {HIDDEN}", f"__main__ ['y'] {HIDDEN}"], out.stderr


def test_the_python_programs_it_starts(run, tmp_path):
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "check.py").write_text(f"{SHOW}print('sealedkeys' in sys.modules)\n")
    (tmp_path / "agent.py").write_text(
        "import subprocess, sys\n"
        "subprocess.run([sys.executable, '-u', 'sub/check.py', 'agent.py'], check=True)\n"
        "subprocess.run([sys.executable, 'check.py'], cwd='sub', check=True)\n"
        "subprocess.run([sys.executable, '-m', 'sub.check'], check=True)\n"
        "out = subprocess.run([sys.executable, 'sub/check.py'], check=True, capture_output=True, text=True)\n"
        f"print(out.stdout.count({GITHUB!r}), out.stdout.count('True'), repr(out.stderr))\n"
    )
    out = run("agent.py")
    assert out.stdout.splitlines() == [f"__main__ ['agent.py'] {HIDDEN}", "True", f"__main__ [] {HIDDEN}", "True", f"__main__ [] {HIDDEN}", "True", "1 1 ''"], out.stderr


def test_what_it_leaves_as_it_is(run, tmp_path):
    (tmp_path / "check.py").write_text("import sys\nprint(sys.argv, 'sealedkeys' in sys.modules)\n")
    (tmp_path / "agent.py").write_text(
        "import subprocess, sys\n"
        "subprocess.run([sys.executable, '-c', 'import sys; print(sys.argv)', 'agent.py'], check=True)\n"
        "subprocess.run([sys.executable, '-', 'agent.py'], input=b'import sys; print(sys.argv)', check=True)\n"
        "subprocess.run([sys.executable, '-S', 'check.py'], check=True)\n"
        "subprocess.run([sys.executable, '-m', 'pip', '--version'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
        "print(subprocess.run([sys.executable, 'nothing.py'], stderr=subprocess.PIPE, text=True).stderr.count('nothing.py'), flush=True)\n"
        "subprocess.run(f'\"{sys.executable}\" check.py', shell=True, check=True)\n"
    )
    out = run("agent.py")
    assert out.stdout.splitlines() == ["['-c', 'agent.py']", "['-', 'agent.py']", "['check.py'] False", "1", "['check.py'] False"], out.stderr


def test_a_command_from_a_package(run, tmp_path):
    (tmp_path / "test_it.py").write_text(f"{SHOW}def test_it():\n    assert 'sealedkeys' in sys.modules\n")
    out = run("pytest", "-q", "-s", "-p", "no:cacheprovider", "test_it.py")
    assert out.returncode == 0, out.stdout + out.stderr
    assert "1 passed" in out.stdout and HIDDEN in out.stdout and GITHUB not in out.stdout
    assert run("pytest", "nothing.py").returncode == 4


def test_a_command_that_hands_over_to_another(run, tmp_path):
    """As `jupyter lab` does with jupyter-lab."""
    pytest_command = shutil.which("pytest", path=sysconfig.get_path("scripts"))
    (tmp_path / "test_it.py").write_text(f"{SHOW}def test_it():\n    assert 'sealedkeys' in sys.modules\n")
    ways = ["subprocess.run(command, check=True)"] + ["os.execv(command[0], command)"] * (os.name != "nt")
    for way in ways:
        (tmp_path / "agent.py").write_text(f"import os, subprocess\ncommand = [{pytest_command!r}, '-q', '-s', '-p', 'no:cacheprovider', 'test_it.py']\n{way}\n")
        out = run("agent.py")
        assert out.returncode == 0 and "1 passed" in out.stdout and HIDDEN in out.stdout and GITHUB not in out.stdout, out.stdout + out.stderr


def test_a_package_that_is_somewhere_else(run, tmp_path):
    (tmp_path / "agent.py").write_text("import not_here.part\n")
    out = run("agent.py")
    assert out.returncode == 1 and "ModuleNotFoundError" in out.stderr
    assert "If not_here is installed for another Python, install sealedkeys there too" in out.stderr


def test_what_it_cannot_run(run):
    assert "type: sealedkeys setup claude" in run("claude").stderr
    assert "no command nothing" in run("nothing").stderr
    assert run("uv", "run", "agent.py", "a b").stderr.endswith("environment: uv run sealedkeys run agent.py 'a b'\n")
    assert run("uv", "run", "--with", "httpx", "agent.py").stderr.endswith("uv run sealedkeys run agent.py\n")
    out = run("git", "status")
    assert out.returncode == 2 and "isn't a Python program in the same environment" in out.stderr
    assert "type: sealedkeys proxy git status" in out.stderr


@pytest.mark.parametrize("on", [True, False])
def test_sealedkeys_in_an_environment_of_its_own(tmp_path, on):
    """As after `uv tool install sealedkeys`. The program's packages are in another one."""
    source = Path(sealedkeys.__file__).parent
    python = {}
    for name in ("tool", "project/.venv"):
        venv.create(tmp_path / name, symlinks=os.name != "nt")
        python[name] = tmp_path / name / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    packages = {name: next((tmp_path / name).glob("**/site-packages")) for name in python}
    shutil.copytree(source, packages["tool"] / "sealedkeys", ignore=shutil.ignore_patterns("__pycache__"))
    (packages["project/.venv"] / "only_here.py").write_text("print('found it')")
    code = "import only_here, os, subprocess, sys\nprint(sys.argv[1:], os.environ['GITHUB_TOKEN'], flush=True)\nif len(sys.argv) == 2: subprocess.run([sys.executable, 'agent.py'])\nsys.exit(3)"
    (tmp_path / "project/agent.py").write_text(code)
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "VIRTUAL_ENV")} | {"GITHUB_TOKEN": GITHUB}
    if on:
        env["VIRTUAL_ENV"] = str(tmp_path / "project/.venv")
    folder = tmp_path if on else tmp_path / "project"
    (tmp_path / "agent.py").write_text(code)
    out = subprocess.run([python["tool"], "-m", "sealedkeys", "run", "--quiet", "agent.py", "one"], cwd=folder, env=env, capture_output=True, text=True, check=False)
    assert out.returncode == 3, out.stderr
    assert out.stdout.splitlines() == ["found it", f"['one'] {HIDDEN}", "found it", f"[] {HIDDEN}"]


def test_which_python_has_the_packages(tmp_path, monkeypatch):
    monkeypatch.delenv("VIRTUAL_ENV", raising=False)
    monkeypatch.chdir(tmp_path)
    for name in ("app/.venv", "other/venv"):
        python = tmp_path / name / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        python.parent.mkdir(parents=True)
        python.write_text("")
        (tmp_path / name / "pyvenv.cfg").write_text("")
    (tmp_path / "app/src").mkdir()
    (tmp_path / "app/src/agent.py").write_text("")
    assert _launch._project_python(["--quiet", "app/src/agent.py", "x"]).relative_to(tmp_path.resolve()).parts[:2] == ("app", ".venv")
    monkeypatch.chdir(tmp_path / "other")
    assert _launch._project_python(["-m", "agent"]).relative_to(tmp_path.resolve()).parts[:2] == ("other", "venv")
    monkeypatch.setenv("VIRTUAL_ENV", str(tmp_path / "app/.venv"))
    assert _launch._project_python(["-m", "agent"]).relative_to(tmp_path).parts[:2] == ("app", ".venv")
    monkeypatch.setenv("VIRTUAL_ENV", str(tmp_path / "gone"))
    assert _launch._project_python(["-m", "agent"]) is None
