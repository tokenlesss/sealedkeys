"""Work that a program gives to other processes. On macOS and Windows those begin empty, and Linux copies the program."""

import http.client
import json
import multiprocessing
import os
import sys
import types
from concurrent.futures import ProcessPoolExecutor

import pytest
from conftest import BODY, GITHUB, SAFE, WEATHER, content

import sealedkeys

METHODS = multiprocessing.get_all_start_methods()
ADDRESS = "7 Zebra Lane"


def ask_model(port, text):
    line = http.client.HTTPConnection("127.0.0.1", port)
    line.request("POST", "/v1/chat/completions", json.dumps({"model": "m", "messages": [{"role": "user", "content": text}]}), {"content-type": "application/json"})
    line.getresponse().read()
    return os.getpid(), sealedkeys.reveal(text), sealedkeys.scrub("mail to ada@example.org or bob@example.org")


def ask_from_a_child(how, port, text):
    with ProcessPoolExecutor(1, mp_context=multiprocessing.get_context(how)) as pool:
        return pool.submit(ask_model, port, text).result()


@pytest.fixture(params=METHODS)
def pool(request):
    with ProcessPoolExecutor(1, mp_context=multiprocessing.get_context(request.param)) as pool:
        yield pool


def test_a_new_process_is_guarded_too(service, pool):
    where = sealedkeys.hide(ADDRESS, "HOME")
    sealedkeys.start(personal=True, quiet=True)
    pid, real, found = pool.submit(ask_model, service.http.server_port, f"{BODY['messages'][0]['content']}, {ADDRESS}").result()
    assert pid != os.getpid()
    assert content(service) == f"{SAFE}, {where}"
    assert real.endswith(ADDRESS)
    # the parent may know another person as EMAIL_2, so what a child finds has a name of its own
    assert found == f"mail to [hidden:EMAIL_P{pid}] or [hidden:EMAIL_P{pid}_2]"
    assert sealedkeys.reveal(found) == found


@pytest.mark.parametrize("package", ["billiard", "multiprocess"])
def test_copies_of_multiprocessing(service, package):
    """Celery and Hugging Face's datasets each use one."""
    processes = pytest.importorskip(package)
    sealedkeys.start(quiet=True)
    process = processes.get_context("spawn").Process(target=ask_model, args=(service.http.server_port, f"{GITHUB} there"))
    process.start()
    process.join(30)
    assert process.exitcode == 0
    assert content(service) == "[hidden:GITHUB_TOKEN] there"


def test_another_interpreter_in_the_same_process(service):
    interpreters = pytest.importorskip("concurrent.interpreters")
    from concurrent.futures import InterpreterPoolExecutor

    sealedkeys.hide(ADDRESS, "ADDRESS")
    sealedkeys.start(quiet=True)
    find_this_file = f"import sys; sys.path.append({os.path.dirname(__file__)!r})"
    with InterpreterPoolExecutor(1, initializer=exec, initargs=(find_this_file,)) as pool:
        text = pool.submit(ask_model, service.http.server_port, f"{GITHUB} at {ADDRESS}").result()[1]
    assert content(service) == "[hidden:GITHUB_TOKEN] at [hidden:ADDRESS]"
    assert text == f"{GITHUB} at {ADDRESS}"  # reveal() knows them there too
    sealedkeys.stop()
    new = interpreters.create()
    new.exec("import sys; assert 'sealedkeys' not in sys.modules")
    new.close()


class FakeRay(types.ModuleType):
    """The two things of Ray that sealedkeys touches."""

    SCRIPT_MODE, WORKER_MODE = 0, 1

    def __init__(self, mode=None):
        super().__init__("ray._private.worker")
        self.global_worker = types.SimpleNamespace(mode=mode)
        self.connect = lambda node, session, mode=1, job_config=None: job_config


class Config:
    def __init__(self, **env):
        self.runtime_env = env

    def set_runtime_env(self, env):
        self.runtime_env = env


def test_ray(capsys, monkeypatch):
    ray = FakeRay()
    monkeypatch.setitem(sys.modules, "ray._private.worker", ray)
    sealedkeys.allow("WEATHER_KEY", "api.weather.example")
    sealedkeys.hide("Mira Example", "CUSTOMER")
    sealedkeys.start(personal=True)
    done = []
    env = ray.connect("node", "session", mode=0, job_config=Config(pip=["x"], worker_process_setup_hook=lambda: done.append(1))).runtime_env
    assert env["pip"] == ["x"]
    assert "don't know what you named with hide()" in capsys.readouterr().err
    held = str([cell.cell_contents for cell in env["worker_process_setup_hook"].__closure__])
    assert "api.weather.example" in held and WEATHER not in held and "Mira" not in held
    sealedkeys.stop()
    env["worker_process_setup_hook"]()
    assert done == [1]
    assert sealedkeys.scrub(f"{WEATHER} mira@shop.example.com Mira Example") == f"[hidden:WEATHER_KEY] [hidden:EMAIL_P{os.getpid()}] Mira Example"
    assert sealedkeys._kept.allowed == {"WEATHER_KEY": ("api.weather.example",)}
    named = ray.connect("node", "session", 0, Config(worker_process_setup_hook="os.getcwd")).runtime_env
    named["worker_process_setup_hook"]()
    untouched = Config()
    assert ray.connect("node", "session", job_config=untouched).runtime_env == {}
    job = Config(env_vars={"__RAY_WORKER_PROCESS_SETUP_HOOK_ENV_VAR": "x"})
    assert "worker_process_setup_hook" not in ray.connect("node", "session", mode=0, job_config=job).runtime_env
    assert "Call sealedkeys.start() in that function" in capsys.readouterr().err


def test_ray_that_started_first(capsys, monkeypatch):
    monkeypatch.setitem(sys.modules, "ray._private.worker", FakeRay(mode=0))
    sealedkeys.start()
    assert "Call sealedkeys.start() before ray.init()" in capsys.readouterr().err


def test_a_process_of_a_process(service):
    sealedkeys.hide(ADDRESS, "HOME")
    sealedkeys.start(quiet=True)
    child = multiprocessing.get_context("spawn")
    with ProcessPoolExecutor(1, mp_context=child) as pool:
        pool.submit(ask_from_a_child, "spawn", service.http.server_port, f"{GITHUB} {ADDRESS}").result()
    assert content(service) == "[hidden:GITHUB_TOKEN] [hidden:HOME]"


def test_a_new_process_after_stop(service, pool):
    assert pool.submit(ask_model, service.http.server_port, GITHUB).result()[1:] == (GITHUB, "mail to ada@example.org or bob@example.org")
    assert content(service) == GITHUB


def test_a_tool_may_have_what_a_child_found():
    guard = sealedkeys._kept
    guard.moved()
    guard.personal = True
    text = sealedkeys.scrub("ada@example.org and bob@example.org")
    assert sealedkeys.trusted("EMAIL")(lambda to: to)(text) == "ada@example.org and bob@example.org"
