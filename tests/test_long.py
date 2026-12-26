"""Programs that run for long and meet many people. Every value here is made up."""

import json
import random
import threading
import time

import pytest

import sealedkeys
from sealedkeys import _guard, _index, _secrets

AI = "https://api.openai.com/v1/chat/completions"


@pytest.fixture
def guard(monkeypatch):
    for name in ("GITHUB_TOKEN", "OPENAI_API_KEY", "DB_PASSWORD", "WEATHER_KEY"):
        monkeypatch.delenv(name)
    new = _guard.Guard(quiet=True)
    new.personal = True
    return new


def send(guard, text):
    body = json.dumps({"model": "m", "messages": [{"role": "user", "content": text}]}).encode()
    change = guard.outgoing(AI, [], body)
    return json.loads(change.body if change else body)["messages"][0]["content"]


def test_two_thousand_customers(guard):
    start = time.process_time()
    for i in range(2000):
        assert send(guard, f"Mail user{i}@shop.example or call +1 415 555 {i:04d}. She asks about her order.") == (
            f"Mail [hidden:EMAIL{f'_{i + 1}' if i else ''}] or call [hidden:PHONE{f'_{i + 1}' if i else ''}]. She asks about her order."
        )
    assert time.process_time() - start < 30  # about 2 seconds. It was minutes.
    assert send(guard, "user7@shop.example, USER1500@shop.example, user2000@shop.example") == "[hidden:EMAIL_8], [hidden:EMAIL_1501], [hidden:EMAIL_2001]"


def test_the_index_finds_what_a_search_for_each_finds():
    r = random.Random(4)
    letters = 'abcXYZ019 -_=/+éßΣσςİ\n"\\'
    index, secrets = _index.Index(), []
    for i in range(600):
        value = "".join(r.choice(letters) for _ in range(r.randint(3, 14)))
        secret = _secrets.Secret(f"S{i}", value, private=i % 2 == 0, forms=_secrets.forms(value))
        secrets.append(secret)
        index.add(secret)
        if i in (5, 599):
            for _ in range(200):
                parts = [r.choice(r.choice(secrets).forms) for _ in range(3)] + ["".join(r.choice(letters) for _ in range(30))]
                text = "".join(r.sample(parts, 4))
                found = {(form, s.name) for form, s in index.look(text)}
                assert {(form, s.name) for s in secrets for form in s.forms if form in text} <= found
                assert {(form, s.name) for s in secrets if s.private for form in s.forms if form in text.swapcase()} <= {(f, s.name) for f, s in index.look(text.swapcase())}
                assert [len(form) for form, _ in index.look(text)] == sorted((len(form) for form, _ in index.look(text)), reverse=True)


def test_values_not_seen_for_long_are_forgotten(guard, monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(_guard, "KEEP", 20)
    monkeypatch.setattr(_guard.time, "monotonic", lambda: now[0])
    guard.add("BOSS", "boss@shop.example", private=True)  # named by a person, so never forgotten
    old = "Mail user0@shop.example, password=Hq7Wz3Kd9Pn"
    hidden = send(guard, old)
    for i in range(1, 31):
        send(guard, f"Mail user{i}@shop.example")
    assert len(guard.secrets) == 33
    now[0] += 3500
    assert send(guard, "Mail user30@shop.example") == "Mail [hidden:EMAIL_31]"  # seen again, so it stays
    now[0] += 200
    assert send(guard, "Mail user31@shop.example and boss@shop.example") == "Mail [hidden:EMAIL_32] and [hidden:BOSS]"
    assert set(guard.secrets) == {"BOSS", "EMAIL_31", "EMAIL_32"}
    assert send(guard, old) == hidden.replace("EMAIL", "EMAIL_33").replace("password]", "password_2]")  # found again, and no name is used twice
    assert sum(guard.events.values()) == 37
    assert guard.events["hid", "EMAIL", "the AI model at api.openai.com"] == 30


def test_threads_that_find_the_same_things(guard, monkeypatch):
    monkeypatch.setattr(_guard, "KEEP", 50)
    monkeypatch.setattr(_guard, "KEEP_FOR", 1)
    leaks = []

    def work(seed):
        r = random.Random(seed)
        for _ in range(60):
            people = [r.randrange(200) for _ in range(3)]
            out = send(guard, " ".join(f"user{i}@shop.example password=Hq{i:05d}Wz3Kd{i}x" for i in people))
            leaks.extend(i for i in people if f"user{i}@" in out or f"Hq{i:05d}" in out)

    threads = [threading.Thread(target=work, args=(seed,)) for seed in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not leaks


def test_it_stops_telling_you_about_each_customer(capsys):
    sealedkeys.start(personal=True)
    capsys.readouterr()
    for i in range(20):
        send(sealedkeys._kept, f"Mail user{i}@shop.example")
    said = capsys.readouterr().err.splitlines()
    assert len(said) == 6
    assert "hid EMAIL_5 from the AI model at api.openai.com" in said[4]
    assert "and more like EMAIL" in said[5]
    assert len([e for e in sealedkeys.report() if e.name.startswith("EMAIL")]) == 20
