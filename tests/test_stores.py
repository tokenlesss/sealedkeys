"""Secrets from a password store, or typed in. Every one is made up, and nothing is asked over the network."""

import getpass
import io
import json
import types

import pytest

import sealedkeys

VALUE = "vK3-orange-Lantern-77x"  # looks like nothing in particular


@pytest.fixture(autouse=True)
def on(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    sealedkeys.start(quiet=True)
    yield
    sealedkeys.stop()


def seen(text=f"it said {VALUE} was wrong"):
    return sealedkeys.scrub(text)


def test_nothing_is_known_before():
    assert VALUE in seen()


@pytest.mark.parametrize(
    ("prompt", "name"),
    [("Password: ", "PASSWORD"), ("Enter your Groq API key: ", "GROQ_API_KEY"), ("Paste the token for GitHub here:", "TOKEN_GITHUB"), ("PIN for my bank", "PIN_BANK_PASSWORD")],
)
def test_typed_in(monkeypatch, prompt, name):
    sealedkeys.stop()
    monkeypatch.setattr(getpass, "getpass", lambda prompt="Password: ", stream=None: VALUE)
    sealedkeys.start(quiet=True)
    assert getpass.getpass(prompt) == VALUE
    assert seen() == f"it said [hidden:{name}] was wrong"


def test_a_better_name_from_the_settings(monkeypatch):
    sealedkeys.stop()
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": VALUE)
    sealedkeys.start(quiet=True)
    monkeypatch.setenv("WEATHER_API_KEY", getpass.getpass())
    assert seen() == "it said [hidden:WEATHER_API_KEY] was wrong"


def test_a_short_answer_is_left_alone(monkeypatch):
    sealedkeys.stop()
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": "1234")
    sealedkeys.start(quiet=True)
    getpass.getpass()
    assert seen("1234 apples") == "1234 apples"


def test_keyring():
    keyring = pytest.importorskip("keyring")
    from keyring.backend import KeyringBackend

    class Fake(KeyringBackend):
        priority = 1

        def get_password(self, service, username):
            return VALUE if username == "me" else None

        def set_password(self, service, username, password): ...

    before = keyring.get_keyring()
    keyring.set_keyring(Fake())
    try:
        assert keyring.get_password("shop", "nobody") is None
        assert keyring.get_password("shop", "me") == VALUE
    finally:
        keyring.set_keyring(before)
    assert seen() == "it said [hidden:SHOP_ME_PASSWORD] was wrong"


def test_pydantic():
    pydantic = pytest.importorskip("pydantic")

    class Settings(pydantic.BaseModel):
        key: pydantic.SecretStr

    assert Settings(key=VALUE).key.get_secret_value() == VALUE
    assert seen() == "it said [hidden:SECRET] was wrong"
    for plain in ("not-needed", "sk-no-key-required", "EMPTY", "your-api-key-1"):
        pydantic.SecretStr(plain)
        assert seen(plain) == plain


def test_amazon():
    client = pytest.importorskip("botocore.client")
    answers = {
        "GetSecretValue": {"Name": "prod/shop", "SecretString": json.dumps({"username": "shop-admin", "password": VALUE, "host": "db.internal", "port": 5432})},
        "GetParameter": {"Parameter": {"Name": "/prod/mail/token", "Type": "SecureString", "Value": "mk8-violet-Harbor-31q"}},
        "GetParameters": {"Parameters": [{"Name": "/prod/color", "Type": "String", "Value": "dark-green-number-7"}]},
    }

    class Fake(client.BaseClient):
        def __init__(self): ...

    sealedkeys.stop()
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(client.BaseClient, "_make_api_call", lambda self, operation, params: answers[operation])
        sealedkeys.start(quiet=True)
        for operation, answer in answers.items():
            assert Fake()._make_api_call(operation, {}) == answer
        assert seen(f"shop-admin {VALUE} db.internal mk8-violet-Harbor-31q dark-green-number-7") == (
            "shop-admin [hidden:password] db.internal [hidden:PROD_MAIL_TOKEN] dark-green-number-7"
        )
        sealedkeys.stop()


def test_google():
    module = pytest.importorskip("google.cloud.secretmanager_v1.services.secret_manager_service.client")
    answer = types.SimpleNamespace(name="projects/1/secrets/mail-token/versions/3", payload=types.SimpleNamespace(data=VALUE.encode()))
    sealedkeys.stop()
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(module.SecretManagerServiceClient, "access_secret_version", lambda self, name=None: answer)
        sealedkeys.start(quiet=True)
        module.SecretManagerServiceClient.access_secret_version(None, name=answer.name)
        assert seen() == "it said [hidden:MAIL_TOKEN] was wrong"
        sealedkeys.stop()


def test_azure():
    secrets = pytest.importorskip("azure.keyvault.secrets")
    made = secrets.KeyVaultSecret(secrets.SecretProperties(None, "https://shop.vault.azure.net/secrets/mail-token/1"), VALUE)
    assert made.value == VALUE
    assert seen() == "it said [hidden:MAIL_TOKEN] was wrong"


def test_vault(monkeypatch):
    adapters = pytest.importorskip("hvac.adapters")
    answer = {"data": {"data": {"db_password": VALUE, "color": "green"}, "metadata": {"version": 1}}}
    sealedkeys.stop()
    monkeypatch.setattr(adapters.JSONAdapter, "request", lambda self, method, url: answer)
    sealedkeys.start(quiet=True)
    assert adapters.JSONAdapter.request(None, "get", "/v1/secret/data/shop") == answer
    assert seen(f"green {VALUE}") == "green [hidden:db_password]"


def test_dotenv_values():
    dotenv = pytest.importorskip("dotenv")
    assert dotenv.dotenv_values(stream=io.StringIO(f"MAIL_PASSWORD={VALUE}\nCOLOR=light-green-12\n"))["MAIL_PASSWORD"] == VALUE
    assert seen(f"light-green-12 {VALUE}") == "light-green-12 [hidden:MAIL_PASSWORD]"


def test_streamlit_and_files_with_one_secret(tmp_path, monkeypatch):
    (tmp_path / ".streamlit").mkdir()
    (tmp_path / ".streamlit/secrets.toml").write_text(f'color = "green"\n[database]\npassword = "{VALUE}"\n')
    assert seen() == "it said [hidden:password] was wrong"
    (tmp_path / "db").write_text("mk8-violet-Harbor-31q\n")
    monkeypatch.setenv("QUEUE_PASSWORD_FILE", str(tmp_path / "db"))
    monkeypatch.setattr("sealedkeys._secrets.RUN_SECRETS", tmp_path / "run")
    (tmp_path / "run").mkdir()
    (tmp_path / "run/mail").write_text("zz4-silver-Meadow-90p")
    assert seen("mk8-violet-Harbor-31q zz4-silver-Meadow-90p") == "[hidden:QUEUE_PASSWORD] [hidden:MAIL]"


def test_a_store_that_changed_does_not_stop_the_program(monkeypatch, capsys):
    sealedkeys.stop()
    monkeypatch.setattr(getpass, "getpass", lambda **kw: VALUE)
    sealedkeys.start()
    assert getpass.getpass(anything=1) == VALUE
    assert "SyntaxError" not in capsys.readouterr().err
