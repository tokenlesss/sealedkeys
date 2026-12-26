"""Secrets that a program gets from a password store, or that someone types in. Without this they look like any other text."""

from __future__ import annotations

import inspect
import json
import re
from collections.abc import Callable, Iterable
from typing import Any

from ._guard import MARK, Guard
from ._judge import looks_random, looks_real
from ._secrets import from_setting, is_secret_name, weak

_ASKS = re.compile(r"\b(?:please|enter|type|paste|input|provide|give|your|my|the|an?|in|here|now|for|to)\b|[^\w\s-]", re.IGNORECASE)


def _name(words: str) -> str:
    """OPENAI_API_KEY for prod/openai/api-key or "Enter your OpenAI API key: "."""
    name = re.sub(r"\W+", "_", words).strip("_").upper()
    if not name or len(name) > 50:
        return "PASSWORD"
    return name if is_secret_name(name) else f"{name}_PASSWORD"


def _give(guard: Guard, name: str, value: Any, named: bool = True) -> None:
    if isinstance(value, bytes | bytearray):
        try:
            value = value.decode()
        except UnicodeDecodeError:
            return
    if isinstance(value, str) and not weak(value := value.strip()) and not MARK.search(value):
        guard.given.append((name, value, named))


def _fields(guard: Guard, values: Iterable[tuple[Any, Any]], sure: bool = True) -> None:
    """Several values with names. Some of them are no secrets, such as the address of a database."""
    for name, value in values:
        if isinstance(value, dict):
            _fields(guard, value.items(), sure)
        elif isinstance(name, str) and isinstance(value, str):
            if secret := from_setting(name, value):
                _give(guard, *secret)
            elif sure and "://" not in value and looks_random(value, 16):
                _give(guard, _name(name), value)


def _whole(guard: Guard, name: str, value: Any) -> None:
    """One secret, which may be several in JSON."""
    try:
        inside = json.loads(value)
    except (ValueError, TypeError):
        inside = None
    if isinstance(inside, dict):
        _fields(guard, inside.items())
    else:
        _give(guard, _name(name), value)


def _typed(guard: Guard, answer: Any, prompt: Any = "Password: ", *_: Any, **__: Any) -> None:
    _give(guard, _name(_ASKS.sub(" ", str(prompt))), answer)


def _typed_in_notebook(guard: Guard, answer: Any, _: Any, prompt: Any = "", *__: Any, password: bool = False, **___: Any) -> None:
    if password:
        _typed(guard, answer, prompt)


def _by_name(guard: Guard, answer: Any, *names: Any, **more: Any) -> None:
    _give(guard, _name("_".join(str(name) for name in (*names, *more.values()) if name)), answer)


def _kaggle(guard: Guard, answer: Any, _: Any, label: Any = "", *__: Any) -> None:
    _give(guard, _name(str(label)), answer)


def _amazon(guard: Guard, answer: Any, _: Any, operation: str = "", *__: Any) -> None:
    if operation in ("GetSecretValue", "BatchGetSecretValue"):
        for secret in answer.get("SecretValues", [answer]):
            _whole(guard, secret.get("Name", ""), secret.get("SecretString") or secret.get("SecretBinary"))
    elif operation in ("GetParameter", "GetParameters", "GetParametersByPath"):
        for one in answer.get("Parameters", [answer.get("Parameter", {})]):
            if one.get("Type") == "SecureString":
                _whole(guard, one.get("Name", ""), one.get("Value"))
    elif "Credentials" in answer and isinstance(answer["Credentials"], dict):  # a login for a short time
        _fields(guard, ((f"AWS_{key}", value) for key, value in answer["Credentials"].items()))


def _google(guard: Guard, answer: Any, *_: Any, **__: Any) -> None:
    _whole(guard, answer.name.split("/secrets/")[-1].split("/")[0], answer.payload.data)


def _azure(guard: Guard, _: Any, secret: Any, *__: Any, **___: Any) -> None:
    _whole(guard, secret.name or "", secret.value)


def _vault(guard: Guard, answer: Any, *_: Any, **__: Any) -> None:
    if isinstance(answer, dict) and isinstance(answer.get("data"), dict):
        _fields(guard, answer["data"].items())


def _marked(guard: Guard, _: Any, __: Any, value: Any = "", *___: Any, **____: Any) -> None:
    """A value that the program itself marks as a secret. Many programs do that with words such as "not-needed" too."""
    if isinstance(value, str) and looks_real(value):
        _give(guard, "SECRET", value, named=False)


def _env_file(guard: Guard, answer: Any, *_: Any, **__: Any) -> None:
    if isinstance(answer, dict):
        _fields(guard, answer.items(), sure=False)


# Module: what gives out secrets in it, and what learns from the answer
STORES: dict[str, tuple[tuple[str, Callable[..., None]], ...]] = {
    "getpass": (("getpass", _typed),),
    "ipykernel.kernelbase": (("Kernel._input_request", _typed_in_notebook),),
    "keyring": (("get_password", _by_name),),
    "google.colab.userdata": (("get", _by_name),),
    "kaggle_secrets": (("UserSecretsClient.get_secret", _kaggle),),
    "botocore.client": (("BaseClient._make_api_call", _amazon),),
    "aiobotocore.client": (("AioBaseClient._make_api_call", _amazon),),
    "google.cloud.secretmanager_v1.services.secret_manager_service.client": (("SecretManagerServiceClient.access_secret_version", _google),),
    "google.cloud.secretmanager_v1.services.secret_manager_service.async_client": (("SecretManagerServiceAsyncClient.access_secret_version", _google),),
    "azure.keyvault.secrets._models": (("KeyVaultSecret.__init__", _azure),),
    "hvac.adapters": (("JSONAdapter.request", _vault),),
    "pydantic.types": (("_SecretBase.__init__", _marked),),
    "pydantic.v1.types": (("SecretStr.__init__", _marked),),
    "dotenv.main": (("DotEnv.dict", _env_file),),
}


def learning(original: Any, learn: Callable[..., None], current: Callable[[], Guard | None]) -> Any:
    """The same function, and sealedkeys learns from what it gives."""

    def tell(answer: Any, args: Any, kw: Any) -> Any:
        guard = current()
        if guard is not None:
            try:
                learn(guard, answer, *args, **kw)
            except Exception:  # noqa: BLE001, another version of that package. The program goes on, and shapes are still recognised.
                guard.say(f"can't read what {original.__module__} gives, so tell sealedkeys about secrets from there with sealedkeys.hide(value)")
        return answer

    if inspect.iscoroutinefunction(original):

        async def run_async(*args: Any, **kw: Any) -> Any:
            return tell(await original(*args, **kw), args, kw)

        return run_async

    def run(*args: Any, **kw: Any) -> Any:
        return tell(original(*args, **kw), args, kw)

    return run
