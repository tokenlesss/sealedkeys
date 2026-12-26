"""Whether a value is a secret: how it looks, and what it is called."""

from __future__ import annotations

import re

from ._secrets import weak

_ENDING = r"(?:[_-]?(?:\d{1,2}|PROD(?:UCTION)?|DEV(?:ELOPMENT)?|STAGING|TEST|LIVE|OLD|NEW|V\d|VALUE))*$"
HUMAN = re.compile(r"(?:PASS(?:WORD|WD|PHRASE|CODE)?|PWD|(?<=_)PW|PSK)" + _ENDING)  # chosen by a person, so it may hold words
_RANDOM = re.compile(
    r"(?:SECRET(?:[_-]?STRING)?|TOKEN|CREDENTIALS?|(?:API|APP|APPLICATION|ACCESS|ACCOUNT|PRIVATE|SECRET|SIGNING|SIGNATURE|ENCRYPTION|AUTH|SERVICE|MASTER|LICENSE|DEPLOY|ADMIN|SHARED|SAS|SUBSCRIPTION|FUNCTIONS?|MASTER)[_-]?KEY)"
    + _ENDING
)
_LONG = re.compile(r"(?:(?<![A-Z])AUTH|AUTHORIZATION|COOKIE|JWT|[A-Z0-9]_KEY)" + _ENDING)  # often harmless, so the value has to look like a key by itself
_PASSING = re.compile(r"^SIGNINGKEY$|PAGE|NEXT|CONTINUATION|CURSOR|CSRF|XSRF|AUTHENTICITY|SYNC|CANCEL|PUBLIC|PUBLISHABLE|RESUME|DESIGN")
_LOOKUP_KEY = re.compile(
    r"(?:PRIMARY|FOREIGN|SORT|CACHE|PARTITION|OBJECT|IDEMPOTENCY|ROW|GROUP|MAP|HASH|INDEX|STORAGE|SESSION|SITE|UNIQUE|SHARD|DEDUP\w*|LOOKUP|TRANSLATION|I18N|STATE|QUERY|REGISTRY|HKEY\w*)_KEY$"
)
EXAMPLE = re.compile(
    r"example|your[-_ ]|change[-_]?(?:me|it|this)|placeholder|xxxx|\*\*\*|\.\.\.|1234567|abcdefg|258EAFA5-E914|replace[-_]|redacted|dummy|insert[-_]|\[hidden:|<\w+>|\$\{|\{\{|%\(",
    re.IGNORECASE,
)

_VOWEL = re.compile(r"[aeiou]", re.IGNORECASE)
_RUN = re.compile(r"[A-Z]?[a-z]{3,}|[A-Z]{4,}")


def wordy(value: str) -> bool:
    """Whether most of a value is words, as in user_token_v2 or GetAccessKeyId, and not random characters."""
    inside = sum(len(run) for run in _RUN.findall(value) if _VOWEL.search(run) and not re.search(r"[^aeiouy]{5}", run, re.IGNORECASE))
    return inside > 0.55 * len(re.sub(r"[^A-Za-z0-9]", "", value))


def _mixed(value: str) -> bool:
    if re.search(r"\d", value):
        return bool(re.search(r"[A-Za-z]", value))
    return len(value) >= 14 and len(re.findall(r"[a-z][A-Z]", value)) >= 3 and not wordy(value)  # yqDVtkqPECriaLRi


def looks_real(value: str) -> bool:
    """Whether a value in some text is a real secret, and not code or an example."""
    if weak(value) or not _mixed(value) or "://" in value or "::" in value or value.startswith(("pass:", "*:", "x:")) or EXAMPLE.search(value):
        return False
    if re.fullmatch(r"\$(?:env:)?(?:[A-Z_][A-Z0-9_]*|[a-z_][a-z0-9_]*)|%\w+%", value):
        return False  # a variable: $DB_PASS_1
    if re.fullmatch(r"[A-Za-z_$][\w$]*(?:\??\.[A-Za-z_$][\w$]*)+", value) and (len(value) < 20 or wordy(value)):  # settings.OAUTH2_TOKEN
        return False
    return not re.fullmatch(r"[\d.,:/_-]*(?:px|em|rem|ms|s|kb|mb|gb|k|m|x|d|h|min|st|nd|rd|th)?", value, re.IGNORECASE)


def looks_random(value: str, shortest: int = 10) -> bool:
    if len(value) < shortest or len(set(value)) < min(8, len(value) / 2) or re.search(r"[\s\"{}]", value):
        return False
    if len(value) >= 16 and re.fullmatch(r"[A-Za-z0-9]+=*", value) and len(re.findall(r"\d+", value)) >= 3:
        return True  # digits all over it
    if len(value) >= 20 and re.fullmatch(r"\w[\w+/]+=*", value) and len(re.findall(r"\d+", value)) >= 4 and len(re.findall(r"[a-z][A-Z]|[A-Z][a-z]", value)) >= 4:
        return True  # also with a / in it, as in Amazon's keys
    if wordy(value):
        return False
    if re.fullmatch(r"(?:[A-Za-z]+|\d+)(?:[-_./:](?:[A-Za-z]+|\d+))+", value) or re.fullmatch(r"(?:[A-Za-z]{2,}\d{0,2}[-_])+[A-Za-z]{2,}\d{0,2}", value):
        return False  # aes-256-gcm, oauth2-proxy-v7, uploads/2025/photo.png
    if "/" in value and re.search(r"\.\w{2,5}$", value):
        return False  # a file
    return not re.search(r"^[~/.@$&%#!]|/\w*/|\.(?:py|js|ts|json|pem|key|crt|txt|ya?ml|md|html?|com|org|net|io|dev)$", value) or len(value) >= 40


def gives_away(name: str, value: str, code: bool = False) -> bool:
    """Whether name=value, found in some text, gives away a secret."""
    name = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name.rsplit(".", 1)[-1]).upper().replace("-", "_")
    if not (HUMAN.search(name) or _RANDOM.search(name) or _LONG.search(name)):
        return False
    if _PASSING.search(name) or not looks_real(value) or (code and value.isalpha()):
        return False
    if HUMAN.search(name):
        if code and (re.fullmatch(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+", value) or (wordy(value) and re.fullmatch(r"\w+_\w+|\w*[a-z][A-Z]\w*", value))):
            return False  # another variable, or a type: password = db_password2
        return len(value) >= 8
    if _RANDOM.search(name):
        return looks_random(value)
    return bool(_LONG.search(name)) and not _LOOKUP_KEY.search(name) and looks_random(value, 20)
