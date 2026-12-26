"""Finds secrets in some text that nobody named: a key in a file, a password in a log line."""

from __future__ import annotations

import base64
import re
from collections.abc import Iterator
from itertools import chain
from typing import Any

from . import _apart, _secrets
from ._judge import EXAMPLE, HUMAN, gives_away, looks_random, looks_real, wordy
from ._secrets import PEM, SERVICES, SHAPES, START, URL_LOGIN

# 1. Keys that look like nothing else are in _secrets.SHAPES.

# 2. A word that says a secret comes next. The rest of its name, and the value, are read from there.
_WORD = re.compile(
    r"pass(?:word|wd|phrase|code)?|pwd|secret|token|credentials?|auth(?:orization)?|(?<=[\w.-])key|key(?=[_-])|cookie|jwt|bearer|sshpass|_pw\b|\bpsk\b|(?<=[a-z])[ ]key(?=[ \t]*[*_]*:)",
    re.IGNORECASE,
)
_BEFORE = re.compile(r"[\w.-]*\Z")
_CALLED = re.compile(r"\.|(?:[\w.-]*\.)?(?:set|with|use)[_A-Z]")
_AFTER = re.compile(r"[\w-]{0,80}+")
_QUOTE = r"""\\*["'`]"""
_SIGN = re.compile(  # what can stand between a name and its value
    rf"""(?P<assign>(?:{_QUOTE})?\]?[ \t]*(?::[ \t]*(?:&(?:'\w+[ ])?)?[A-Za-z_][\w.|\[\] ]{{0,30}}=(?=[ \t]*[bru]{{0,2}}["'])|=(?![=~>])|[:?]{{1,3}}=|=>|\|\||\?\?|:[*_]{{2}}|:(?!:)|[*_]{{2}}:)[ \t]*)"""
    rf"""|(?P<pair>{_QUOTE}[ \t]*,[ \t]*(?={_QUOTE}))"""  # define("NAME", "value")
    rf"""|(?P<call>\([ \t]*(?={_QUOTE}))"""  # setPassword("value")
    r"""|(?P<tag>>(?=[^<\s]))"""  # <password>value</password>
    r"""|(?P<attribute>["'][ \t]+value[ \t]*=[ \t]*(?=["']))"""  # <add key="Password" value="..."/>
    r"""|(?P<cell>`?[ \t]*\|[ \t]*)"""  # | NAME | value |
    r"""|(?P<prose>[ \t]+(?:is|was)[ \t]*:?[ \t]+)"""  # the password is ...
    r"""|(?P<space>[ \t]+)"""  # --password value
)
_QUOTED = re.compile(r"""(?:[bruf]{1,2})?(?P<open>\\*["'`])(?P<value>(?:[^"'`\\\s]|\\u[0-9a-fA-F]{4}|\\/)+)(?P=open)""")
_BARE = re.compile(r"""(?P<value>(?:[^\s"'`\\,;<>|(){}\[\]]|\\u[0-9a-fA-F]{4}|\\/)+)(?![(\[{])""")
_IN_LINK = re.compile(r"""(?P<value>[^\s"'`\\,;<>|(){}\[\]&#]+)""")
_AT = r"(?:(?<![\w-])|(?<=\\[nrt]))"  # where a command begins, also after a line end that JSON writes as \n
_FLAG = re.compile(r"--|-[A-Za-z]{5}")  # --password value, or -password value
_SETS = re.compile(_AT + r"""(?:set|setx|config)[ ]+(?:-{1,2}[\w-]+[ ]+)*["']?[^\s"']{0,40}\Z""", re.IGNORECASE)  # setx API_KEY value
_SCHEME = re.compile(r"[A-Za-z][\w-]{2,20}[ \t]+")  # Authorization: Bearer ...

_CALL = re.compile(r"""\w\([ \t]*\\*["']\Z""")

# 3. Places where a secret stands without a name.
_START = r"(?:\b|(?<=\\[nrt]))"  # of a word, also after a line end that JSON writes as \n
_SPOKEN = ("password", "passphrase", "token", "secret", "api key", "api_key", "api-key")
_PLACES = [  # each with the words of which one has to be in the text, because looking for those first is quick
    ((":",), r"""(?:^|(?<=[\s"'])|(?<=\\n))[\w.*-]{1,80}:\d{2,5}:[\w.*-]{1,60}:[\w.*-]{1,60}:(?P<pgpass>[^\s:"'\\/]{6,})(?=$|[\s"'\\])"""),  # .pgpass
    (("key=", "appid="), r"""(?:[?&;]|\\u0026)(?:key|appid)=(?P<link>[^\s"'`\\,;<>|(){}\[\]&#]{10,})"""),  # in an address, such as ?key=...
    (("login",), _START + r"""login(?:\s|\\n)+[^\s\\]{1,80}(?:\s|\\n)+password[ \t]+(?P<netrc>[^\s"'\\]{6,})"""),
    (("<auth-user-pass>",), r"""<auth-user-pass>(?:\s|\\n)*[^\s<\\]{1,80}(?:\s|\\n)+(?P<openvpn>[^\s<\\]{6,})(?:\s|\\n)*</auth-user-pass>"""),
    (("://",), r"""://(?P<address>[A-Za-z0-9_.~+-]{20,}):?@(?![\w.:-]+/\d+\b)[\w.-]+"""),  # https://token@github.com, but not the address of a Sentry project
    (  # login: me / password
        (" / ",),
        _START + r"""(?:login|log in with|user|username|credentials|creds|account)[ ]*:?[ ]+(?:is[ ]+)?[^\s/]{2,80}[ ]/[ ](?P<pair>[^\s"'`<>()\\/]{8,})(?=[\s\\"'`.,)]|\Z)""",
    ),
    (
        _SPOKEN,
        _START + r"""(?:password|passphrase|api[ _-]key|token|secret)[ ](?:for[ ][^.:\n]{1,40}?[ ])?(?:is|was|to)[ ]*:?[ ]+["'`]?(?P<said>[^\s"'`<>()\\]{8,})""",
    ),
    (
        _SPOKEN,
        _START + r"""(?:use|with|enter|type|try)[ ]+["'`]?(?P<used>[^\s"'`<>()\\]{8,})["'`]?[ ]+as[ ](?:the|your|its|my|a)?[ ]?(?:password|passphrase|secret|token|api key)\b""",
    ),
]
_PORT = re.compile(r":\d{2,5}:[\w.*-]")
# What a password is stored as. Someone who has it can try passwords on it for as long as they like.
_D = r"\$\$?"  # two of them in a Docker Compose file
_HASH = re.compile(
    rf"(?<![\\\w$])(?:{_D}2[abxy]{_D}\d\d{_D}[A-Za-z0-9./]{{53}}"
    rf"|{_D}(?:1|apr1){_D}[A-Za-z0-9./]{{1,8}}{_D}[A-Za-z0-9./]{{22}}"
    rf"|{_D}5{_D}(?:rounds=\d+{_D})?[A-Za-z0-9./]{{1,16}}{_D}[A-Za-z0-9./]{{43}}"
    rf"|{_D}6{_D}(?:rounds=\d+{_D})?[A-Za-z0-9./]{{1,16}}{_D}[A-Za-z0-9./]{{86}}"
    rf"|{_D}g?y{_D}[A-Za-z0-9./]{{3,8}}{_D}[A-Za-z0-9./]{{4,86}}{_D}[A-Za-z0-9./]{{43}}"
    rf"|{_D}argon2(?:id?|d){_D}v=\d+{_D}[mtp=,\d]{{10,40}}{_D}[A-Za-z0-9+/]{{11,88}}{_D}[A-Za-z0-9+/]{{16,88}}"
    r"|(?:pbkdf2[_:]sha\d+[:$]\d+|scrypt:\d+:\d+:\d+)\$[A-Za-z0-9+/.-]{8,64}\$[A-Za-z0-9+/]{32,128}={0,2}"
    r"|SCRAM-SHA-256\$\d+:[A-Za-z0-9+/=]{16,64}\$[A-Za-z0-9+/=]{44}:[A-Za-z0-9+/=]{44})(?![\w/])"
)
# Commands that get a password without naming it. Each has a word that is looked for first, because that is quick.
_ESCAPED = re.compile(r"(?<!\\)(\\++)(?:([nr])|t)")  # a line end in JSON, and three of these before it are a \\ at the end of the line
_ARGS = r"(?:\\\r?\n|[^\n|;]){0,300}?[ ]"
_TYPED = r"""\\*["']?(?P<value>[^\s"'$\\<-][^\s"'\\]{5,}+)"""
_FIRST = r"""\\*["'][^"'\\\n]{0,200}+\\*["'][ ]*"""
_COMMANDS = [
    ("curl", r"""(?<![\w-])curl\b(?:\\\r?\n|[^\n|;]){0,400}?[ ](?:-u|--user)[ =]*\\*["']?[^\s:"'$]{0,80}["']?:["']?(?P<value>[^\s"'$][^\s"'\\]{5,}+)"""),
    ("mysql", rf"(?<![\w-])mysql\w*{_ARGS}-p{_TYPED}"),
    ("mariadb", rf"(?<![\w-])mariadb[\w-]*{_ARGS}-p{_TYPED}"),
    ("net use", r"""(?<![\w-])net(?:\.exe)?[ ]+use[ ]+[^\s]{1,80}[ ]+(?:\\\\[^\s]{1,200}[ ]+)?\\*["']?(?P<value>[^\s"'\\/*][^\s"'\\]{5,}+)(?=[^\n]{0,100}/user:)"""),
    ("sshpass", rf"(?<![\w-])sshpass[ ]+-p[ ]*{_TYPED}"),
    (" login", rf"(?<![\w-])(?:docker|podman|nerdctl|buildah|skopeo|oras|registry|az)[ ]+login\b{_ARGS}-p[ =]*{_TYPED}"),
    (" login", rf"(?<![\w-])(?:wandb|cargo|vault|doppler|railway)[ ]+login[ ]+{_TYPED}"),
    ("mongo", rf"(?<![\w-])mongo\w*{_ARGS}-p[ ]*{_TYPED}"),
    ("redis-cli", rf"(?<![\w-])redis-cli{_ARGS}-a[ ]*{_TYPED}"),
    (" -a ", rf"""(?<![\w-])https?{_ARGS}-a[ ]+\\*["']?[^\s:"']+:{_TYPED}"""),
    ("requirepass", rf"(?<![\w-])requirepass[ ]+{_TYPED}"),
    ("masterauth", rf"(?<![\w-])masterauth[ ]+{_TYPED}"),
    ("sqlcmd", rf"(?<![\w-])sqlcmd{_ARGS}-P[ ]*{_TYPED}"),
    ("bcp", rf"(?<![\w-])bcp{_ARGS}-P[ ]*{_TYPED}"),
    ("sqlplus", r"""(?<![\w-])sqlplus[ ]+(?:-\w+[ ]+)*\\*["']?[\w.]+/(?P<value>[^\s"'@\\/]{6,}+)"""),
    ("zip", rf"(?<![\w-])(?:un)?zip{_ARGS}-P[ ]*{_TYPED}"),
    ("7z", rf"(?<![\w-])7za?{_ARGS}-p{_TYPED}"),
    ("ssh-keygen", rf"(?<![\w-])ssh-keygen{_ARGS}-[NP][ ]*{_TYPED}"),
    ("ldap", rf"(?<![\w-])ldap\w+{_ARGS}-w[ ]*{_TYPED}"),
    ("-password", rf"(?<![\w-])security[ ]+[\w-]+-password{_ARGS}-w[ ]*{_TYPED}"),
    ("twine", rf"(?<![\w-])twine[ ]+upload{_ARGS}-p[ ]*{_TYPED}"),
    ("useradd", rf"(?<![\w-])useradd{_ARGS}-p[ ]*{_TYPED}"),
    ("nuget", rf"(?<![\w-])nuget[ ]+push{_ARGS}-k[ ]*{_TYPED}"),
    ("htpasswd", rf"(?<![\w-])htpasswd[ ]+-\w*b\w*[ ]+(?:-\w+[ ]+)*\S+[ ]+\S+[ ]+{_TYPED}"),
    (
        "echo ",
        _AT
        + r"""echo[ ]+(?:-\w+[ ]+)?\\*["']?(?P<value>[^\s"'$\\|<-][^\s"'\\|]{5,}+)\\*["']?[ ]*\|[^\n;]{0,120}?(?:--password-stdin|sudo[ ]+-S|--passphrase-fd|--with-token|--stdin)\b""",
    ),
    ("chpasswd", r"""(?<![\w-])echo[ ]+(?:-\w+[ ]+)?\\*["']?[\w.-]+:(?P<value>[^\s"'$\\|][^\s"'\\|]{5,}+)\\*["']?[ ]*\|[ ]*(?:sudo[ ]+)?chpasswd"""),
    ("sudo -s", rf"(?<![\w-])sudo[ ]+-S\b[^\n;]{{0,80}}?<<<[ ]*{_TYPED}"),
    ("smbclient", rf"""(?<![\w-])smbclient{_ARGS}-U[ ]*\\*["']?[^\s%"']+%{_TYPED}"""),
    ("lftp", rf"""(?<![\w-])lftp{_ARGS}-u[ ]*\\*["']?[^\s,"']+,{_TYPED}"""),
    ("net user", rf"(?<![\w-])net[ ]+user[ ]+\S+[ ]+{_TYPED}(?=[^\n]*[ ]/)"),
    ("enable ", rf"(?<![\w-])enable[ ]+(?:secret|password)[ ]+\d[ ]+{_TYPED}"),
    ("username ", rf"(?<![\w-])username[ ]+\S+{_ARGS}(?:secret|password)[ ]+\d[ ]+{_TYPED}"),
    ("nmcli", rf"(?<![\w-])nmcli{_ARGS}password[ ]+{_TYPED}"),
    ("-setairportnetwork", rf"-setairportnetwork[ ]+\S+[ ]+\S+[ ]+{_TYPED}"),
    ("secret set", rf"(?<![\w-])secret[ ]+set[ ]+\w+{_ARGS}(?:-b|--body)[ =]*{_TYPED}"),
    ("securestring", rf"(?<![\w-])ConvertTo-SecureString[ ]+(?:-String[ ]+)?{_TYPED}"),
    ("pypi-token", rf"(?<![\w-])pypi-token\.\S+[ ]+{_TYPED}"),
    ("http-basic", rf"(?<![\w-])http-basic\.\S+[ ]+\S+[ ]+{_TYPED}"),
    ("authtoken", rf"[ ](?:add-)?authtoken[ ]+{_TYPED}"),
    ("auth", rf"""(?<![\w-])(?:auth[ ]*=[ ]*|(?:HTTP)?(?:Basic|Digest|Proxy)Auth|basic_auth)\([ ]*{_FIRST},[ ]*{_TYPED}"""),
    ("login(", rf"""(?<![\w-])login\([ ]*{_FIRST},[ ]*{_TYPED}"""),
    ("credential", rf"""(?<![\w-])(?:Network|UsernamePassword|Basic)Credentials?\([ ]*{_FIRST},[ ]*{_TYPED}"""),
    ("getconnection(", rf"""(?<![\w-])getConnection\([ ]*{_FIRST},[ ]*{_FIRST},[ ]*{_TYPED}"""),
    ("identified", r"""(?<![\w-])(?i:identified[ ]+(?:with[ ]+\S+[ ]+)?by[ ]+(?:password[ ]+)?)\\*["'](?P<value>[^\s"'\\]{6,}+)"""),
    ("password", r"""(?<![\w-])(?i:password)[ ]*+(?:\([ ]*+)?\\*'(?P<value>[^\s'\\]{6,}+)\\*'"""),  # ALTER USER app WITH PASSWORD '...'
    ("send ", r"""(?<![\w-])send[ ]+(?:--[ ]+)?\\*["{](?P<value>[^\s"'{}\\$]{8,}+)\n"""),  # what an expect script types
]

# A command as a list: ["tool", "--api-key", "..."], and the same below each other in YAML or a .plist file.
_GAP = r"(?:\s|\\+[nrt])*+"
_ITEM = rf"""(?<!\\)\\*+["'`][^"'`\\\n]*+{_QUOTE}"""
_DASH = r"[ \t]*+-[ \t]++[^\n\\]++"
_LIST = re.compile(rf"{_ITEM}(?:{_GAP},{_GAP}{_ITEM})++|(?:^|(?<=\n)|(?<=\\n)){_DASH}(?:(?:\r?\n|\\+n){_DASH})++|<string>[^<\n]*+</string>(?:{_GAP}<string>[^<\n]*+</string>)++")
_OPTION = re.compile(r"""["'`> ]-{1,2}[A-Za-z]""")
_ITEMS = re.compile(rf"""(?<!\\)\\*+["'`]([^"'`\\\n]*+){_QUOTE}|<string>([^<\n]*+)<|-[ \t]++([^\n\\]++)""")
_COOKIE = re.compile(r"([\w.-]*(?:sess|sid|token|auth|jwt|login|remember)[\w.-]*)=([^\s;,\"'\\]{16,})", re.IGNORECASE)


def _named(text: str) -> Iterator[tuple[str, str]]:
    done = cookies = checked = 0
    for word in _WORD.finditer(text):
        if word.start() < done:
            continue
        before = _BEFORE.search(text[max(0, word.start() - 60) : word.start()])
        rest = _AFTER.match(text, word.end())
        assert before and rest
        start, end = word.start() - len(before.group()), rest.end()
        if text[start - 1 : start] == "\\" and text[start] in "nrt" and before.group():
            start += 1  # the n of \n, in JSON
        name = text[start:end]
        sign = _SIGN.match(text, end)
        if not sign or len(name) > 80 or (text[start - 1 : start] in ("?", "&") and name.lower().startswith(("x-amz-", "x-goog-"))):
            continue  # a signed link opens one file for a short time, and hiding a part of it breaks it
        kind = sign.lastgroup
        if kind == "space" and (text[sign.end() : sign.end() + 2] == "--" or not (_FLAG.match(name) or _SETS.search(text[max(0, start - 60) : start]))):
            continue
        if kind == "pair" and text[sign.end() + 1 : sign.end() + 3] == "--":
            continue
        if (kind == "tag" and text[start - 1 : start] != "<") or (kind == "pair" and not _CALL.search(text[max(0, start - 20) : start])):
            continue
        if kind == "prose" or (kind == "call" and not _CALLED.match(name)):
            continue  # the first is in _PLACES
        at = sign.end()
        if re.search(r"auth(?:orization)?$", name, re.IGNORECASE) and (scheme := _SCHEME.match(text, at + 1 if text[at : at + 1] in ("\"'`") else at)):
            login = _BARE.match(text, scheme.end())
            usual = re.match(r"bearer|basic|token|api-?key", scheme.group(), re.IGNORECASE)
            if login and looks_real(login["value"]) and (len(login["value"]) >= 12 or looks_random(login["value"]) if usual else looks_random(login["value"], 16)):
                done = login.end()
                yield name, login["value"]
            continue
        if re.fullmatch(r"(?:set-)?cookie", name, re.IGNORECASE) and kind == "assign":
            if at < cookies:
                continue
            line = text[at : at + 4000].split("\n", 1)[0].split("\\n", 1)[0]
            cookies = at + len(line)
            for cookie, value in _COOKIE.findall(line):
                if looks_random(value, 16) and looks_real(value):
                    yield cookie, value
            continue
        if at + 500 < checked:
            continue  # inside a long run of characters that was no secret
        in_link = text[start - 1 : start] in ("?", "&")
        found = _QUOTED.match(text, at) or (None if kind in ("pair", "attribute", "call") else (_IN_LINK if in_link else _BARE).match(text, at))
        if not found:
            continue
        value = found["value"]
        if text[start - 2 : start] == "${" and value[:1] == "-":
            value = value[1:]  # ${DB_PASSWORD:-value}
        checked = found.end()
        quoted = found.re is _QUOTED or kind == "tag"
        code = not quoted and not (sign.group() == "=" and name.isupper())  # NAME=value is a setting, name = value can be a line of code
        if not quoted and not in_link:
            value = value.rstrip(".:!?…")
        setting = not quoted and not code and len(value) >= 16 and bool(HUMAN.search(name)) and value.isalpha() and not EXAMPLE.search(value)
        if setting or gives_away(name.lstrip("-."), value, code):
            done = at + len(value)
            yield name, value


def _placed(text: str) -> Iterator[tuple[str, str]]:
    small = text.lower()
    for words, pattern in _PLACES:
        if not any(word in small for word in words) or (words == (":",) and not _PORT.search(text)):
            continue
        for match in re.finditer(pattern, text, re.IGNORECASE | re.MULTILINE):
            kind = str(match.lastgroup)
            value = match.group(kind).rstrip(".,:!?…")
            shortest = {"address": 20, "link": 10, "pair": 8}.get(kind)
            if (shortest is None or looks_random(value, shortest)) and looks_real(value) and not (kind in ("said", "used") and wordy(value)):
                yield {"address": "TOKEN", "link": "API_KEY"}.get(kind, "PASSWORD"), value
    if "\\" in text:
        text = _ESCAPED.sub(lambda end: " " if end[1] and len(end[1]) % 3 == 0 else "\n" if end[2] else " ", text)
        small = text.lower()
    for word, pattern in _COMMANDS:
        if word in small:
            for match in re.finditer(pattern, text):
                value = match["value"].rstrip(".,:;!?…)")
                if looks_real(value):
                    yield "PASSWORD", value


def _command(items: list[str]) -> Iterator[tuple[str, str]]:
    """Secrets in a command that is a list, where the value is the next item: ["tool", "--api-key", "..."]."""
    if any(item.startswith("-") for item in items):
        line = " ".join(items)
        yield from _named(line)
        yield from _placed(line)


def secrets(text: str) -> Iterator[tuple[str, str, tuple[str, ...] | None]]:
    """Every secret in a text that can be recognised, as (name, value, homes)."""
    for match in SHAPES.finditer(text):
        kind = str(match.lastgroup)
        link = kind == "AWS" and re.search(r"(?:X-Amz-|\b)(?:Credential|Security-Token)(?:=|%3D)$", text[max(0, match.start() - 24) : match.start()], re.IGNORECASE)
        if not link and not EXAMPLE.search(match.group()):
            yield kind, match.group(), SERVICES[kind][2] if kind in SERVICES else None
    for match in PEM.finditer(text):
        if re.search(r"[A-Za-z0-9+/=]{24}", match.group()):
            yield "PRIVATE_KEY", match.group().replace("\\n", "\n"), ()
    for match in URL_LOGIN.finditer(text):
        if looks_real(match.group(2)):
            yield "PASSWORD", match.group(2), None
    lists = [found for found in _LIST.findall(text) if _OPTION.search(found)] if _OPTION.search(text) else []
    commands = [_command([(a or b or c).strip().strip("\"'") for a, b, c in _ITEMS.findall(found)]) for found in lists]
    for name, value in chain(_named(text), *commands, _apart.secrets(text)):
        name = re.sub(r"\W+", "_", name.lstrip("-.").rsplit(".", 1)[-1])
        yield name, value, _secrets.homes_for(name, value)
    for name, value in _placed(text):
        yield name, value, None
    for match in _HASH.finditer(text) if "$" in text else ():
        if not EXAMPLE.search(match.group()):
            yield "PASSWORD_HASH", match.group(), ()
    for name, value in _cut_off(text):
        yield name, value.replace("\\n", "\n"), ()


# Base64, also broken into lines, and also when another secret was already taken out of its first line.
_64 = "[A-Za-z0-9+/_-]"
_PACKED = re.compile(rf"(?:{_64}{{24,}}+|(?:(?<!{_64}){_64}{{4,23}}+|(?<=\]){_64}{{1,3}}+)(?=\r?\n{_64}{{4}}))(?:\r?\n{_64}{{4,}}+)*+={{0,2}}")


def _decode(letters: str) -> str | None:
    letters = letters[:-1] if len(letters) % 4 == 1 else letters  # cut off in the middle
    raw = base64.b64decode(letters + "=" * (-len(letters) % 4))
    if raw[1:24:2].count(0) > 10:  # how PowerShell writes it
        raw = raw.decode("utf-16-le", "ignore").encode()
    text = raw.decode("utf-8", "ignore")
    return text if raw and len(text.encode()) > len(raw) - 4 and re.sub(r"[\t\r\n]", "", text).isprintable() else None


def _unpack(packed: str) -> str | None:
    """The text inside some base64, or None if there is no text in it."""

    def letters(part: str) -> str:
        return re.sub(r"[\r\n=]", "", part).replace("-", "+").replace("_", "/")

    # Most long words are not base64 at all, or hold a picture. The start is enough to know.
    head = letters(packed[:100])[:64]
    return _decode(letters(packed)) if len(head) >= 24 and _decode(head) else None


def unpacked(text: str) -> Iterator[tuple[str, str]]:
    """Each piece of base64 with text in it, as (how it is written, that text)."""
    for match in _PACKED.finditer(text):
        whole = match.group()
        lines = whole.split("\n")
        for part in [whole, "\n".join(lines[:-1])] if len(lines) > 1 else [whole]:  # the last line can be the next word after it
            if inside := _unpack(part):
                yield part, inside
                break
        else:
            for line in lines if len(lines) > 1 else []:
                if inside := _unpack(line):
                    yield line, inside


# Keys that are cut off, because a program only shows the first part of a long text.
_HERE = r"\s*(?:\Z|…|\.{3}|[\[(<]\s?(?:\.{3}|…|\d|cut|trunc|output|more|snip))"
_CUT = re.compile(
    START + r"(?=[\w.-]{13})"
    r"(?:sk-(?:ant-(?:\w{3,8}-)?|proj-|svcacct-|admin-|or-v1-|lf-)|gh[pousr]_|github_pat_|glpat-|xox[abeoprs]-|xapp-\d-|A[KS]IA|AIza|GOCSPX-|hf_|gsk_|xai-|pplx-|r8_|tvly-|nvapi-"
    r"|[sr]k_(?:live|test)_|whsec_|SG\.|lsv2_[ps][tk]_|npm_|pypi-AgE|ntn_|do[opr]_v1_|shp(?:at|ca|pa|ss)_|fig[dou]_|ATATT3|PMAK-|sbp_|dckr_pat_|lin_api_|re_|pcsk_)"
    rf"(?P<rest>[\w-]{{10,}})(?={_HERE}|(?<=[\w-]{{16}}){_QUOTE})"
)
_CUT_LOGIN = re.compile(rf"""(?<=://)(?<!docker://)(?<!oci://)[^\s:/@"'\\\[…]{{0,80}}:([^\s/@"'\\\[<(…]{{8,80}}?)(?={_HERE})""")
_NL = r"(?:\\+[rn]|\s)+"
_KEY_BEGINS = re.compile(rf"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----(?:{_NL}(?:[\w-]+: [^\n\\]*|[A-Za-z0-9+/=]{{16,}}+))++(?:{_NL}[A-Za-z0-9+/=]{{1,15}}(?=[\s\\]|\Z))?")
_KEY_ENDS = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
_LINES = re.compile(rf"(?:(?:(?<!\S)|(?<=\\n))[A-Za-z0-9+/=]{{1,15}}{_NL})?(?:[A-Za-z0-9+/=]{{16,}}+{_NL})++(?:[A-Za-z0-9+/=]{{1,15}}{_NL})?\Z")
_SAME = re.compile(r"eyJ|IQoJ|F[wQ]o[GD]|pypi-|MII|AgE")  # many different keys begin like this


def _cut_off(text: str) -> Iterator[tuple[str, str]]:
    for match in _CUT.finditer(text):
        rest = match["rest"]
        usual = len(match.group()) - len(rest) >= 4 and all(re.search(kind, rest) for kind in (r"\d", "[a-z]", "[A-Z]"))
        if looks_real(match.group()) and (usual or looks_random(rest)):
            yield "KEY", match.group()
    for match in _CUT_LOGIN.finditer(text):
        if looks_real(match.group(1)) and looks_random(match.group(1), 8) and not re.match(r"\d{2,5}[?#]", match.group(1)):  # a port
            yield "PASSWORD", match.group(1)
    if "PRIVATE KEY" in text:
        text = PEM.sub(" ", text)
        for match in _KEY_BEGINS.finditer(text):
            yield "PRIVATE_KEY", match.group()
        last = 0
        for end in _KEY_ENDS.finditer(text):
            if lines := _LINES.search(text[max(last, end.start() - 8000) : end.start()]):
                yield "PRIVATE_KEY", lines.group() + end.group()
            last = end.end()


def parts(value: str) -> tuple[str, ...]:
    """How a key begins and how it ends, as long as nothing else would."""
    if len(value) < 20:
        ends = (value[:8], value[-8:]) if len(value) >= 12 and not re.search(r"\s", value) and looks_random(value) else ()
        return tuple(
            part for part in dict.fromkeys(ends) if re.search(r"\d", part) and re.search(r"[A-Za-z]", part) and "1234" not in part and len(set(part)) > 6 and not wordy(part)
        )
    if not re.fullmatch(r"[\w+/=.:~-]+", value):
        return ()
    label = re.match(r"(?:[A-Za-z0-9]{1,12}[-_.]){0,3}", value)
    assert label
    if not looks_random(value[label.end() :]):
        return ()
    out = []
    for some in ([value[: label.end() + size] for size in (10, 14, 18)], [value[-size:] for size in (12, 16, 20)]):
        for part in some:
            if len(part) <= 0.75 * len(value) and len(set(part)) > 6 and not wordy(part) and not _SAME.search(part):
                out.append(part)
                break
    return tuple(dict.fromkeys(out))


def fields(value: Any) -> Iterator[tuple[str, str]]:
    """Secrets in the named fields of some data, such as a tool's answer that was not turned into text."""
    todo = [value]
    while todo:
        value = todo.pop()
        if isinstance(value, dict):
            for name, inside in value.items():
                if isinstance(inside, str):
                    pairs = [(str(name), inside)] if gives_away(str(name), inside) else _apart.judged(str(name), inside)
                    yield from ((re.sub(r"\W+", "_", called), secret) for called, secret in pairs)
            if pair := _apart.pair(value):
                yield pair
            todo += reversed(value.values())
        elif isinstance(value, list):
            todo += reversed(value)
            for name, inside in _command([item for item in value if isinstance(item, str)]):
                yield re.sub(r"\W+", "_", name.lstrip("-")), inside
