"""Secrets whose name and value are apart: {"name": "DB_PASSWORD", "value": "..."}, or a table with a password in each row."""

from __future__ import annotations

import csv
import re
from collections.abc import Iterator
from typing import Any

from ._judge import gives_away, looks_random, looks_real

_GAP = r"(?:\s|\\+[nrt])*+"
_Q = r"""(?<!\\)\\*+["']"""
_VALUE = rf"""(?:{_Q}(?P<quoted>[^"'\\\n]{{6,}}+)|(?P<bare>[^\s"'\\,{{}}\[\]$&*!|>-][^\s"'\\,{{}}]{{5,}}+))"""
_NAME = r"(?P<name>[\w./:-]{2,120}+)"
_AT = r"(?:\b|(?<=\\[nrt]))"
_PAIRS = [
    # {"name": "DB_PASSWORD", "value": "..."}, as in the settings of a container, and "key" and "value"
    (
        "value",
        rf"""(?i:{_Q}(?:\w{{0,20}}name|\w{{0,20}}key|variable|header|field)){_Q}{_GAP}:{_GAP}{_Q}{_NAME}{_Q}[^{{}}]{{0,200}}?{_Q}(?i:\w{{0,20}}value){_Q}{_GAP}:{_GAP}{_VALUE}""",
    ),
    ("value", rf"""{_AT}(?i:name|key):[ ]+(?:{_Q})?{_NAME}(?:{_Q})?{_GAP}\b(?i:value):[ ]+{_VALUE}"""),
    ("variable", rf"""{_AT}variable[ ]+{_Q}{_NAME}{_Q}[ ]*\{{[^{{}}]{{0,400}}?\bdefault[ ]*=[ ]*{_VALUE}"""),  # Terraform
    ("<key>", rf"""<key>{_NAME}</key>{_GAP}<string>(?P<quoted>[^<\s]{{6,}}+)<"""),  # a .plist file
]


def judged(name: str, value: str) -> Iterator[tuple[str, str]]:
    """The secret in a field, without the word in front of it, as in Bearer ..."""
    name = re.split(r"[/:]", name)[-1].strip().replace(" ", "_")
    whole = value.strip()
    value = re.sub(r"^(?:bearer|basic|token)[ ]+", "", whole, flags=re.IGNORECASE)
    login = value != whole and bool(re.search(r"auth(?:orization)?$", name, re.IGNORECASE)) and looks_real(value) and looks_random(value)
    if " " not in value and (login or gives_away(name, value)):
        yield name, value


def pair(value: dict[Any, Any]) -> tuple[str, str] | None:
    """The same in data that was not turned into text."""
    names = [inside for key, inside in value.items() if isinstance(inside, str) and re.search(r"(?:name|key|variable|header|field)$", str(key), re.IGNORECASE)]
    values = [inside for key, inside in value.items() if isinstance(inside, str) and re.search(r"value$", str(key), re.IGNORECASE)]
    return next((found for name in names for inside in values for found in judged(name, inside)), None)


_COLUMN = re.compile(r"(?i:pass(?:word|wd|phrase|code)?|pwd|secret|token|api[_ -]?key|access[_ -]?key|private[_ -]?key)[\w ]{0,20}[ \t\"'`*]*(?=[,;\t|\r\n]|\Z)")
_CELL = re.compile(r"[\w ./()#-]{0,40}")
_RULE = re.compile(r"[\s|:+=-]+")


def _cells(line: str, between: str) -> list[str]:
    try:
        cells = next(csv.reader([line], delimiter=between), [])
    except csv.Error:
        return []
    return [cell.strip(" \t\r\"'`*") for cell in cells]


def _tables(text: str) -> Iterator[tuple[str, str]]:
    """Rows below a line with the names of the columns, as a database or a password manager writes them."""
    done = 0
    for word in _COLUMN.finditer(text):
        if word.start() < done:
            continue
        start = text.rfind("\n", max(0, word.start() - 400), word.start()) + 1
        end = text.find("\n", word.end(), word.end() + 400)
        if end < 0 or (start == 0 and word.start() > 400):
            continue
        head = text[start:end]
        between = max(",;\t|", key=head.count)
        names = _cells(head, between)
        if len(names) < 2 or not all(_CELL.fullmatch(name) for name in names) or len(set(names) - {""}) < 2:
            continue
        done = end
        secret = [at for at, name in enumerate(names) if name and _COLUMN.fullmatch(name.rsplit(" ", 1)[-1] if " " in name and "key" not in name.lower() else name)]
        for _ in range(5000):
            at, end = end + 1, text.find("\n", end + 1)
            row = text[at : end if end >= 0 else len(text)]
            cells = _cells(row, between) if len(row) < 5000 else []
            if not _RULE.fullmatch(row):
                if len(cells) != len(names):
                    break
                for column in secret:
                    yield from judged(names[column], cells[column])
            done = at + len(row)
            if end < 0:
                break


_INSERT = re.compile(r"(?i:\binsert[ ]+into)[ ]+[^\s(]{1,120}[ ]*\((?P<names>[^()]{1,2000})\)\s*(?i:values)\s*")
_ROW = re.compile(r"\(((?:[^()']|'[^'\n]*+')*+)\)[\s,]*")
_PART = re.compile(r"""\s*(?:'([^'\n]*+)'|"([^"\n]*+)"|([^,'"]*+))\s*(?:,|\Z)""")


def _inserts(text: str) -> Iterator[tuple[str, str]]:
    for insert in _INSERT.finditer(text):
        names = [name.strip(' \t\r\n"`[]') for name in insert["names"].split(",")]
        if not any(_COLUMN.search(name) for name in names):
            continue
        at = insert.end()
        while row := _ROW.match(text, at):
            at = row.end()
            for name, parts in zip(names, _PART.findall(row.group(1)), strict=False):
                yield from judged(name, "".join(parts))


def secrets(text: str) -> Iterator[tuple[str, str]]:
    small = text.lower()
    for word, pattern in _PAIRS:
        if word in small:
            for match in re.finditer(pattern, text):
                found = match.groupdict()
                yield from judged(found["name"], found["quoted"] or found.get("bare", ""))
    yield from _tables(text)
    if "insert into" in small:
        yield from _inserts(text)
