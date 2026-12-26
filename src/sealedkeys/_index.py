"""Finds which of many values are in a text. With 100,000 values it takes about as long as with 100."""

from __future__ import annotations

from ._secrets import Secret

SIZE = 6
Form = tuple[str, str, Secret]  # one way a value can be written, the same in small letters, and whose it is


def _small(text: str) -> str:
    return text.lower().replace("ς", "σ")  # the one letter whose small form depends on where it is


class Index:
    def __init__(self) -> None:
        self.read: set[int] = set()  # texts already searched for new secrets: an agent sends the whole conversation again with every call
        self._all: list[Form] = []
        self._short: list[Form] = []
        self._by_piece: dict[str, list[Form]] = {}  # some 6 letters of a form: the forms with those letters

    def add(self, secret: Secret) -> None:
        for form in (*secret.forms, *secret.parts):
            small = _small(form)
            entry = (form, small if small != form else form, secret)
            self._all.append(entry)
            if len(small) < SIZE:
                self._short.append(entry)
                continue
            # Many phone numbers begin the same, and many addresses end the same, so take the part that fewest others have.
            middle = (len(small) - SIZE) // 2
            piece = min((small[at : at + SIZE] for at in (0, middle, len(small) - SIZE)), key=lambda p: len(self._by_piece.get(p, ())))
            self._by_piece[piece] = [*self._by_piece.get(piece, ()), entry]  # a new list, so other threads never see it change

    def look(self, text: str) -> list[tuple[str, Secret]]:
        """The forms that are in the text, longest first, and then the parts. A few that aren't can be among them."""
        small = _small(text)
        if len(self._all) * (len(small) + 800) <= 1300 * len(small):  # when looking for each one is quicker, as measured
            entries = self._all
        else:
            here = self._by_piece
            pieces = {piece for at in range(len(small) - SIZE + 1) if (piece := small[at : at + SIZE]) in here}
            entries = [*self._short, *(entry for piece in pieces for entry in here[piece])]
        found = [(form, secret) for form, low, secret in entries if (low in small if secret.private else form in text)]
        return sorted(found, key=lambda pair: (pair[0] in pair[1].parts, -len(pair[0]), pair[0]))
