"""Takes keys out of an email that the program sends, also out of the files in it."""

from __future__ import annotations

import base64
import email
import email.policy

from ._guard import BINARY, Guard, Secret

_AS_IT_IS = email.policy.compat32.clone(linesep="\r\n", max_line_length=0)  # headers that don't change stay as they are


def clean(guard: Guard, data: bytes, host: str) -> bytes:
    """The email as it goes to the mail server. Passwords that nobody named stay, because a program may send someone a new one."""
    guard.refresh()
    named = guard.named

    def only(secret: Secret) -> bool:
        return not secret.private and (secret.name in named or secret.homes is not None) and not guard.at_home(secret, host)

    names: list[str] = []
    message = email.message_from_bytes(data, policy=_AS_IT_IS)
    for part in message.walk():
        for header, value in part.items():
            value, more = guard.swap(str(value), only)
            if more:
                part.replace_header(header, value)
                names += more
        body = None if part.is_multipart() else part.get_payload(decode=True)
        if isinstance(body, bytes):
            inside = body.decode("utf-8", "surrogateescape")
            inside, more = guard.swap(inside, only, same_length=bool(BINARY.search(inside)))
            if more and str(part.get("Content-Transfer-Encoding", "7bit")).strip().lower() in ("7bit", "8bit", "binary"):
                part.set_payload(inside)
            elif more:
                del part["Content-Transfer-Encoding"]
                part["Content-Transfer-Encoding"] = "base64"
                part.set_payload(base64.encodebytes(inside.encode("utf-8", "surrogateescape")).decode())
            names += more
    for name in dict.fromkeys(names):
        guard.note("kept", name, f"an email through {host}")
    return message.as_bytes() if names else data
