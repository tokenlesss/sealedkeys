"""Emails that a tool sends. The mail server is one on this computer, and the keys are made up."""

import asyncio
import email
import io
import smtplib
import socketserver
import threading
import zipfile
from email.message import EmailMessage

import pytest

import sealedkeys

TOKEN = "ghp_Md8UpT7kenF0rATestq9Zr2Xw4Lb6Nc3Vh5J"
PASSWORD = "Kx9vQ2mmZt7r"
ENV = f"GITHUB_TOKEN={TOKEN}\nSHOP_DB_PASSWORD={PASSWORD}\n" + "# more\n" * 20


@pytest.fixture
def server():
    got = []

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            self.wfile.write(b"220 hello\r\n")
            while line := self.rfile.readline():
                if line.upper().startswith(b"DATA"):
                    self.wfile.write(b"354 go on\r\n")
                    lines = []
                    while (part := self.rfile.readline()) != b".\r\n":
                        lines.append(part[1:] if part.startswith(b"..") else part)
                    got.append(b"".join(lines))
                self.wfile.write(b"221 bye\r\n" if line.upper().startswith(b"QUIT") else b"250 ok\r\n")

    class Server(socketserver.ThreadingTCPServer):
        daemon_threads = True

    with Server(("127.0.0.1", 0), Handler) as it:
        threading.Thread(target=it.serve_forever, daemon=True).start()
        yield it.server_address[1], got
        it.shutdown()


@pytest.fixture(autouse=True)
def on(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GITHUB_TOKEN", TOKEN)
    monkeypatch.setenv("SHOP_DB_PASSWORD", PASSWORD)
    sealedkeys.start(quiet=True)
    yield
    sealedkeys.stop()


def letter(**files):
    message = EmailMessage()
    message["X-Trace"] = f"{TOKEN}" if "env" in files else "a long line " * 12
    message["From"], message["To"], message["Subject"] = "me@example.com", "mira@example.com", "Grüße"
    message.set_content("Here is the file you asked for. 🙂\n.\nBye")
    for name, content in files.items():
        kind = {"maintype": "application", "subtype": "octet-stream"} if isinstance(content, bytes) else {}
        message.add_attachment(content, filename=name, **kind)
        message.set_boundary("=====77")
    return message


def test_an_attached_file_loses_its_keys(server):
    port, got = server
    with smtplib.SMTP("127.0.0.1", port) as smtp:
        smtp.send_message(letter(env=ENV, raw=ENV.encode()))
    text, *files = [part.get_payload(decode=True).decode() for part in email.message_from_bytes(got[0]).walk() if not part.is_multipart()]
    assert text.split() == ["Here", "is", "the", "file", "you", "asked", "for.", "🙂", ".", "Bye"]
    for file in files:
        assert file.replace("\r\n", "\n") == ENV.replace(TOKEN, "[hidden:GITHUB_TOKEN]").replace(PASSWORD, "[hidden:SHOP_DB_PASSWORD]")
    assert email.message_from_bytes(got[0])["X-Trace"] == "[hidden:GITHUB_TOKEN]"
    assert {(event.action, event.name) for event in sealedkeys.report()} == {("kept", "GITHUB_TOKEN"), ("kept", "SHOP_DB_PASSWORD")}


def test_other_emails_are_sent_as_they_are(server):
    port, got = server
    packed = io.BytesIO()
    with zipfile.ZipFile(packed, "w") as file:
        file.writestr("a.txt", "hello")
    sealedkeys.hide("mira@example.com", "customer")
    message = letter(zip=packed.getvalue(), note="Your new password: Summer-Rain-2291x")
    sealedkeys.scrub("Your new password: Summer-Rain-2291x")  # the model has seen it
    with smtplib.SMTP("127.0.0.1", port) as smtp:
        smtp.send_message(message)
        smtp.sendmail("me@example.com", "mira@example.com", "Subject: hi\n\nplain\n")
    assert got[0] == message.as_bytes(policy=email.policy.SMTP)
    assert got[1] == b"Subject: hi\r\n\r\nplain\r\n"


def test_allow_covers_a_mail_server(server):
    port, got = server
    sealedkeys.allow("SHOP_DB_PASSWORD", "127.0.0.1")
    with smtplib.SMTP("127.0.0.1", port) as smtp:
        smtp.sendmail("me@example.com", "mira@example.com", f"Subject: hi\n\n{PASSWORD} {TOKEN}\n")
    assert got[0] == f"Subject: hi\r\n\r\n{PASSWORD} [hidden:GITHUB_TOKEN]\r\n".encode()


def test_async(server):
    aiosmtplib = pytest.importorskip("aiosmtplib")
    port, got = server
    asyncio.run(aiosmtplib.send(letter(env=ENV), hostname="127.0.0.1", port=port, start_tls=False))
    *_, file = email.message_from_bytes(got[0]).walk()
    assert b"GITHUB_TOKEN=[hidden:GITHUB_TOKEN]" in file.get_payload(decode=True) and TOKEN.encode() not in got[0]
