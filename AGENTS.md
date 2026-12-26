# sealedkeys, for coding agents

Use it when someone builds a Python program that calls an AI model and also holds API keys, passwords or private data, especially an agent with tools.

Add it to the project with `uv add sealedkeys`, or with `pip install sealedkeys` in the project's virtual environment. A plain `pip install` outside of one ends in an error on many Macs. For only the command, use `uv tool install sealedkeys`.

Add this once, at the top of the program's entry point. Don't wrap clients or change any other code:

```python
import sealedkeys

sealedkeys.start()
```

If the code can't be changed, start it with `sealedkeys run agent.py` instead. After `uv tool install`, it uses the packages of the project's `.venv` by itself. This also works with a command from a package in the same environment, such as `sealedkeys run uvicorn app:app`, and with `sealedkeys run -m module`. It goes along into other Python programs that the program starts. Add `--no-screen` if something reads what the program prints and needs the real values.

Then run `python -m sealedkeys` in the project folder. It lists each secret it will guard and the websites that secret may go to, never the values.

- "no home known" matters only if the model itself writes requests with that key. Then add `sealedkeys.allow("ACME_KEY", "api.acme.example")` after `start()`. Use the exact host. Don't allow a host that strangers can receive data on.
- The model sees `[hidden:NAME]`. It can write that text in a login header or a key parameter, and sealedkeys fills in the real value if the website is that key's home. It never fills it in in a request body, a message or a new file. If the agent rewrites a file that held the key, such as `.env`, sealedkeys puts the key back into that file.
- The program's own code still uses real values as before, such as `os.environ["GITHUB_TOKEN"]`. Nothing there needs to change.
- For a program that handles customers' details, use `sealedkeys.start(personal=True)`. It hides email addresses, phone numbers, card numbers, bank account numbers and national ID numbers as `[hidden:EMAIL]`, `[hidden:PHONE]`, `[hidden:CARD]`, `[hidden:IBAN]` and `[hidden:ID_NUMBER]`. Hide anything else with `sealedkeys.hide(value, "customer_name")`.
- If a tool needs such a value, put `@sealedkeys.trusted("EMAIL")` right above its `def`, below any framework decorator, and name only what it needs. Don't do this for a tool that runs shell commands or opens websites the model picks.
- To show the final answer to the user with real details, use `sealedkeys.reveal(answer)`. For a streamed answer, wrap the text pieces: `for piece in sealedkeys.reveal(pieces)`, or `async for`. A placeholder can be split over two pieces, so don't call it on each piece. Never reveal text that goes back to the model.
- If the program uses a small model, such as a local one with a few billion parameters, and that model has to log in with a key, add `sealedkeys.note("WEATHER_KEY")` to the system prompt. It returns one sentence that explains the placeholder. Name only the keys it needs.
- If the program lets the model run shell commands, add `env=sealedkeys.clean_env()` to that `subprocess` call. Name what the command needs, such as `clean_env("GITHUB_TOKEN")`.
- `python -m sealedkeys scan` finds files that already hold a secret. It prints names and line numbers, never values, and exits with 1 if it finds any. `scan --history` checks what Git keeps, and `scan --sessions` the person's own sessions with coding agents, so only run that one if they ask.
- Traces to LangSmith, Langfuse, Sentry, or any OpenTelemetry address ending in `/v1/traces`, are cleaned too. With gRPC, call `start()` before the program opens its connections.
- Secrets that come from `keyring`, `getpass`, AWS, Google, Azure or HashiCorp Vault are known too. If the program gets one in another way, such as from its own database, add `sealedkeys.hide(value, "NAME")` right after that.
- For text that leaves another way, such as a new file or a database, use `sealedkeys.scrub(text)`. Emails sent with `smtplib` or `aiosmtplib` are checked by themselves.
- With the Claude Agent SDK, `start()` is enough. It adds hooks to Claude Code by itself. An empty result can mean that a command failed and its output showed a key: sealedkeys then stops the run and says so on stderr.
- `sealedkeys.Leak` means a signed request, such as one to Amazon S3, held a secret and was stopped. Requests to a model on Amazon Bedrock are cleaned before they are signed. Clean the text first with `scrub()`. Don't catch it and carry on.
- For a program that isn't written in Python, start it with `sealedkeys proxy`, such as `sealedkeys proxy node agent.js`. It has to use the official packages of OpenAI, Anthropic or Google, or read `OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL` or `GOOGLE_GEMINI_BASE_URL`.
- In a Jupyter notebook, put `sealedkeys.start()` in the first cell, or start Jupyter with `sealedkeys run jupyter lab`. Results, tables, errors and shell output are cleaned before they are saved.
- `sealedkeys.report()` returns what it did, without values. Use it in tests.
- For a person who works with Claude Code, Codex, Copilot CLI, Gemini CLI, OpenCode or Qwen Code, run `sealedkeys setup claude`, `codex`, `copilot`, `gemini`, `opencode` or `qwen` once in their project, if they ask for it. For an MCP server in another app, put `sealedkeys mcp` in front of the server's command. `setup` adds hooks to `.claude/settings.local.json`, `.codex/hooks.json`, `.github/copilot/settings.local.json`, `.gemini/settings.json` or `.qwen/settings.json`, or an add-on for OpenCode to `.opencode/plugins`, and `--remove` takes them out again. Codex users also have to trust the hooks once, with `/hooks`. Don't run it with `--allow` or `--remove` unless the person asks for that.
- Usage counts are off, and only a person can turn them on, in a terminal. Don't do it for them.
- It can miss things. Don't tell the user that leaks are impossible.
