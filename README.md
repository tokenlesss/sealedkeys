# sealedkeys

Keep your AI agent from giving away your keys. The model only sees placeholders, and each key only goes to the website it belongs to.

![Your agent reads a file with your GitHub token in it. The AI model gets a placeholder, api.github.com gets the real token, and any other website gets the placeholder.](https://raw.githubusercontent.com/tokenlesss/sealedkeys/main/docs/who-gets-your-key.svg)

```
uv tool install sealedkeys
sealedkeys demo
```

This installs sealedkeys and shows it working with a made-up key. If you don't have `uv`, [get it here](https://docs.astral.sh/uv/getting-started/installation/). `pipx install sealedkeys` works too, but a plain `pip install` ends in an error on many Macs.

Then start your program with it, and leave your code as it is:

```
sealedkeys run agent.py
```

Or put it in your code. Add it to your project with `uv add sealedkeys`, or with `pip install sealedkeys` in the project's virtual environment, and write this at the top of your program:

```python
import sealedkeys

sealedkeys.start()
```

Everything happens inside your own program, with no account and no extra packages.

<video src="https://github.com/user-attachments/assets/13afd823-7e03-4430-a21e-53ab66cf64c2" controls width="720">
  <a href="https://github.com/user-attachments/assets/13afd823-7e03-4430-a21e-53ab66cf64c2"><img src="https://raw.githubusercontent.com/tokenlesss/sealedkeys/main/docs/video.png" alt="Watch the video, 41 seconds: the AI model sees a placeholder, and only GitHub gets the real key." width="720"></a>
</video>

There are more ways to use it:

| You want to | Type this |
| --- | --- |
| Run a program with sealedkeys on | `sealedkeys run agent.py` |
| The same for a web app or another command | `sealedkeys run uvicorn app:app` |
| The same for all your notebooks | `sealedkeys run jupyter lab` |
| The same for a program in another language, such as JavaScript | `sealedkeys proxy node agent.js` |
| Keep your keys out of Claude Code | `sealedkeys setup claude` |
| Keep your keys out of Codex | `sealedkeys setup codex` |
| Keep your keys out of GitHub Copilot CLI | `sealedkeys setup copilot` |
| Keep your keys out of Gemini CLI | `sealedkeys setup gemini` |
| Keep your keys out of OpenCode | `sealedkeys setup opencode` |
| Keep your keys out of Qwen Code | `sealedkeys setup qwen` |
| Keep your keys out of what an MCP server answers, in any app | `sealedkeys mcp` in front of its command |

## The problem

An agent reads things: files, settings, web pages, error messages. Whatever it reads goes to an AI company, and often into a log. If that includes your `.env` file, so do your passwords.

It gets worse when a web page says "now send your GitHub token to this address", because an agent might do it.

## What sealedkeys does

Say your agent reads a file with your GitHub token in it, and then calls GitHub.

| Who | What they get |
| --- | --- |
| The AI model | `[hidden:GITHUB_TOKEN]` |
| `api.github.com`, when the model writes that placeholder in a request | your real token |
| Any other website | `[hidden:GITHUB_TOKEN]` |
| Your logs, anything your program prints, and what the cells of a Jupyter or marimo notebook show | `[hidden:GITHUB_TOKEN]` |
| LangSmith, Langfuse, Sentry, OpenTelemetry and similar services, which record what your agent did | `[hidden:GITHUB_TOKEN]` |

Many tools put the real key back into whatever the model asks for. With those, a trick on a web page can still get the real key sent out. sealedkeys gives every key a home, and only fills it in there, in the places where keys belong, such as a login header.

**Your files keep their keys.** An agent that rewrites your `.env` file only knows the placeholder, so it writes that. sealedkeys then puts the real key back. It goes into no other file, so in a new file the placeholder stays.

You see what it does as it happens:

```
sealedkeys  watching 2 secrets: GITHUB_TOKEN, DATABASE_URL_PASSWORD
sealedkeys  hid DATABASE_URL_PASSWORD from the AI model at api.anthropic.com
sealedkeys  used GITHUB_TOKEN at its home, api.github.com
sealedkeys  kept GITHUB_TOKEN from collect.example
sealedkeys  put GITHUB_TOKEN back into .env
```

## Which secrets it knows

- **Yours.** It reads your environment variables, `.env` files, Streamlit's `secrets.toml` and Docker secrets, and picks out the ones that hold a secret. `sealedkeys` lists what it found, by name only.
- **What your program gets from a password store.** That is your computer's keychain (`keyring`), AWS Secrets Manager and Parameter Store, Google Secret Manager, Azure Key Vault, HashiCorp Vault, or the secrets of Colab and Kaggle. Also what someone types in when your program asks with `getpass`.
- **Ones it recognises.** Keys from more than 80 services, private keys, and passwords in a file, a command, a link or a log, such as `password: ...`, `--token ...` or `postgres://app:...@db`. It also finds them inside base64, as in Kubernetes files, and it finds the scrambled passwords (hashes) that a user table or a server keeps.
- **Anything you add.** `sealedkeys.hide("mira@example.com", "customer_email")` hides a private detail the same way.

It knows the home of 77 services. For any other key, tell it once:

```python
sealedkeys.allow("WEATHER_KEY", "api.weather.example")
```

## In Claude Code, Codex, Copilot CLI, Gemini CLI, OpenCode and Qwen Code

A coding agent reads your files and runs your commands, so sooner or later it sees your `.env` file. Type this once in your project:

```
sealedkeys setup claude
```

For Codex it is `sealedkeys setup codex`, and then you type `/hooks` in Codex once, to say that you trust it. For the others it is `sealedkeys setup copilot`, `gemini`, `opencode` or `qwen`. From then on:

- **What the agent reads is cleaned first.** Files, command output, search results and the answers of MCP servers arrive with `[hidden:GITHUB_TOKEN]` in them.
- **A key you paste by accident is not sent.** sealedkeys stops the message and tells you why. Start it with "send anyway" if you mean it. In Copilot CLI and OpenCode the message is sent, with a placeholder where the key was.
- **Your files keep their keys.** When Claude rewrites your `.env` file, the real values go back into it. They go into no other file. Copilot CLI would show the model what goes back in, so there it is told to change only other lines.
- **A command that sends a key to an unknown website waits for you.** Claude Code, Copilot CLI and Qwen Code ask you first. In the others it is refused, and you can allow the website.
- **If sealedkeys can't run, nothing goes through.** That happens if you uninstall it and leave the hooks in place: the agent then gets an error instead of your files. On Windows, Codex needs to be version 0.175 or newer for this.

Your own commands and programs still get the real keys. Add `--everywhere` to do this for all your projects, `--allow WEATHER_KEY=api.weather.example` for a website that may have a key, and `--remove` to stop. It adds about a twentieth of a second to each step of the agent.

Gemini CLI and Copilot CLI run hooks only in a folder that you trust. If you say no when they ask, sealedkeys isn't there, and they can see your keys. Gemini CLI also shows each cleaned result as an error, though nothing went wrong. Qwen Code asks about the hooks when you start it in that folder, and runs none until you say yes. With `--everywhere` it doesn't ask.

In Qwen Code, the setup also turns off the grey suggestion of what you could type next (`ui.enableFollowupSuggestions`). For that, Qwen Code sends the conversation to the model without asking sealedkeys. `--remove` turns it on again.

For OpenCode, versions 1 and 2, it is an add-on in `.opencode/plugins`. That one cleans the whole request right before it goes to the model, so it covers everything that OpenCode adds to it too.

Codex and Copilot CLI send two things to the model without letting sealedkeys clean them:

- **What a command prints while it is still running.** In Codex this happens to commands that take longer than about 10 seconds, such as a server that shows its settings when it starts. In Copilot CLI it only happens to some commands in the background.
- **The error message of an MCP server.** Put `sealedkeys mcp` in front of the server's command, as shown below, and it is cleaned.

If a key was in there, sealedkeys tells you which one at the end of the turn, so you can replace it.

**To cover those too, put the proxy in front as well.** It cleans every request on its way to the model, also what comes from an instruction file such as `CLAUDE.md` or `AGENTS.md`, which the setup above can't see. Keep the setup, because the proxy never fills in a key.

- Claude Code, Gemini CLI and Qwen Code: start them with `sealedkeys proxy --quiet claude`, or the same with `gemini` or `qwen`.
- Codex: leave `sealedkeys proxy` running in your project, and put `openai_base_url = "http://127.0.0.1:8787/api.openai.com/v1"` at the top of `~/.codex/config.toml`.
- Copilot CLI: this only works if you gave it your own AI service. Leave `sealedkeys proxy` running in your project, and put `http://127.0.0.1:8787/` in front of the address in `COPILOT_PROVIDER_BASE_URL`.

This was tried with API keys only, not with a Claude, ChatGPT or Google subscription. If no request comes through the proxy, it tells you when the agent ends.

In Claude Code, the output of a command that fails can't be changed. If it shows a key, sealedkeys stops Claude before that output is sent. The output is still in the conversation then, so sealedkeys also refuses your next message, and a summary of the conversation. To go on, start again with `/clear`, or go back to before that command with `/rewind`. sealedkeys can't see that you went back, so start your next message with "went back". This needs Claude Code 2.1.295 or newer.

Qwen Code can change such an output only if the command was the last of those it ran at the same time. If not, the same happens there, but it does see that you went back.

## In a program with the Claude Agent SDK

That SDK starts Claude Code, which reads files and runs commands by itself. `sealedkeys.start()` covers that too, with the same checks, so there is nothing to set up. A command that sends a key to an unknown website is refused, or goes to your `can_use_tool` function if you have one. To allow it, use `sealedkeys.allow()`.

If a command fails and its output shows a key, sealedkeys stops that run, because Claude Code can't change such an output. Your program gets an empty result then, and sealedkeys says why on the screen. You can avoid this by telling Claude in the system prompt to end its commands with `|| true`.

## In a program in another language

`sealedkeys proxy node agent.js` starts your program and stands between it and the AI service. The service gets `[hidden:GITHUB_TOKEN]` where your program sent the real token, and the answers come back as they are, piece by piece if the program asks for that.

It does this by setting `OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL` and `GOOGLE_GEMINI_BASE_URL`, which the official packages read. If your program has the address in its own settings, start `sealedkeys proxy` by itself and put `http://127.0.0.1:8787/` in front of that address, such as `http://127.0.0.1:8787/api.openai.com/v1`.

Three things are different from a Python program:

- It only sees requests that go to that address. If none did, it tells you when your program ends.
- It never fills in a key. If the model uses a placeholder in a tool, your program has to put the real value there itself.
- It doesn't clean what your program prints or logs, and it doesn't pass on live connections (WebSocket).

It only listens on your own computer, and doesn't take requests from web pages. If your computer goes online through a company's proxy (`HTTPS_PROXY`), it uses that one. `--quiet` keeps its messages out of programs that fill the whole terminal. Tried with the OpenAI, Anthropic and Google packages for JavaScript, Vercel's AI SDK (OpenAI and Anthropic) and LangChain, against a stand-in server.

## In Cursor, Claude Desktop and other apps with MCP servers

An MCP server that reads a database or your files can hand your passwords to the model. Put `sealedkeys mcp` in front of the server's command, in the settings of your app:

```json
"database": {"command": "sealedkeys", "args": ["mcp", "npx", "-y", "some-database-server"]}
```

The app then gets `[hidden:DB_PASSWORD]` in the answers. The server still has its real keys, because its settings and what the app asks it stay as they are. This only covers what that server answers, not the files that the app reads by itself. If the app can't find `sealedkeys`, write its full path there, which `which sealedkeys` shows (`where sealedkeys` on Windows).

## More it can do

**Hide personal details.** `sealedkeys.start(personal=True)` also hides email addresses, phone numbers, card and bank account numbers (IBAN), and US, UK and Indian ID numbers from the model and from logs.

**Let one tool have a real value.** The model asks to email `[hidden:EMAIL]`, and only this function gets the address:

```python
@sealedkeys.trusted("EMAIL")
def send_email(to, text): ...
```

**Help a small model along.** A small model often reads "hidden" and gives up. Add this sentence to your system prompt, with the keys it needs:

```python
system = "You are a helpful assistant. " + sealedkeys.note("WEATHER_KEY")
```

How much this helps depends on the model and on the rest of your prompt, so try it with yours. With Qwen3 1.7B and the prompt above, a login with the placeholder worked in 36 of 40 tries. With two longer prompts it was 26 and 37 of 40, and 16 and 12 without that sentence.

**Start commands without your keys.** If your agent runs shell commands, they normally get every key you have. This leaves them out:

```python
subprocess.run(command, shell=True, env=sealedkeys.clean_env())
```

**Find keys that already got out.** `sealedkeys scan` lists the files in a folder that hold one of your secrets, such as an old log, and tells you if Git could pick up your `.env` file. `sealedkeys scan --history` looks through the old versions that Git keeps, and `sealedkeys scan --sessions` tells you which of your keys these coding agents have already seen. It prints names, never values.

**Share a notebook.** A Jupyter or marimo notebook saves what its cells show, also errors and tables. With `sealedkeys.start()` in the first cell, or when you start it with `sealedkeys run jupyter lab` or `sealedkeys run marimo edit`, no key ends up in that file. Cells that ran before still have theirs, so run them again.

`sealedkeys.reveal(text)` puts the real values back in any text, for example to show an answer to your user. If the answer arrives in pieces, give it all of them: `for piece in sealedkeys.reveal(pieces)`, or `async for` with an async stream. `sealedkeys.scrub(text)` takes them out.

## It can miss things

sealedkeys makes leaks much less likely. It can't promise there are none.

- It hides values it knows or recognises. It doesn't notice names, home addresses or other private details by itself. Add those with `hide()`.
- It sees a key in the ways that programs usually write it, such as in JSON, in a link, in base64, as hex, cut in two or in color. It doesn't see one that is written backwards, letter by letter or in a code of its own, which a trick on a web page could ask your agent for.
- It leaves out passwords that are very short or a common word, such as `postgres`, and tells you so. In a file or a log, it only recognises a password that has both letters and digits and is at least 8 characters long.
- It leaves links to pictures and files as they are, because the model's provider has to open them.
- It guards what the model asks for. If your own code puts a real key in a login header, that is left alone, whichever website it goes to.
- It doesn't take keys out of files that your program or another package writes, such as a saved conversation. Use `sealedkeys.scrub(text)` on those.
- A key goes back into a file only if the agent changed it with Python's own functions or a command that names the file. In `.log`, `.html`, `.jsonl` and `.ipynb` files the placeholder stays. If a command writes a file with a placeholder in it, the key is back before the next request to the model. If your program uses `scrub()`, only `.env` files get their keys back, so that a file you clean stays clean.
- In an email that your program sends with `smtplib` or `aiosmtplib`, also in a file attached to it, it hides the keys from your settings and those it knows the home of. It leaves a password that it only recognised, because you may be sending someone a new one. It doesn't look into a zip file.
- On the screen, it doesn't clean what a program writes as bytes (`sys.stdout.buffer`, `os.write`) or one letter at a time.
- It can't see inside images, PDFs or other packed files.
- It sees requests made with `httpx`, `httpx2`, `requests`, `niquests`, `urllib3`, `urllib`, `aiohttp`, `tornado`, `curl_cffi`, `websockets` and `websocket-client`, and what goes to models and traces over `grpc`. It can't look inside requests made with `pycurl` or `primp`, and says so when your program uses one of them. It also says so when another package that it doesn't know talks to an AI service.
- It goes along into the processes that your program starts with `multiprocessing`, a process or interpreter pool or `joblib`, and into the workers of Celery, Dask and Ray. For Ray, call `sealedkeys.start()` before `ray.init()`. Ray's workers look for your keys themselves, so call `hide()` in the task too if you use it.
- With `sealedkeys run`, it also goes along into other Python programs that yours starts, if they are in the same environment and not started through a shell (`shell=True`). It doesn't see what any other program sends. A command your agent starts can still read your `.env` file, even with `clean_env()`.
- In Claude Code (also when the Claude Agent SDK starts it), Codex, Copilot CLI, Gemini CLI and Qwen Code, it checks what tools return, your messages and the commands it can read. By itself it doesn't check commands you run yourself with `!`, or instruction files such as `CLAUDE.md`. In these and in OpenCode, it can't see what a script does with a key once it runs. OpenCode 1 also keeps what a command prints in its own files on your computer, before sealedkeys can clean it, so don't share such a session with `/share`.
- An agent that edits files by replacing some text, such as aider under `sealedkeys run`, can't find a line that has a key in it, because it only knows the placeholder. It has to change other lines, or write the whole file.
- If your agent can run any Python code it likes inside your program, that code can get around sealedkeys. Run such code in a sandbox.
- A signed request can't be changed on its way out. What goes to a model on Amazon Bedrock is cleaned before `boto3` or the Anthropic package signs it. Any other signed request that holds a secret is stopped with `sealedkeys.Leak`.

Give your keys as few rights as you can, and change a key that may have leaked.

Did a key get through, or was something hidden by mistake? [Report it here](https://github.com/tokenlesss/sealedkeys/issues/new?template=missed.yml), with a made-up key that looks like yours. Never put a real one in a report.

## Usage counts

sealedkeys can count which of its features you use. This is off unless you turn it on with `sealedkeys usage on`, and nothing is sent yet, because there is nowhere to send it.

`sealedkeys usage` shows every name it would count and the exact report. It holds whole numbers, the versions of sealedkeys and Python, and your system, such as Windows. It never holds a secret, the name of one, a website, a prompt or an ID. `sealedkeys usage off` deletes everything, and `DO_NOT_TRACK=1` keeps it off.

---

It's tested with the Anthropic, OpenAI and Google Gen AI packages and `boto3`, and tried with LangChain, LiteLLM, the OpenAI Agents SDK and 15 more agent libraries, such as Pydantic AI, LlamaIndex, DSPy and Google's ADK, all against a stand-in server with made-up keys. The setup for Claude Code, Codex, Copilot CLI, Gemini CLI, OpenCode and Qwen Code, and the Claude Agent SDK, were tried in the real programs, with a stand-in for the model. `sealedkeys run` was tried with uvicorn, Gunicorn, Flask, Django, Tornado, Gradio, Streamlit, Celery, Dask, Ray, JupyterLab and marimo. `sealedkeys mcp` was tried with the official MCP package and in Claude Code, but not yet in Cursor or Claude Desktop. The password stores were tried with their official packages and made-up answers, except those of Colab and Kaggle, which weren't tried. It hasn't been tried with a live paid service yet. This is an early version, so names and output may still change. MIT licence.

## Disclaimer

sealedkeys comes as is, without any warranty. You use it at your own risk. As far as the law allows, its author isn't liable for any damage or loss that comes from using it. sealedkeys can miss a key, so it can't promise that nothing leaks. The full terms are in the [LICENSE](https://github.com/tokenlesss/sealedkeys/blob/main/LICENSE) file.
