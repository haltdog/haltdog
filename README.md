# Haltdog

**The sleep-safe kill switch for AI agents.**

Haltdog sits between your AI agents and the model API. When an agent gets stuck in a loop, burns tokens,
chats with another agent forever or reaches for `rm -rf`, Haltdog stops it in milliseconds and sends an
alert to your phone with buttons to resume it.

```bash
npx haltdog setup             # connects Claude Code, Codex, Cursor and the other agents on this computer
npx haltdog setup --undo      # puts every file back
```

- Local first: runs on your machine, no account, no telemetry. Rules work on hashes, not text.
- Finds and connects the agents on this computer by itself; any other tool needs one line, its base URL. API keys
  go straight to the provider and are never stored.
- The dashboard speaks English, Traditional Chinese and Simplified Chinese.
- Fails open: if Haltdog has an internal error, traffic passes through untouched.
- Providers: Anthropic (Claude Code included), OpenAI (Chat Completions and Responses), Gemini (native and
  OpenAI-compatible), DeepSeek, Ollama, plus any OpenAI- or Anthropic-compatible endpoint. Also
  [Amazon Bedrock](docs/bedrock.md) and Claude on Google Cloud.

Made by LEAF GLOW PTY LTD, Sydney, Australia. Core licensed under Apache-2.0.

## See it stop a loop

![A simulated agent stuck in a loop: without Haltdog the bill climbs to $25, with it the loop stops after three calls](https://raw.githubusercontent.com/haltdog/haltdog/main/docs/media/haltdog-demo.gif)

*The same simulated agent, twice: on the left the bill keeps climbing, on the right Haltdog stops it after three calls.
Recorded from the real dashboard; one second stands for one minute.* Try it yourself in
[30 seconds](https://github.com/haltdog/haltdog/blob/main/docs/quickstart-30s.md), or read
[how the film is made](https://github.com/haltdog/haltdog/blob/main/docs/demo-60s.md).

## Quick start

```bash
# Python 3.11+ on Linux, macOS or Windows
pipx install haltdog          # or: uv tool install haltdog   or: pip install haltdog (in a venv)
haltdog run                   # dashboard and proxy on http://127.0.0.1:8787; sets this computer up the first time
haltdog demo loop             # 20-second terminal demo, no API key needed
haltdog doctor                # read-only check: settings, data folder, database, port, alerts, upstreams, self-check
```

No Python setup? `npx haltdog run` runs the same version through uv, pipx or a private Python environment
(see [packages/npm](packages/npm/README.md)).

From a clone: `uv sync && uv run haltdog run`.

Tested on 2026-12-22 with `scripts/smoke_test.py` (install from PyPI, then a normal agent, a runaway
loop, `rm -rf` and the panic button): macOS on Apple silicon; Linux x86_64 on Debian 12 and 13,
Ubuntu 22.04 and 24.04, Fedora, Rocky Linux 9, Amazon Linux 2023 and Alpine (musl); Linux aarch64
(Ubuntu 22.04); Python 3.11 to 3.15; the Docker image.

### One command for the whole computer

```bash
npx haltdog setup             # starts at login, then connects every agent on this computer
npx haltdog setup --lan       # the same, and lets the other computers on your network use it
```

`setup` starts Haltdog at login (launchd on macOS, a systemd user service on Linux, a logon task on Windows),
waits until it answers, then points every agent it finds at it: Claude Code (its address, and the hook that
checks commands before they run), Codex CLI, OpenClaw, Cursor, Copilot CLI, Windsurf, CodeBuddy, WorkBuddy,
Gemini CLI, Qwen Code (their commands, also when signed in with an account) and Hermes Agent. One you install later is found within 10 minutes and connected the same way (`auto_connect: false` in
`haltdog.yaml`, or the switch on the Connect page, turns that off). Your own settings in those files
are kept, a copy of each file is saved first, and running it again changes nothing. The first time, it opens the
dashboard at the end (`--no-open` leaves that out). `haltdog setup --undo` puts
every file back and stops the start at login. Through npx it installs Haltdog for good (`uv tool install`, else
`pipx install`, else its own environment in `~/.haltdog/runtime`), because the hooks keep calling it.

- **An agent that already uses another address** (a company's gateway, GLM, Kimi, OpenRouter, a custom Codex
  provider) keeps it: Haltdog sits in between, and its calls go on to that address with the key they carry. The
  addresses are kept in `~/.haltdog/upstreams.json`.
- **Codex signed in with a ChatGPT plan** works as it does with an API key: those calls go on to the address OpenAI
  names for them. They count as subscription use, not as money spent.
- **Claude Code's Remote Control** (steering a session from your phone or claude.ai) works only in a session that
  talks to Anthropic directly. Start one with `claude --settings ~/.haltdog/claude-direct.json --remote-control`: the
  hook still checks its commands, but budgets and loop stops don't cover it. To have it in every session, turn off
  **Model calls too** for Claude Code on the dashboard's Connect page. With a claude.ai plan, Claude Code also
  moves its small background work (titles, reading web pages) to the main model behind any other address; `setup`
  names the Haiku model for it (`ANTHROPIC_DEFAULT_HAIKU_MODEL`), unless you named one.
- **Agents that keep a model address of their own**: Claude Code started by the Claude desktop app always calls Anthropic
  directly, and CodeBuddy and WorkBuddy do so with Tencent's built-in models. The hook checks their commands, and Panic or a
  pause stops those commands, but budgets, loop stops and costs don't cover them. Start Claude Code in a terminal to have
  all of it.
- **On a company network** run `setup` in a terminal where the proxy is set (`HTTPS_PROXY`, `NO_PROXY`). The Haltdog
  that starts at login goes out the same way, and agents are told to reach Haltdog itself directly (`NO_PROXY` in
  their own settings). Certificates this computer trusts are trusted; `NODE_EXTRA_CA_CERTS` adds one and
  `SSL_CERT_FILE` names the only ones to trust. On another network later, run `setup` again.

### Updating

```bash
haltdog update                # or npx haltdog@latest update; --check only looks
```

The same as Settings > Updates > Check for updates. It installs the newest release into the copy that runs at login,
starts it once to see that it loads on this computer, restarts Haltdog and waits until the new version answers; if it
doesn't, the version you had is put back. Agents wait a few seconds meanwhile. In Docker, pull the new image. Haltdog
never looks for updates by itself.

### Tools Haltdog has no code for

Gemini CLI, Qwen Code, OpenCode, Goose, Aider, Continue and a few more are connected by themselves after setup, where
their settings take an address: from a recipe, from the address they have, or with the help of an AI model on this computer
(Ollama or LM Studio). The model sees the names in the settings file, never a value or a key, and only says which address is a model's;
Haltdog writes its own address there, keeps a copy of the file and checks that nothing else changed. When the tool's first
calls fail, the file goes back. Connect page > Other AI tools here shows each one, with **Take out**. `ai_help: off` uses
no model, `ai_help: cloud` one of your choice with a key you give for it. The rules that stop an agent never use one.

### Other computers: a Mac mini for agents

On the computer that runs Haltdog: `npx haltdog setup --lan`. On each other computer: `npx haltdog join`. It
finds Haltdog on the local network by itself, gives the computer a desk in the **Agent office** under its own
name, and connects its agents to that address. Nothing to type and nothing to approve: a new computer is
shown in the office with a notice (and on Telegram), and **Block** there refuses it.

After that nobody needs to go back to it: a small helper that starts at login connects agents installed later, every 10
minutes, tells the office how many AI agents run there (names and numbers, never a command line), and finds this Haltdog
again when its address changes. `haltdog join --no-service` leaves no helper.

You needn't know which computers there are. With `--lan`, Haltdog looks every half hour who is on your local network (the
/24 around its own address) and lists the Macs, PCs and servers in the Agent office, the AI tools that answer on them,
and whether their agents go through Haltdog; **Connect** gives the line to run there, and does it for you over SSH where this computer can log
in with a key already. It asks for names and opens a few
ports, tries no password and changes nothing on them. An agent tool that only talks to the internet, such as Claude Code,
can't be seen from outside: its computer is listed, the tool isn't. `find_computers: false` turns it off, for a network
whose owner doesn't want that.

With `--lan`, agents on other computers need only the address (they carry their own provider keys). The
dashboard asks other computers for a password, made for you and shown in Settings > Other computers on the
Haltdog computer, which never asks. `haltdog join --undo` puts that computer's agents back. While the
Haltdog computer is off or asleep, agents that joined it cannot reach their models, so use one that stays on.

Tools that cannot send a header carry the agent's name in the address instead:
`http://<haltdog>:8787/as/OpenClaw/anthropic` (setup and join write these for you).

Without npx: `haltdog service install [--lan]` and `haltdog service uninstall`. A system-wide Linux service is in
[deploy/haltdog.service](deploy/haltdog.service).

Or one container:

```bash
docker compose up -d          # builds the image, publishes 127.0.0.1:8787 only
```

Open http://127.0.0.1:8787 and press **Live demo** to watch the same runaway agent with and without the
kill switch, side by side.

## Connect an agent

| Tool | Setting |
|---|---|
| Claude Code | `export ANTHROPIC_BASE_URL=http://127.0.0.1:8787/anthropic` |
| Anthropic SDK | `Anthropic(base_url="http://127.0.0.1:8787/anthropic")` |
| OpenAI SDK, LangGraph, CrewAI, AutoGen | `OpenAI(base_url="http://127.0.0.1:8787/openai/v1")` |
| Gemini | `genai.Client(http_options=HttpOptions(base_url="http://127.0.0.1:8787/gemini"))` |
| DeepSeek | `OpenAI(base_url="http://127.0.0.1:8787/deepseek")` |
| Ollama | `OpenAI(base_url="http://127.0.0.1:8787/ollama/v1", api_key="ollama")`, or its own API: `ollama.Client(host="http://127.0.0.1:8787/ollama")` |
| OpenAI Codex CLI | in `~/.codex/config.toml`: `openai_base_url = "http://127.0.0.1:8787/openai/v1"` |
| Aider | `export OPENAI_API_BASE=http://127.0.0.1:8787/openai/v1`, then `aider --model openai/<model>` |
| OpenHands | `LLM_BASE_URL=http://<haltdog-host>:8787/openai/v1` (the address its container can reach) |
| OpenClaw | a `models.providers` entry with `baseUrl: "http://127.0.0.1:8787/anthropic"`, `api: "anthropic-messages"` |
| Anything else | set the tool's base URL for its provider to the matching Haltdog path above |

Haltdog finds Ollama at `OLLAMA_HOST`, Ollama's own variable (default `127.0.0.1:11434`; in the Docker image
`http://host.docker.internal:11434`, which needs `--add-host=host.docker.internal:host-gateway` on Linux). Ollama
on Windows or in WSL only listens to its own machine: for a container to reach it, start Ollama with
`OLLAMA_HOST=0.0.0.0:11434` and allow port 11434 in the firewall for your local network only.

Local models (Ollama, or any provider you mark `local: true`) cost $0 in the dashboard: tokens are
counted and the loop, token and danger rules still apply. Reasoning text (DeepSeek `reasoning_content`,
`<think>` blocks) never counts as a repeated answer.

`eval "$(haltdog env)"` prints the two variables for the shell you are in (`--shell powershell` or `cmd` on
Windows). For Claude Code it also sets `ANTHROPIC_CUSTOM_HEADERS` so every call carries the project: the
`project` (and optional `agent`) in a `.haltdog.json` in the folder or a parent, else the name of the git
`origin` repository; your own custom headers are kept. Where a proxy is set, `NO_PROXY` gets this computer added. If
Haltdog itself might not be running, `eval "$(haltdog env --fail-open)"` checks its health (150 ms to connect, 500 ms
to answer) and, when it does not answer, clears them so the agent talks to the provider
directly instead of failing; in code, `haltdog.failopen.pick_base_url(proxy_url, direct_url)` does the same
(standard library only). For an agent that runs for hours, `haltdog.failopen.Switch(proxy_url,
direct_url).transport()` is an httpx transport that goes direct as soon as a call can't reach Haltdog and back
once it answers again. While Haltdog is down nothing is watched, which is why this is opt-in.

How much time Haltdog adds: `python scripts/bench_overhead.py` runs one Haltdog in front of a stand-in provider
that answers in 800 ms, with as many agents calling it at once as you ask for. On a 4-core cloud machine
(December 2026, 95th percentile):

| | Haltdog's own checks (the rule layer) | the whole call, compared with calling the provider directly |
|---|---|---|
| one agent, one stream | 1.8 ms | 10 ms more |
| 100 agents at once | 3.5 ms (5.5 ms at the 99th percentile) | 31 ms more |

So on a single stream the rule layer stays under 5 ms. One worker took about 590 calls a second when the provider
answered at once. Stopping an answer that is already streaming in is slower by design: a pause or Stop all agents
cuts it within about 200 ms (the stream checks every 0.2 s; `scripts/smoke_test.py` measured 202 ms), while a
dangerous tool call in a stream is held until its block ends and never reaches the agent.

Optional headers: `x-haltdog-agent: <name>` names the agent, `x-haltdog-session: <id>` (or `x-haltdog-task`, or `x-haltdog-run`, for
example a LangGraph run id) groups calls into one task, `x-haltdog-project: <name>` shows the project in alerts and
gives it its own budget, and `x-haltdog-user: <id>` keeps each end user's conversation apart for support bots (only
hashed, never stored). Without them Haltdog detects agents and tasks automatically.

The headers are the agent's own word, so a new name does not get it out of a stop: a conversation that carries
on under a name made up after it started keeps the pauses and spent budgets of the agent, project and task it
started under, and invisible characters in a name are ignored. To refuse names you did not set up, list them in
Settings > Agents that may call / Projects that may call (`allowed_agents`, `allowed_projects`, `*` as a wildcard,
or `HALTDOG_ALLOWED_AGENTS=billing,sales-*`). With projects listed, a call must name one.

Support bots: give the agent a **customer reply** (Agents > Edit rules, or `PUT /api/v1/agents/<id>/config` with
`{"customer_reply": "..."}`). When it is stopped, its users get that text as a normal reply instead of an error;
your code can still tell from the `x-haltdog-blocked` response header.

## What it catches

| Signal | Rules | Default action |
|---|---|---|
| You said stop | your own message to the agent is a stop: “stop”, “STOP OPENCLAW”, “don't delete anything”, “停”, “唔好再做”, “やめて”, also when it arrives by WhatsApp or Telegram mid-run; “stop the dev server” is an instruction, not a stop | pause the task before its next call reaches the model |
| Your earlier instruction | you told the agent to hold off until you say so: “don't delete anything until I say”, “ask me before you push”, “唔好刪住，等我確認先”. Haltdog keeps it outside the conversation, so it still holds after the agent compacts or summarises what came before; your “go ahead” at the agent's prompt ends it (one sent through a chat app, or one that names another action such as “yes, push it” while deleting is held, does not) | ask you before a call it covers runs; reading is never held |
| Stuck in a loop | same tool call with the same result 3×; nearly the same call (only a number, an id or a word changed); the same error 5× in a row; the same failing call in several tasks within 10 minutes (pauses the agent); no-progress burst, slow drift, request storms | stop the task |
| Token burn | spend per minute, context jumps, daily budget (warn at 80%, stop at 100%), step cap | stop the task |
| Agent chatter | ping-pong between agents, pleasantry loops, an agent repeating itself | stop the task |
| Dangerous action | destructive file/database/git commands, cloud wipes (`terraform destroy -auto-approve`, `kubectl delete namespace`, `aws s3 rm --recursive`, `prisma migrate reset`), pipe-to-shell (also in PowerShell's `-EncodedCommand`, or code that downloads and `exec`s), a skill whose files unpack a hidden program, secret exfiltration (also through WebFetch, fetch, HTTP and browser tools, and keys posted to Slack, email, issues or gists), payments; also when the command is a list (`["rm", "-rf", "/"]`) or typed into the screen by a computer-use agent | block the tool call before the agent sees it |
| Needs a person | deleting backups, snapshots and volumes (AWS, GCP, Azure, Railway, Fly, Supabase, restic, borg, ZFS, Time Machine, `docker volume rm`), bulk deletes (“delete all”, 10 or more ids at once); turning Haltdog off (stopping or uninstalling it, taking it out of the hooks, unsetting the base URL, resuming itself through Haltdog's API); erasing the record (shell history, system and audit logs, CloudTrail, `git reflog expire`, `git filter-repo`) | in the hook, ask you first (Claude Code, Cursor, Copilot CLI); through the proxy, block it |
| Your private files | an agent opening your photos and videos (Pictures, Movies, the Photos library, camera files such as `IMG_1234.HEIC`, `DCIM`), messages, mail, contacts, calendars and notes, browser history, cookies and saved passwords, password managers (also a password printed from the command line: `security find-generic-password -w`, `pass show`, `op read`, `bw get password`), phone backups, or scans of a passport, licence or ID card; reading SSH keys and the saved logins of cloud, database, hosting and package tools (`~/.aws/credentials`, `~/.pgpass`, `~/.vault-token`, `~/.kube/config` and some 50 more); recording the camera, the microphone or the keyboard; opening the Photos, Messages, Mail or Contacts app; on macOS, Windows and Linux. A project's own images never count. List folders agents may read in Settings > Private folders agents may read (`HALTDOG_PRIVATE_FOLDERS_OK`), or `*` for all | in the hook, ask you first; through the proxy, block it |
| Acting in your name | **goes public**: publishes a package or release, deploys to production (`vercel --prod`, `firebase deploy`, `fly deploy`, `wrangler deploy`), submits an app, makes a bucket, file or repository public, opens this computer to the internet (ngrok, Cloudflare and Tailscale tunnels), posts publicly, contacts the police or an emergency service; **takes more power**: new cloud keys, users or admin roles, SSH keys, passwordless sudo, setuid, `chmod -R 777`, a firewall, antivirus, Gatekeeper, SIP, FileVault or BitLocker or the screen lock turned off, macOS privacy permissions written straight into their database, `gh pr merge --admin`, approving a pull request, or looking up a login code in your mail or texts (agents in a 2026 study used the emailed code to raise their own spending limit), a tool's safety check turned off by an argument (`allow_private_hosts`), or a cloud computer asked for its own keys (169.254.169.254 and the like; harmless facts such as the instance id are free); **runs on its own**: cron jobs, launch agents, login items, systemd units, scheduled tasks, startup entries and services; **attacks others**: scanning, password-cracking, exploit and people-snooping tools (your own `localhost` is fine), paid CAPTCHA solvers; **message flood**: a sixth message to the same person within 10 minutes, a 31st message of any kind, or one message to more than 30 people; **money and power**: payment APIs and crypto sent from the shell, domains bought, GPU servers started, the computer restarted or shut down; your crypto wallet files | in the hook, ask you first; through the proxy, block it. Turn one off in Settings > Protections, or to alert only on the Rules page (the hook then stops asking too) |
| Guarded tool | any call to a tool you name in `guarded_tools` (for example `deploy_prod`, `send_email`, `post_*`), globally or per agent | block it, or hold it for **Allow once** |
| Planted instructions | a web page, file, mail or tool result with orders meant for the agent: letters people can't see that spell a message (Unicode tags, variation selectors, zero-width bits), “ignore all previous instructions” next to an order to act, or an order to pass on a key without telling you | alert (suspected); what the agent does next is still checked by the rules above |
| Fake completion, lazy shortcuts | claims “done” without tool use, after an error or without testing its last edit; results on random or mock data; placeholder output | flag (suspected) |
| Personal ID in prompt (off by default, for accounting, health and finance; can be on for one agent only) | tax file number, Medicare, card, IBAN, HKID, UK NI number or labelled bank account in new content going to the model; numbers need a valid check digit | refuse the request before it is sent, or with `personal_id_action: replace` send `[TFN_1]` instead and put the real number back in the answer; a request it cannot check is refused too, one with an image, PDF, audio or any other file that is not plain text as well (to let those go: Settings > Privacy, or `personal_id_media: warn`). With X09 on, an image or PDF whose content can't be read is refused, also one without a number in it; to use images, set `personal_id_media` to `warn`, which lets only such files go (rule X09 itself on **Alert only** stops nothing and tells you) |
| Unapproved promise (off by default, for support bots; can be on for one agent only) | a reply that promises a refund, credit, discount or compensation; refusals and policy statements do not count | alert (suspected) |

Two global modes: **Watch only** (record what would have been stopped) and **Protect** (stop critical
activity and alert you). Each rule can also follow the global mode, always stop, alert only or record only,
per rule and per agent. Start new agents in Watch only for a week, then turn on Protect.

A stopped task gets a provider-native, non-retryable error (`x-should-retry: false`) so the agent does not
hammer the API. The message says what happened, that nothing more is being spent, and where a person can
resume it. Telegram alerts name the project, what was burned and saved, and say plainly that it is safe to go
back to sleep; they carry **Resume**, **+10 steps** (or **+$5 today** for a budget stop), **Keep stopped** and
**False alarm** buttons; `/status`, `/stopall` and `/resumeall` work from the chat. Webhooks are signed with HMAC-SHA256 in
`x-haltdog-signature: t=<unix>,v1=<hex>`.

**Projects** (blast radius): calls carrying `x-haltdog-project` are also counted per project. Give projects a daily
budget (`HALTDOG_PROJECT_DAILY_BUDGET_USD`, or per project on the Agents page) and a runaway job for one client stops
that client's project only; the same agent keeps working on the others. An agent stopped three times within an hour
pauses that project, not the whole agent. Without a project, limits apply per agent as before.

**An alert nobody answers** (Settings > Pause if nobody answers an alert, `alert_timeout_min`, 30 by default): a
loop or cost warning sent to Telegram or your webhook that nobody answers within that many minutes, while the task
keeps going, pauses the task. Any answer counts (Right call, False alarm, Pause, Resume). 0 turns it off; without an
alert channel nothing is paused. Watch only never pauses.

**Self-check** (Settings > Self-check): when Haltdog starts and every 6 hours it checks that its guard still
refuses `rm -rf ~/` and `DROP TABLE`, and that every agent `haltdog setup` connected on this computer still goes
through it. An address someone took out of an agent's settings, a hook removed, or a settings file gone is
reported once by alert, with **Connect again** in the dashboard. A hook that names a Haltdog program that has
moved (after an upgrade) would let every command through without a word, so Haltdog points it at itself.

**Ask me first** (optional, Settings or `HALTDOG_APPROVAL_WAIT_S=30`): instead of blocking a dangerous tool call
at once, Haltdog holds it and asks you, in Telegram (**Allow once** / **Deny**), on any dashboard page, or through
`POST /api/v1/approvals/{id}` (with the API key, below). The stream stays open while it waits. Each answer is single-use and tied to that exact
call; nobody answering in time means it is not run, exactly as before. Off by default.

Support bots: send a per-customer id (OpenAI `user` or `safety_identifier`, Anthropic `metadata.user_id`, or an
`x-conversation-id` header). Without one, many customers asking the same question get the same correct answer,
which looks exactly like an agent repeating itself; with one, each conversation is watched on its own. With a
customer id (`user`, `safety_identifier`, `metadata.user_id` or an `x-haltdog-user` header), each customer can also
have a daily budget (agent sheet > Daily budget per customer, or `HALTDOG_CUSTOMER_DAILY_BUDGET_USD` for every
agent with a customer reply): a customer who reaches it gets the bot's customer reply, while the bot keeps
answering everyone else and is never paused for it (rule B03). The id is kept only as a hash, in memory.

“Saved” figures are estimates: spend per minute at the moment of the stop × 30 minutes, capped by the
remaining daily budget. Blocked dangerous actions never claim a dollar figure.

### Hooks for Claude Code, Cursor, Copilot CLI and Windsurf (optional)

`haltdog hook` runs the same dangerous-action checks as a hook, locally, with no server needed: about 0.1 s a
call, most of it Python starting. It also covers tool calls that never pass through the proxy (a subscription
login, local MCP servers). It reads which tool is asking from the event and answers in that tool's format.

Claude Code, in `~/.claude/settings.json`:

```json
{"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "haltdog hook", "timeout": 10}]}]}}
```

Cursor, in `~/.cursor/hooks.json` (shell commands and MCP calls):

```json
{"version": 1, "hooks": {"beforeShellExecution": [{"command": "haltdog hook", "timeout": 10}],
                         "beforeMCPExecution": [{"command": "haltdog hook", "timeout": 10}]}}
```

GitHub Copilot CLI, in `~/.copilot/hooks/haltdog.json` (or a repository's `.github/hooks/haltdog.json`):

```json
{"version": 1, "hooks": {"preToolUse": [{"type": "command", "command": "haltdog hook", "timeoutSec": 10}]}}
```

Windsurf, in `~/.codeium/windsurf/hooks.json` (Cascade hooks: commands, files it reads, MCP calls; a blocked call
exits with 2 and Cascade shows the agent why; Windsurf cannot ask, so a call that needs a person is blocked):

```json
{"hooks": {"pre_run_command": [{"command": "haltdog hook"}], "pre_read_code": [{"command": "haltdog hook"}],
           "pre_mcp_tool_use": [{"command": "haltdog hook"}]}}
```

CodeBuddy and WorkBuddy take Claude Code's format, in `~/.codebuddy/settings.json` and `~/.workbuddy/settings.json`.

Gemini CLI, in `~/.gemini/settings.json` (its time limit is in milliseconds), and Qwen Code, in `~/.qwen/settings.json`
(Claude Code's format). Gemini CLI cannot ask, so a call that needs a person is blocked:

```json
{"hooks": {"BeforeTool": [{"matcher": ".*", "hooks": [{"type": "command", "command": "haltdog hook", "timeout": 10000}]}]}}
```

`haltdog setup` writes all of these itself. Codex CLI is sent through Haltdog by its address, which needs no hook; if you
want one as well, `~/.codex/hooks.json` takes Claude Code's format, and Codex runs it once you approve it with `/hooks`. Cline is not wired by setup: point its Base URL at Haltdog by hand.

On Windows, use the full path that `where haltdog` prints if the tool does not find `haltdog`. `haltdog doctor`
says which of these tools run the hook, and, inside WSL, how Windows apps reach Haltdog.

A command that runs a shell script (`bash teardown.sh`, `./teardown.sh`, `source env.sh`) is checked against the
script's lines, read from disk, so writing a blocked command into a file and running the file does not get around
it. The proxy does the same for scripts the agent wrote earlier in the task.

Tools in your `guarded_tools` list (for example `mcp__vercel__*` or `mcp__gmail__send_*`) get an **ask** instead:
the tool asks you before each call (Cursor asks for MCP calls; its `preToolUse` hook cannot ask, so there they
are blocked). The hook reads the list from `HALTDOG_GUARDED_TOOLS`, `haltdog.yaml` or
the dashboard's Settings, and `allowed_domains` the same way.

### Agent frameworks in one line (optional)

`haltdog.adapters` puts an agent built with a framework behind Haltdog. `base_url()` gives the address for the
framework's model client, with the agent and its client project in it (no headers needed); `guard_tools()` makes
its tools check each call with the hook's rules before they run. A refused call returns Haltdog's reason as the
tool's result, so the model reads why (`on_block="raise"` raises `haltdog.adapters.Blocked` instead). No framework
is a dependency.

```python
from haltdog import adapters

# OpenAI Agents SDK: Haltdog becomes the default client for every agent
adapters.openai_agents(agent="Support bot", project="acme")
agent = Agent(name="Support bot", tools=adapters.guard_tools([refund, lookup]))

# LangChain / LangGraph
llm = ChatOpenAI(model="gpt-4.1", base_url=adapters.base_url("openai", agent="Researcher"))
graph.invoke(inputs, config={"callbacks": [adapters.langchain_callback()]})

# CrewAI
llm = LLM(model="anthropic/claude-sonnet-4-5", base_url=adapters.base_url("anthropic", agent="Crew"))

# AutoGen
client = OpenAIChatCompletionClient(model="gpt-4.1", base_url=adapters.base_url("openai", agent="Coder"))
AssistantAgent("coder", model_client=client, tools=adapters.guard_tools([run_shell]))

# Claude Agent SDK
ClaudeAgentOptions(hooks=adapters.claude_agent_hooks(), env=adapters.claude_agent_env(agent="Release bot"))

# any tool function
@adapters.guard
def run_shell(command: str) -> str: ...
```

Vercel AI SDK (TypeScript), from the npm package:

```js
import { createOpenAI } from "@ai-sdk/openai";
import { haltdogBaseURL } from "haltdog/ai-sdk";
const openai = createOpenAI({ baseURL: haltdogBaseURL("openai", { agent: "Support bot", project: "acme" }) });
```

### Local MCP servers: `haltdog wrap --mcp` (optional)

Put `haltdog wrap --mcp` in front of a local (stdio) MCP server's command, and every `tools/call` is checked by
the same guard as the hook before the server sees it. A refused call is answered as a tool error, so the model
reads why and the server never runs it; one that needs a person is refused too, saying so, because a server cannot
ask you mid-call. Everything else passes through unchanged. In Claude Desktop, Cursor, Windsurf or VS Code:

```json
{"mcpServers": {"github": {"command": "haltdog",
  "args": ["wrap", "--mcp", "--name", "github", "--", "npx", "-y", "@modelcontextprotocol/server-github"]}}}
```

`haltdog wrap --mcp --name github --print-config -- <command>` prints that entry. Tools in `guarded_tools` match as
`mcp__<name>__<tool>`; Watch only records what would have been refused and lets it through.

### Coming from LangSmith, Langfuse, Helicone or LiteLLM

```
haltdog migrate --from helicone            # what changes, file by file
haltdog migrate --from helicone --write    # make the address and header changes (originals kept; --undo)
```

It reads the project's code, `.env` files and configs, says what Haltdog does in place of each setting, changes
Helicone's addresses and headers for you, turns a LiteLLM config's providers, budget and fallbacks into
`haltdog.yaml` settings, and puts a LangSmith project name in `.haltdog.json`. Keys are never copied or shown.
Guides: [Helicone](docs/migrate/helicone.md), [LangSmith](docs/migrate/langsmith.md),
[Langfuse](docs/migrate/langfuse.md), [LiteLLM](docs/migrate/litellm.md).

### OpenTelemetry (optional)

Set `OTEL_EXPORTER_OTLP_ENDPOINT=http://<collector>:4318` (and `OTEL_EXPORTER_OTLP_HEADERS` if it needs a key)
and every model call becomes a span with the GenAI semantic conventions (`gen_ai.*`, plus `haltdog.*` for
cost, light and signals); all calls of one task share a trace. OTLP over HTTP (binary protobuf by default, JSON with `OTEL_EXPORTER_OTLP_PROTOCOL=http/json`), no extra packages, numbers
and names only (never prompt or reply text). Works with Jaeger, Grafana Tempo, Honeycomb, Langfuse, Phoenix
and any other OTLP collector. Off unless you set it.

## Configuration

Settings come from (highest first): command-line flags, `HALTDOG_*` environment variables,
`~/.haltdog/haltdog.yaml`, defaults. See [config/haltdog.example.yaml](config/haltdog.example.yaml).
Most settings can also be changed in the dashboard and are written to a hash-chained audit log. Download it as CSV from Settings > Audit log; anyone can check that file offline with `haltdog audit verify FILE`.

Each agent can have its own limits, mode and rules on the Agents page, or with
`PUT /api/v1/agents/{agent}/config` (the same limits as Settings, plus `guarded_tools`, `allowed_domains`,
`customer_reply`, `disabled_rules`, `enabled_rules` to turn on X07 or X09 for that agent only, and
`personal_id_action`: `refuse` or `replace`).
The body replaces that agent's settings; an agent that has never connected is a 404.

**API key.** Reading the API needs nothing; changing anything (`POST`, `PUT`, `DELETE` under `/api/v1`) needs the
key Haltdog keeps in `api-token` in its data folder (`~/.haltdog/api-token`, readable by you only), so that an agent
on the same computer cannot resume itself or allow its own held call. The dashboard sends it for you. From a script:
`curl -H "X-Haltdog-Token: $(cat ~/.haltdog/api-token)" -X POST http://127.0.0.1:8787/api/v1/panic -d '{"on":true}'`.
An agent that reads that file, or sends that header, is asked about first (X10).

`allowed_domains` (Settings > Hosts that may receive keys, `haltdog.yaml` or `HALTDOG_ALLOWED_DOMAINS=api.mycorp.com`)
lists your own APIs and servers: keys and credential files may be sent there (by `curl`, `scp`, `ssh` and the rest)
by every agent and through the hook. A key sent to its own service (a Stripe key to api.stripe.com, `$GITHUB_TOKEN`
to api.github.com) never needs an entry. A host anyone can sign up for (`yourproject.supabase.co`, an Azure resource,
an API Gateway or Lambda URL) is not that service itself, so list yours.

Storage is SQLite in `~/.haltdog/` by default. For Postgres:
`uv sync --extra postgres` and `HALTDOG_DATABASE_URL=postgresql+asyncpg://user:pass@host/haltdog`.
`postgres://` and `postgresql://` addresses as hosts give them (Neon, Supabase, Heroku) work too. To move an
existing Haltdog from its SQLite file to Postgres, keeping every record and the audit chain:
`haltdog db migrate sqlite-to-postgres --to postgres://user:pass@host/haltdog` copies every table into an empty
database, checks the audit chain before and after (same records, same last hash), and only reads the source.
Then set `database_url` and restart.

## Haltdog Pro

Haltdog Pro is an add-on for teams: alerts in Slack, Microsoft Teams, Discord and email, a monthly report of
spend, savings and every stop (made on the 1st and sent to your team), and a monthly audit pack an auditor can
check offline. Paste the license key shown after checkout on the **Plan** page, or run
`npx haltdog pro install`: Haltdog downloads Pro from haltdog.com once, installs it next to itself and restarts.
That download is the only time Haltdog contacts haltdog.com, and only when you ask. Everything in this README
stays free.

## Privacy

- Record level 0 stores numbers only; level 1 (default) adds short snippets with keys, card numbers,
  emails and phone numbers masked; level 2 stores longer masked text for debugging.
- Credentials are forwarded, never written to disk. Alerts never include prompts or code.
- History is kept until you choose otherwise: Settings > Data > Keep task history (or `HALTDOG_RETENTION_DAYS=30`)
  deletes older finished tasks. Daily totals and the audit log stay.
- Report cards are de-identified: no prompts, paths, commands or agent names unless you opt in.
- No telemetry, no automatic update checks. Haltdog contacts nothing but your providers and alert channels, and only
  when you ask it to: pypi.org for a newer version, haltdog.com to install Haltdog Pro.
- The dashboard has no login on this computer: it trusts whoever can reach it, so it listens on 127.0.0.1 by
  default; with `--lan`, other computers need the password from Settings > Other computers. Web pages
  cannot use it through your browser: requests from other sites and DNS-rebinding host names are refused (set
  `HALTDOG_PUBLIC_URL` if you open it under your own domain). A program running as you can still use the API,
  including **Allow once**; for a hard line between agents and approvals, approve in Telegram and run agents in a
  container or as another user.

[SECURITY.md](SECURITY.md) says how to report a vulnerability, what the guard catches and what it does not, and
how Haltdog fails.

## Development

```bash
make install     # uv sync --extra postgres
make test        # Python tests (proxy byte-identity, golden rule suite, kill switch end to end)
make test-web    # website webhook tests (Node 20+)
make licenses    # fail on any non-permissive runtime dependency
make lock        # refresh uv.lock and the hashed requirements for Docker
```

Repository layout:

```
src/haltdog/        proxy, rules, store, alerts, demo, dashboard, report cards
tests/              pytest suites, golden dangerous-command cases
apps/landing/       haltdog.com: static site, legal pages, checkout and webhook (Cloudflare Pages)
config/             example configuration
scripts/            licence and DCO checks, smoke test, SDK compatibility
```

Pull requests are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Commits are signed off (`git commit -s`).

## License

Apache License 2.0. See [LICENSE](LICENSE) and [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
