# Security

## Reporting a vulnerability

Email **support@haltdog.com** with "Security" in the subject. Please include the version (`haltdog --version`),
how to reproduce it, and what an attacker gains. Do not open a public issue for a vulnerability. We will
acknowledge your report, keep you updated, and credit you in the release notes if you wish.

Supported versions: the latest release (0.5.x). Fixes go into the next release; there are no back-ports.

## What Haltdog protects, and what it does not

Haltdog is a local proxy between your agents and their model providers, plus an optional Claude Code hook.
It is a seatbelt, not a sandbox.

**It stops:**

- runaway loops, spend spikes and budgets, before the next model call is sent;
- dangerous tool calls before the agent receives them (rule X04): recursive deletes of a home, root, system,
  personal or mounted-drive folder (on Linux, macOS and Windows), database drops and delete-everything calls,
  force pushes to protected branches (one that names no branch is asked about), cloud, disk and backup wipes,
  pipe-to-shell installers (also PowerShell `irm | iex`), money-moving tools. A shell script the agent runs is
  checked line by line;
- keys and credential files leaving the machine (X06) through a shell command, a fetch, HTTP or browser tool,
  or a message, issue or gist the agent posts;
- personal IDs sent to the model, when you turn on X09;
- any tool you name in `guarded_tools`, which always needs a person.

**It does not stop:**

- a command hidden in an encoding, in another programming language, or spread over several steps through
  files or variables. The checks read text; they do not run or emulate it;
- anything an agent does without a tool call that passes through Haltdog or the hook (its own process, a
  tool that is not routed through the proxy);
- a program running as your user from calling the dashboard API, including **Allow once**.

**Agent, project and task names are the agent's own word.** The `x-haltdog-agent`, `-project` and `-session`
headers are not proof of who is calling. Haltdog holds them to these limits:

- invisible characters (zero-width spaces, direction marks, control codes) are removed, so they do not make
  a new name;
- a conversation that carries on under a name made up after it started keeps the pauses and spent budgets
  of the agent, project and task it started under (a stopped task restarted under a new task id stays
  stopped for an hour); conversations need 40 characters of system prompt and first message to be told apart;
- `allowed_agents` and `allowed_projects` (Settings > Agents / Projects that may call) refuse every other
  name. They are checked with the pauses, so they hold when the rest of the gate fails open.

An agent that has its own key to the model can still call it without Haltdog. Keep the real keys out of the
agent's reach (give it only the proxy address) where that matters.

For high-risk work, combine Haltdog with `guarded_tools` or **Ask me first**, approvals in Telegram, and an
operating-system boundary: run agents in a container or as another user.

## How it fails

- **Traffic fails open.** If a check itself errors or runs past its time budget, the call goes through, so
  Haltdog never takes your agents down. The exception: a tool call that a crude backup scan still finds
  destructive is held back.
- **X09 fails closed.** When the personal-ID check is on and cannot check a call, the call is refused.
  With `personal_id_action: replace`, a call it cannot rewrite, or that still holds a number after the
  rewrite, is refused the same way. The placeholder table is kept in memory only, per task, and forgotten
  after a day without use or once 2,000 newer tasks have one.
- **Pauses and name lists fail closed.** Pauses of the agent, project and task, and the agent and project
  allow-lists, are checked again when the rest of the gate fails open.
- A stop is answered with a non-retryable error (`x-should-retry: false`), so SDKs do not retry into it.
  A loop that retries anyway gets slower answers from the fourth refusal of a task in a minute (up to
  `retry_slowdown_s`, 8 seconds by default), and only the first five refusals of each minute are listed one by
  one; the rest become one line, so a retry loop cannot fill the database.

## Data

- Credentials are forwarded in memory and never written to disk or logs.
- Keys, card numbers, emails, phone numbers and personal IDs are masked before anything is stored. Record
  level 0 stores numbers only.
- Everything stays in the data folder (`~/.haltdog` by default). There is no telemetry. `offline: true`
  refuses every outbound host that is not a configured provider or alert channel.
- The dashboard listens on 127.0.0.1 and refuses requests from other web sites and DNS-rebinding host names.
  With `--lan` it also listens on the network, and other computers need the password from Settings > Other
  computers.
- Every use of the API (`/api/v1/...`, reading too, other than `hello` and `join`) needs the key in the data
  folder's `api-token` file, sent as `X-Haltdog-Token` or `Authorization: Bearer`, or a dashboard session. Scripts
  read the key from the file. A browser on this computer opening a dashboard page gets a 12-hour **view-only**
  session cookie (HttpOnly, SameSite=Strict, good only for requests from the dashboard's own pages), never the key:
  a request that says it is a program (curl, Python, Node...), comes from another site or from another computer
  gets none. Browser headers can be faked, so a change (settings, stops, approvals) needs the browser unlocked once:
  by the one-time link `haltdog open` makes with the key (10 minutes, single use, sent straight to the browser), or
  by pasting the key. An unlocked session lasts 30 days and is kept only as a hash (`sessions.json`, mode 0600).
  This keeps web pages, other users and other computers out; a program running as you can still read the key
  file, and an agent that tries, or that reads the audit export or makes an unlock link, is asked about first (X10).
- Settings changes, stops and approvals go into a hash-chained audit log that anyone can verify offline with
  `haltdog audit verify FILE`.
