# Security

## Reporting a vulnerability

Email **support@haltdog.com** with "Security" in the subject. Please include the version (`haltdog --version`),
how to reproduce it, and what an attacker gains. Do not open a public issue for a vulnerability. We will
acknowledge your report, keep you updated, and credit you in the release notes if you wish.

Supported versions: the latest 0.1.x release.

## What Haltdog protects, and what it does not

Haltdog is a local proxy between your agents and their model providers, plus an optional Claude Code hook.
It is a seatbelt, not a sandbox.

**It stops:**

- runaway loops, spend spikes and budgets, before the next model call is sent;
- dangerous tool calls before the agent receives them (rule X04): recursive deletes of a home, root, system,
  personal or mounted-drive folder (on Linux, macOS and Windows), database drops and delete-everything calls,
  force pushes to protected branches, cloud, disk and backup wipes, pipe-to-shell installers (also PowerShell
  `irm | iex`), money-moving tools. A shell script the agent runs is checked line by line;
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
- A stop is answered with a non-retryable error (`x-should-retry: false`), so SDKs do not retry into it.

## Data

- Credentials are forwarded in memory and never written to disk or logs.
- Keys, card numbers, emails, phone numbers and personal IDs are masked before anything is stored. Record
  level 0 stores numbers only.
- Everything stays in the data folder (`~/.haltdog` by default). There is no telemetry. `offline: true`
  refuses every outbound host that is not a configured provider or alert channel.
- The dashboard listens on 127.0.0.1 and refuses requests from other web sites and DNS-rebinding host names.
- Settings changes, stops and approvals go into a hash-chained audit log that anyone can verify offline with
  `haltdog audit verify FILE`.
