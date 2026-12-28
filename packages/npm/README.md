# haltdog (npx launcher)

**Haltdog** is the sleep-safe kill switch for AI agents: a local watchdog that stops runaway loops, token burns
and dangerous tool calls before they cost you. This npm package runs it with one command:

```
npx haltdog setup        # starts at login and connects every agent on this computer
npx haltdog setup --lan  # the same, and other computers on your network may use it
npx haltdog join         # on another computer (a Mac mini for agents): finds it and connects its agents
npx haltdog              # the first time the same as setup, later just run it (`run --no-setup` never sets up)
```

Haltdog itself is a Python program ([PyPI](https://pypi.org/project/haltdog/)). The launcher runs the matching
version for you, using the first of these it finds:

1. [uv](https://docs.astral.sh/uv/) (`uvx`), the fastest;
2. [pipx](https://pipx.pypa.io/);
3. Python 3.11 or newer: it makes a private virtual environment once, in your cache folder;
4. none of them: it downloads one fixed version of uv from pypi.org (checked by its SHA-256), which brings its own
   Python. Both stay in Haltdog's own folder. `HALTDOG_NPX_DOWNLOAD=0` turns this off.

`npx haltdog@0.5.1` runs haltdog 0.5.1. Set `HALTDOG_NPX_RUNNER` to `uvx`, `pipx` or `venv` to pick one, and
`HALTDOG_PYTHON` to choose the Python it uses.

`setup`, `join` and `service` install Haltdog for good (`uv tool install`, else `pipx install`, else a private
environment in `~/.haltdog/runtime`), because the agent hooks and the start at login they write keep calling it;
those hooks call it directly, not through npx.

Vercel AI SDK: send an app's model calls through Haltdog (agent and project in the address, no headers):

```js
import { createOpenAI } from "@ai-sdk/openai";
import { haltdogBaseURL } from "haltdog/ai-sdk";
const openai = createOpenAI({ baseURL: haltdogBaseURL("openai", { agent: "Support bot", project: "acme" }) });
```

Docker: `docker run -p 127.0.0.1:8787:8787 -v haltdog-data:/data ghcr.io/haltdog/haltdog`. Docs, source and issues:
[github.com/haltdog/haltdog](https://github.com/haltdog/haltdog). Licence: Apache-2.0. © LEAF GLOW PTY LTD.
