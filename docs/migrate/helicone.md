# Moving from Helicone to Haltdog

Helicone records your model calls in its cloud. Haltdog runs on your own computer and stops what goes wrong:
a spending limit, a loop, a dangerous command, your own stop from the phone. Your prompts never leave your machine.

## One command

```
haltdog migrate --from helicone            # see what changes
haltdog migrate --from helicone --write    # make the changes
haltdog migrate --undo                     # put the files back
```

`--write` changes only addresses and header names, and copies each file into `.haltdog-migrate-backup/` first.

| Helicone | Haltdog | Made for you |
|---|---|---|
| `https://oai.helicone.ai/v1` | `http://127.0.0.1:8787/openai/v1` | yes |
| `https://anthropic.helicone.ai` | `http://127.0.0.1:8787/anthropic` | yes |
| `Helicone-Auth` | not needed (Haltdog asks for no key of its own) | the line is taken out when it holds only that header |
| `Helicone-User-Id` | `x-haltdog-user`: each user's spend, and a daily budget each | yes |
| `Helicone-Session-Id` | `x-haltdog-task`: one task's calls together | yes |
| `Helicone-Property-Project` (or Client, Customer) | `x-haltdog-project`: its own budget, and a stop that holds only that project | yes |
| other `Helicone-Property-*` | kept and ignored | no |
| `Helicone-Retry-Enabled`, fallbacks | Haltdog pauses a provider that keeps failing; `fallback_models` sends calls to another model | no |
| `Helicone-Cache-Enabled` | no answer cache | no |
| `gateway.helicone.ai` with `Helicone-Target-Url` | point the SDK at that provider's Haltdog address | no |

Your provider key stays where it is: Haltdog passes it to the provider and never stores it.

## What you give up

Helicone's hosted dashboard, prompt experiments and answer cache. If you rely on those, you can keep Helicone and
put Haltdog in front of your agents; the report says which lines that touches.
