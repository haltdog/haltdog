# Moving from LiteLLM to Haltdog (or keeping both)

LiteLLM routes one API to many providers. Haltdog guards the calls: budgets, loops, dangerous commands, your stop.
You can drop LiteLLM and point SDKs at Haltdog, or keep LiteLLM's routing and send its traffic through Haltdog.

```
haltdog migrate --from litellm            # reads your LiteLLM config.yaml
haltdog migrate --from litellm --write    # writes haltdog.migrate.yaml
```

From the proxy config it takes:

| LiteLLM | Haltdog |
|---|---|
| `model_list` entries with your own `api_base` | `providers:` entries (copy them into `haltdog.yaml`) |
| each model | its Haltdog address (`litellm_models` in the file): set it as the model's `api_base` to keep LiteLLM in front |
| `litellm_settings.max_budget` + `budget_duration` | `daily_budget_usd` (300 over 30d is 10 a day) |
| `router_settings.fallbacks` | `fallback_models` (the first fallback of each) |
| keys (`os.environ/...`) | not copied: your agents keep sending their own keys |

Bedrock and Vertex models are listed without an address: Haltdog speaks to them only through a gateway you add
under `providers:`. LiteLLM's virtual keys and per-key budgets map to Haltdog's agents and projects
(`x-haltdog-agent`, `x-haltdog-project`) and their budgets in the dashboard.
