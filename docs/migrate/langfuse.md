# Adding Haltdog to a Langfuse project

Langfuse traces, scores and manages prompts. Haltdog stops what goes wrong while an agent runs. Keep Langfuse for
its traces; point the model client at Haltdog and the calls are guarded and counted as well.

```
haltdog migrate --from langfuse    # lists every Langfuse touch point and what to add
```

| Langfuse | Haltdog |
|---|---|
| `LANGFUSE_PUBLIC_KEY`, `LANGFUSE_SECRET_KEY`, `LANGFUSE_HOST` | keep them for traces; Haltdog needs none of them |
| `from langfuse.openai import openai` | still works: give the client `base_url=haltdog.adapters.base_url("openai")` |
| `@observe` | unchanged; add `@haltdog.adapters.guard` to a tool to check its calls before they run |
| `CallbackHandler()` (LangChain) | add `haltdog.adapters.langchain_callback()` next to it |
| `langfuse_session_id`, `langfuse_user_id` | send `x-haltdog-task` / `x-haltdog-user` (`haltdog.adapters.headers(task=..., user=...)`) |

Langfuse projects are named in its web app, so the command does not write `.haltdog.json` for you; add
`{"project": "your-name"}` there if you want one.
