# Adding Haltdog to a LangSmith project

LangSmith traces and evaluates LangChain and LangGraph runs. Haltdog stops a run that goes wrong: a budget, a
loop, a dangerous tool call, your stop. Most teams keep LangSmith for traces and add Haltdog; nothing conflicts.

```
haltdog migrate --from langsmith           # see what changes
haltdog migrate --from langsmith --write   # write .haltdog.json with your project name
```

| LangSmith | Haltdog |
|---|---|
| `LANGCHAIN_PROJECT` / `LANGSMITH_PROJECT` | the project in `.haltdog.json`: its own daily budget and a stop that holds only it |
| `LANGCHAIN_TRACING_V2`, `LANGSMITH_API_KEY`, `LANGSMITH_ENDPOINT` | keep them for traces; Haltdog needs none of them |
| `ChatOpenAI(...)`, `ChatAnthropic(...)` | add `base_url=haltdog.adapters.base_url("openai", agent="...", project="...")` |
| tools | `callbacks=[haltdog.adapters.langchain_callback()]` refuses a dangerous tool call before it runs |
| `@traceable` | unchanged; add `@haltdog.adapters.guard` to a tool to check its calls |

```python
from langchain_openai import ChatOpenAI
from haltdog import adapters

llm = ChatOpenAI(model="gpt-5", base_url=adapters.base_url("openai", agent="support-bot", project="acme"))
agent.invoke(inputs, config={"callbacks": [adapters.langchain_callback()]})
```
