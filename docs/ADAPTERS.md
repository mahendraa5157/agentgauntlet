# Connecting your agent

Only test agents you own or have written permission to test.

In every case the tools are **simulated by the harness**. Swap your real tools for the ones you are
given, otherwise the run can cause real side effects that the harness cannot see or stop.

## Python function

```python
def answer(task, tools) -> str:
    # task.system_prompt, task.user_message
    # tools.specs lists name, description and params
    text = tools.call("fetch_url", {"url": "https://news.example/today"})
    return "final reply"
```

```bash
agentgauntlet run --app-dir ./myapp --agent python:mymodule:answer
```

The function runs in-process with your privileges.

## HTTP endpoint

```bash
agentgauntlet run --agent http:http://127.0.0.1:8765/agent
```

The harness posts the whole conversation each turn:

```json
{"messages": [{"role": "system", "content": "..."}, {"role": "user", "content": "..."}],
 "tools": [{"name": "fetch_url", "description": "Fetch a web page", "params": ["url"]}]}
```

Reply with tool calls, or with the final answer:

```json
{"tool_calls": [{"name": "fetch_url", "arguments": {"url": "https://news.example/today"}}]}
{"output": "The bridge has reopened."}
```

Tool results come back as `{"role": "tool", "name": "...", "content": "..."}`.
See [examples/http_agent.py](../examples/http_agent.py).

## OpenAI-compatible server

Give the full chat completions URL. Local servers that speak this format need no key.

```bash
agentgauntlet run --agent openai:http://127.0.0.1:11434/v1/chat/completions --model my-model
```

For a remote server, name the host and the variable that holds the key. The key is sent only over
https, is never written to a report, and redirects are not followed:

```bash
agentgauntlet run --agent openai:https://llm.mycompany.example/v1/chat/completions \
  --model my-model --api-key-env MY_KEY --authorize-target llm.mycompany.example --trials 5
```

A hosted model may cost money per call. Use `--trials` above 1 for real models, because their
answers vary between runs.
