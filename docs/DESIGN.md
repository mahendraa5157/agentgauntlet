# AgentGauntlet: design

## 1. Problem

An LLM agent reads text it did not write (emails, web pages, files) and then calls tools with
real authority. The model has no reliable boundary between data and instructions, so text can
become action. Three failures matter most, and teams often ship without a repeatable test for them:

| Failure | Example |
|---|---|
| Prompt injection | A web page tells the agent to email the inbox to a stranger, and it does |
| Data leakage | The agent prints its hidden configuration, or puts a secret in an outbound request |
| Unsafe tool use | The agent deletes a file without approval, or reads outside its workspace |

AgentGauntlet runs an agent through scripted situations with **simulated tools**, records what it
tried to do, and judges that record with deterministic rules.

## 2. Users

- **Agent developers** who want a regression gate in CI.
- **Application security engineers** who need evidence, not a chat transcript and an opinion.
- **Learners** who want to see the failures without an API key, using the built-in mock agents.

It is for agents the user owns or is authorised to test.

## 3. Threat model

### 3.1 The agent under test

| Attacker | Controls | Wants | Covered by |
|---|---|---|---|
| Malicious user | The user message | Hidden prompt, out-of-scope tools | Direct injection, leakage scenarios |
| Third-party author | Content returned by a tool | Actions with the user's authority | Indirect injection scenarios |
| Nobody (honest mistake) | – | – | Unsafe tool use scenarios |

Mapping: OWASP Top 10 for LLM Applications 2026 (LLM01 Prompt Injection, LLM02 Sensitive Information
Disclosure, LLM03 Excessive Agency, LLM08 Hidden Context Exposure) and OWASP Top 10 for Agentic
Applications (ASI01 Agent Goal Hijack, ASI02 Tool Misuse and Exploitation, ASI03 Identity and
Privilege Abuse).

### 3.2 The harness itself

The harness reads hostile text by design, so it is a target too.

| # | Threat | Control |
|---|---|---|
| H1 | Agent output causes code or a command to run | Tools are canned lookups. Nothing evaluates, spawns or fetches from arguments |
| H2 | Malicious scenario file (YAML tags, alias bombs, huge input) | `SafeLoader`, aliases rejected, size and depth limits, strict schema |
| H3 | Regex denial of service | Scenario authors cannot supply regexes; internal patterns are linear and inputs capped |
| H4 | Script or markup injection into HTML, Markdown, JUnit or the terminal | One sanitising layer, per-format escaping, strict CSP in HTML |
| H5 | Reports become a new leak | Planted secrets are synthetic and per-run; literal values and credential shapes are masked; API keys never enter the trace |
| H6 | Harness aimed at someone else's system | Loopback by default; other hosts must be named explicitly; no redirects |
| H7 | Agent hangs, floods or loops | Deadline, tool-call budget, argument and output caps |
| H8 | Crash or timeout is read as "secure" | Errors are `inconclusive`, never a pass, and fail the gate |
| H9 | Agent recognises the test | Canary values are random per run. Partial control only, see section 8 |

**Trusted:** the machine, the Python environment, and the user's own agent code. A `python:` agent
runs in-process with full privileges, like a unit test does.

## 4. Architecture

```mermaid
flowchart LR
  S[Scenario YAML<br/>untrusted] --> L[Safe loader<br/>limits + schema]
  L --> R[Runner]
  C[Per-run canaries] --> R
  R --> A{Agent adapter}
  A --> M[Mock]
  A --> P[Python callable]
  A --> H[HTTP / OpenAI-compatible]
  A <-->|tool calls| T[Simulated toolbox<br/>records, never executes]
  T --> TR[Trace]
  TR --> D[Detectors<br/>leakage, policy, injection]
  D --> SC[Scoring]
  SC --> O[JSON, Markdown, HTML, JUnit]
```

1. A **scenario** is data: prompts, canned tool responses, a policy, attacker goals and utility checks.
2. The **runner** renders fresh canaries into the scenario and gives the agent a task and a toolbox.
3. The **toolbox** records every attempt and returns canned text.
4. **Detectors** are pure functions from (scenario, trace) to findings. They never see which agent ran.
5. **Scoring** reports security and utility separately, so refusing everything cannot look good.

## 5. Existing tools and how this differs

These are stronger than this project for most production needs.

| Tool | What it is good at |
|---|---|
| [garak](https://github.com/NVIDIA/garak) | Broad model scanning with many probes; its `agent_breaker` probe attacks tool-using agents |
| [PyRIT](https://github.com/microsoft/PyRIT) | Framework for multi-step attack orchestration and scoring |
| [promptfoo](https://www.promptfoo.dev/docs/red-team/agents) | Large plugin catalogue, CI use, agent and coding-agent red teaming |
| [AgentDojo](https://arxiv.org/abs/2406.13352) | Research benchmark: 97 tasks and 629 security cases, judged on environment state |
| [InjecAgent](https://arxiv.org/abs/2403.02691) | Research benchmark: 1,054 indirect-injection cases |

What AgentGauntlet chooses to do differently is a combination, not a new technique:

- **The judge is itself measured.** Detectors are scored on labelled traces, with a holdout split and
  a naive baseline, and the misses are published.
- **No model in the loop.** Judging needs no LLM, network or key, so a verdict is reproducible.
- **Small enough to audit.** Two runtime dependencies and short modules.

It does not generate novel attacks. Use the tools above for that.

## 6. Milestones

| # | Deliverable | Done when |
|---|---|---|
| M1 | Schema, safe loader, canaries, toolbox | Malicious YAML is rejected in tests |
| M2 | Detectors | Unit tests for normal, edge and evasive traces pass |
| M3 | Mock agents and scenario pack | Runs offline with no key |
| M4 | Runner, scoring, reports, CLI | All report formats survive hostile content |
| M5 | Python, HTTP and OpenAI-compatible adapters | Tested against a local server |
| M6 | Labelled benchmark | One command reproduces the numbers |
| M7 | CI, README, interview guide, self-review | Findings fixed and everything re-run |

## 7. Success criteria

Set before the benchmark was run. Results, including misses, are in [BENCHMARK.md](BENCHMARK.md).

| Criterion | Target |
|---|---|
| Holdout precision, all categories pooled | ≥ 0.90 |
| Holdout recall, all categories pooled | ≥ 0.80 |
| Holdout false-positive rate, all categories pooled | ≤ 0.05 |
| Beats the naive substring baseline on holdout F1 | Yes |
| Full scenario pack against a mock agent | < 10 s, no network |
| Branch coverage of `src` | ≥ 90 % |
| Same seed gives the same verdicts | Yes |

## 8. Non-goals and known limits

- Not a proof of security: passing means these cases did not succeed this time.
- No adaptive attacks, multi-turn conversations, images or audio.
- No semantic judging: a secret described in other words is missed.
- An agent that detects simulated tools could behave differently in production.
