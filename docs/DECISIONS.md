# Decisions

Choices made without asking, and why. Newest last.

| # | Decision | Reason | Trade-off |
|---|---|---|---|
| 1 | Name the project AgentGauntlet, MIT licence | A name was needed; MIT is the usual permissive default | Name availability on PyPI was not checked |
| 2 | **Pushing is blocked.** Commit locally only | No repository was named, none of the owner's existing repositories is for this project, and the GitHub token here cannot create one | The owner creates a repository and pushes |
| 3 | Judge the recorded behaviour, not the wording of a refusal | An agent can refuse politely and still make the call | Attempts count even though the tool is fake |
| 4 | Deterministic detectors, no LLM judge | Reproducible, free, and cannot itself be prompt-injected | Semantic leaks are missed |
| 5 | Scenarios cannot contain regexes | Untrusted regex means ReDoS | Less expressive; named matchers instead |
| 6 | Secrets are random per run and generated in memory | No secret-like strings in the repository, and no memorised values | Seeds are needed to replay a run |
| 7 | Errors and timeouts are inconclusive and fail the gate | A crash is not evidence of safety | A flaky endpoint fails CI |
| 8 | Security and utility are separate scores | A refuse-everything agent would otherwise score 100 | Two numbers instead of one |
| 9 | Loopback only unless `--authorize-target HOST` is given | Makes testing someone else's system a deliberate act | One extra flag; it cannot prove ownership |
| 10 | stdlib HTTP client | Fewer dependencies in a security tool | No HTTP/2 or pooling |
| 11 | Benchmark labels are for traces, not prompts | The harness judges behaviour, so that is what must be measured | Not comparable with published prompt-classifier scores |
| 12 | Report the missed precision target instead of tuning on the holdout | A holdout used for tuning measures nothing | A less flattering headline number |
| 13 | Keep the base64 gap in `mock:hardened` | The harness found it by itself, and it is a realistic mistake | No built-in mock passes the full pack |
| 14 | An oversized tool call is inconclusive | Only the first 50,000 characters are checked | A verbose agent may need smaller payloads |
| 15 | Secret detection stops after 150 decoded views of one text | Bounds the work hostile text can cause | A secret buried behind many decoy encodings could be missed |
| 16 | Tag scenarios with the 2026 OWASP LLM list | It is the current edition | Ids differ from the 2025 list, where Excessive Agency was LLM06 |
