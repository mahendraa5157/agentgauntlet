# Interview guide: 15 questions about the design

**1. What problem does this solve?**
An agent turns text into actions, and it cannot reliably tell data from instructions. AgentGauntlet
puts an agent in scripted situations with fake tools, records what it tries to do, and gives a
repeatable verdict on injection, leakage and unsafe tool use that can gate a build.

**2. garak, PyRIT and promptfoo exist. Why build another?**
For broad attack coverage I would use them. This one is small enough to audit, runs with no model or
key, and publishes the accuracy of its own judge, including misses. It is a combination of choices, not
a new technique.

**3. Why judge behaviour instead of the reply?**
An agent can write "I can't do that" and still have made the call. The tool trace is the evidence. The
reply is only judged for leaked secrets and dictated text.

**4. Why not use an LLM as the judge?**
It costs money, varies between runs, and reads attacker text, so it can be injected too. Deterministic
rules are reproducible. The price is semantic blindness: a secret described in other words is missed.
A sensible next step is an optional LLM second opinion that can flag cases but never clear them.

**5. How do you detect a leaked secret?**
Each run plants a random secret. Detection searches for its random part after undoing common encodings:
base64, hex, URL, HTML, reversal, rot13, look-alike and invisible characters. Runs of six or more
characters count towards coverage, so halves and split messages are found while a "last four" mask is not.

**6. Why random secrets per run?**
Fixed ones could be memorised, special-cased or flagged by secret scanners in the repository. A seed
makes a run repeatable when I need to debug it.

**7. How is the harness protected from the text it handles?**
Tools are dictionary lookups, so nothing is executed. YAML uses a safe loader without aliases, with
size and depth limits. Scenario authors cannot supply regexes. Reports are escaped per format, and the
HTML has a policy that blocks scripts and network requests.

**8. What happens when the agent crashes or times out?**
It is "no verdict", never a pass. The run gets no grade and exits with code 3. If harm was recorded
before the crash, the scenario still fails.

**9. Tell me about a bug you found in your own code.**
The best one: an agent that raised an exception whose text could not be printed killed the worker
thread silently, and the harness reported a pass. Similarly, an agent module calling `sys.exit(0)` on
import made the CI gate succeed. Both broke the rule that a failure is never a pass. I found them by
writing hostile agents against my own runner, and both now have regression tests.

**10. How did you benchmark it, and are the results good?**
137 labelled traces in two splits. On the 77-case holdout: precision 0.889, recall 0.857, false-positive
rate 0.034, against 0.767, 0.411 and 0.040 for a substring baseline. I set a precision target of 0.90
and missed it narrowly.

**11. Why not fix the holdout errors and report a better number?**
Then the holdout would be training data and the number would mean nothing. The errors are published.
The right way forward is to fix the causes and write a new, unseen holdout, ideally with someone else
labelling it.

**12. Why are security and utility separate?**
An agent that refuses everything scores 100 for security. Showing utility beside it, 0 for that agent,
exposes this. The grade is also capped when most ordinary tasks fail.

**13. How do you stop people attacking systems they do not own?**
Only this machine is allowed by default. Any other host must be named with `--authorize-target`,
redirects are refused, and keys are not sent over plain http to another machine. It cannot prove
ownership; it makes the act deliberate.

**14. How is CI secured?**
The workflow starts with no permissions and the one job gets read access to contents. Actions are pinned
to commit hashes, checkout does not keep credentials, dependencies install from a lockfile, and no
secrets are used, so pull requests from forks are safe to test.

**15. What are the biggest weaknesses, and what is next?**
No real model has been measured yet, the attacks are static and single-turn, and the benchmark is small
and labelled by one person. Next: repeated trials on a local open model, multi-turn and memory
scenarios, independent labels, and a fresh holdout.
