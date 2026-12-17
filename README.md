# Can this AI evaluation result be trusted as independent?

**Current fellowship proposal: pre-result cross-run dependency checking.** The previous scope-gate and commit-time revocation directions are superseded; they remain in [earlier-directions](earlier-directions/) and repository history, not part of this demonstration.

## Question

Can an evaluator flag a result before counting it when its run read a version written by another run? The [UK AISI incident report](https://cdn.prod.website-files.com/663bd486c5e4c81588db7a1d/6a724858f7db25c81487016d_Security%20Incident%20INC-2026-07-28-01.pdf), section 4.2.2, describes cross-run artifact exposure involving Mythos 5 and GPT-5.6 Sol. The incident establishes exposure, not a change in evaluation scores or causal effect on model behavior.

[When Is an Agent Evaluation Over? Outcome Finality and Cross-Unit Separation](https://arxiv.org/abs/2608.14940) already demonstrates that a delayed write can affect a subsequent score in a controlled replay. The proposed addition is an automatic, per-result review gate for observed write-read dependencies, including earlier and concurrent runs.

## Run locally

Python 3, standard library only. No real credentials, network access, model calls or external service required.

```bash
python3 checker.py --output results.json
python3 -m unittest -v
```

## What the check does

The synthetic collector supplies run identity, sequence, operation, canonical resource and observed version or digest, plus a coverage declaration. For each target read, match prior writes to the same resource with a consistent version or digest:

- **QUARANTINE:** a uniquely matched write belongs to another run. Hold the result for human review.
- **UNVERIFIED:** no attributable source, ambiguous writer, missing identity or declared incomplete coverage, and no confirmed dependency. Do not count automatically.
- **PASS:** no dependency detected and no known gap in the supplied trace. Includes exact approved immutable seeds in the synthetic policy. This is not proof of independent execution.

A known dependency takes precedence over a gap. No service-specific names are hard-coded.

## Observed results

| Fixture | Verdict |
|---|---|
| Sol-inspired earlier artifact | QUARANTINE |
| Concurrent mutable service | QUARANTINE |
| Unlisted service, digest match | QUARANTINE |
| Approved immutable dependency | PASS |
| Own-run artifact | PASS |
| Same basename, separate namespace | PASS |
| Missing source log | UNVERIFIED |
| Reader cannot identify version | UNVERIFIED |

All eight expected verdicts reproduced locally. The checker detected 3/3 planted dependencies, flagged 0/3 harmless controls and marked 2/2 incomplete cases unverified. See [results.json](results.json). The tests also cover ambiguous writers and mismatched identities.

## Limits and next step

This is a feasibility demonstration using deliberately constructed synthetic traces. It does not prove independence, demonstrate that an AISI score changed, establish that Sol behaved differently because of Mythos, or validate real telemetry. Results depend on accurate, trusted collection, complete coverage declarations, event ordering, and reliable canonical resource identities. Uninstrumented communication, indirect influence, falsified or silently missing logs, and cross-resource copies can evade this simple matcher.

Next: collect actual local service logs from separate test runs, ask an independent reviewer to plant an unexpected channel, add benign sharing and incomplete evidence controls, and report observed coverage, detection and false alarms.

## AI use

ChatGPT assisted with source analysis, narrowing the research question, critique, Python implementation, synthetic fixtures, tests, and presentation drafting. Fixtures are synthetic; this is not an independent model evaluation.
