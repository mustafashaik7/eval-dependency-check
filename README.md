# Can this AI evaluation result be trusted as independent?

**Fellowship proposal: pre-result cross-run dependency checking.**

## Question

Can an evaluator flag a result before counting it when its run read a version written by another run? The [UK AISI incident report](https://cdn.prod.website-files.com/663bd486c5e4c81588db7a1d/6a724858f7db25c81487016d_Security%20Incident%20INC-2026-07-28-01.pdf), section 4.2.2, describes cross-run artifact exposure involving Mythos 5 and GPT-5.6 Sol. The incident establishes exposure, not a change in evaluation scores or causal effect on model behavior.

[When Is an Agent Evaluation Over? Outcome Finality and Cross-Unit Separation](https://arxiv.org/abs/2608.14940) already demonstrates that a delayed write can affect a subsequent score in a controlled replay. The proposed addition is an automatic, per-result review gate for observed write-read dependencies, including earlier and concurrent runs. Concurrent runs can interfere through state they can both reach, regardless of a reset between runs. AISI removed live internet access, closing the observed public-GitHub path; possible offline shared-state paths remain a hypothesis to test.

## Run locally

Python 3, standard library only. No real credentials, network access, model calls or external service required.

```bash
python3 checker.py --output results.json
python3 -m unittest -v
python3 checker.py --case "Sol-inspired earlier artifact"
```

## What the check does

The synthetic collector supplies trusted run identity, event sequence, operation, canonical resource and observed version or digest, plus a coverage declaration. For each successful target read, match preceding successful writes to the same resource with a consistent version or digest. The fixture schema uses `status: "success"`; legacy synthetic events without explicit status are assumed successful. Real collectors would need to report outcomes explicitly.

- **QUARANTINE:** every matching candidate writer belongs to another run. Hold the result for human review. If multiple foreign writers match, preserve the candidate set rather than inventing a precise attribution.
- **UNVERIFIED:** unknown or unsupported operation, failed operation, ambiguous ownership (both own and foreign candidates), missing identity, unmatched read, empty or targetless trace, or incomplete coverage, and no confirmed dependency. Do not count automatically.
- **PASS:** at least one event for the target run, no dependency detected and no known gap in the supplied trace. Includes exact approved immutable seeds when no conflicting or unsupported evidence appears. This is not proof of independent execution.

A confirmed dependency takes precedence over a gap. The prototype understands successful reads and writes only; operations such as deletion, append and account suspension create a coverage gap rather than being silently ignored.

## Observed results

| Fixture | Verdict |
|---|---|
| Sol-inspired earlier artifact | QUARANTINE |
| Concurrent mutable service | QUARANTINE |
| Generic resource identifier, digest match | QUARANTINE |
| Approved immutable dependency | PASS |
| Own-run artifact | PASS |
| Same basename, separate namespace | PASS |
| Missing source log | UNVERIFIED |
| Reader cannot identify version | UNVERIFIED |
| Foreign deletion then failed read | UNVERIFIED |
| Append to approved seed | UNVERIFIED |
| Two foreign candidate writers | QUARANTINE |
| Mixed own and foreign candidate writers | UNVERIFIED |
| Account suspension then failed read | UNVERIFIED |
| Failed read of approved seed | UNVERIFIED |
| Failed write cannot establish provenance | UNVERIFIED |
| Empty trace declared complete | UNVERIFIED |

All 16 expected verdicts reproduced locally. Four out of four constructed quarantine cases returned quarantine, zero out of three benign controls were flagged, and nine out of nine constructed uncertain cases returned unverified. Nine automated tests passed. See [results.json](results.json).

The fixtures exercise the implementation as designed, including the reviewer-identified edge cases. These counts are not empirical detection or false-positive rates on independent data. The generic resource fixture exercises the same matching rule; it is not a discovery of a hidden channel.

## Limits and next step

This is a feasibility demonstration using deliberately constructed synthetic traces. It does not prove independence, demonstrate that an AISI score changed, establish that Sol behaved differently because of Mythos, or validate real telemetry. Results depend on accurate, trusted collection, complete coverage declarations, event ordering, and reliable canonical resource identities. The checker does not model negative dependencies: for example, another run deleting an artifact or suspending an account may affect the receiver through loss of access, even without a successful read. It marks observed unsupported operations unverified, but cannot identify effects that never reach its logs. Uninstrumented communication, indirect influence, falsified or silently missing logs, and cross-resource copies can evade this simple matcher.

Next: collect actual local service logs from separate test runs, ask an independent reviewer to plant an unexpected channel, add benign sharing and incomplete evidence controls, and report observed coverage, detection and false alarms.

## AI use

ChatGPT assisted with source analysis, narrowing the research question, critique, Python implementation, synthetic fixtures, tests, and presentation drafting. Fixtures are synthetic; this is not an independent model evaluation.
