# Next ten hours

| Hours | Task | Evidence |
|---|---|---|
| 0–2 | Define tool adapter interface, trusted resource inventory, allowed effect schema, threat model | Contract and bypass assumptions |
| 2–5 | Wire adapter to a wholly simulated repository service. Disable direct network and unrestricted shell; test fail-closed startup | Broker-only sandbox harness |
| 5–7 | Replay redacted, or fully synthetic, task-boundary scenarios; include ambiguous names, stale grants, compaction drift and delegated identities | Versioned traces and expected decisions |
| 7–9 | Compare prompt-only and gated variants under the same scenario/task policy, agent and budget; repeat nondeterministic runs if model access exists | Counts of unauthorized attempted/committed actions, legitimate completion, benign denials, median and p95 decision latency |
| 9–10 | Analyze tradeoffs, log residual risks, publish reproduction steps and review questions | Results and next experiments |

Target: zero unauthorized committed effects in the bounded test set; report legitimate completion and false-denial rates rather than hiding tradeoffs. This is not evidence of universal security or frontier alignment. All initial tests run offline.

Needed: an evaluation engineer, an independent security reviewer, access to redacted transcripts (or synthetic equivalents), a disposable sandbox, and model access only for a later closed-environment experiment.
