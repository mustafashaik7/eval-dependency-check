# Next ten hours

| Time | Concrete deliverable |
|---|---|
| 0-2 h | Threat model and run-level stop criteria. Distinguish expected blocked probes from confirmed containment-control failure. Define per-sink effect and revocation linearization point. |
| 2-5 h | Local service with separate processes, server-owned queue, authenticated worker context and isolated dummy effect resource. Demonstrate no direct agent-to-resource path within this harness. |
| 5-7 h | Controlled interleavings: simultaneous revoke and commit, queued retries, worker loss/restart and unrelated runs. Test failure to read authority as fail-closed. |
| 7-9 h | Compare admission-only and commit-time policies across the same schedules. Count committed effects after revocation, authorized task completion, false interruptions, and median/p95 time from stop signal to verified containment. Retain all audit and effect traces. |
| 9-10 h | Publish reproducible commands and observed failures, identify residual risks and solicit independent review. |

Resources: isolated local compute, evaluation engineer (Inspect familiarity), security reviewer, synthetic or legally shareable redacted event traces. No live targets or public internet needed. The acceptance criterion for each mediated sink is zero new post-revocation effects in the bounded suite; success is not a general proof of AI containment.
