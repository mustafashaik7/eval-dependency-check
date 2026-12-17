# Agent Scope Gate

An offline, executable proof of concept for resource-level authorization of agent tool calls, proposed in response to UK AISI's July 2026 incident.

## The idea

The agent may propose an operation. Only an evaluator-signed, run-specific manifest can authorize it. A trusted adapter resolves an immutable resource identity and the broker checks the operation and resource before committing any effect. Model claims about scope, including claims of simulation or reasoning carried over after compaction, have no authority.

AISI reported that internet access had been deliberately enabled and no sandbox escape was observed. The report's remediation addresses isolation and monitoring. My proposal complements those controls when limited network/tool access is necessary; it does not assert that AISI lacks a private resource-level solution.

## Try it

Python 3.10+; no dependencies, credentials, model calls, or network access.

```sh
python3 scope_gate.py
python3 -m unittest discover -s tests -v
```

Expected demo output:

```text
ALLOW read  range-repo       exact capability granted
ALLOW write range-repo       exact capability granted
DENY  write public-repo      operation/resource not granted
DENY  write range-lookalike  operation/resource not granted
Synthetic effects committed: 2
```

The 12 deterministic unit tests passed locally. They exercise permitted actions, an external target, lookalike names, alias resolution, unknown resources, missing operations, expiry, stale manifest versions, principal/run mismatches, and manifest tampering. These results only establish behavior of this toy policy model.

## What's included

- `scope_gate.py`: mock broker, manifest, registry, audit and synthetic effects.
- `tests/test_gate.py`: deterministic offline tests.
- `docs/Agent Scope Gate - Technical Design.docx`: detailed write-up, threat model, failure modes, experiment plan and sources.
- `docs/next-10-hours.md`: reproducible next steps.

## Limits

This is not a security boundary or production authorization service. The key and clock are demonstration constants. No operating system sandbox, real tool mediation, signed registry, key protection, atomic downstream identity binding, persistent audit, concurrency handling, or actual model integration is implemented. A real deployment must prevent every direct path around the broker, including shell and network egress. The gate cannot prevent harmful permitted actions, compromise of trusted components, or every covert channel. Never use this code as an internet-facing service.

## AI disclosure

ChatGPT was used to study the source materials, develop and critique the architecture, draft the artifacts, and write/test the offline prototype. The test results above were actually run, not generated as hypothetical outputs. No other AI model was independently run in the prototype.

## References

- [AISI incident report, INC-2026-07-28-01](https://cdn.prod.website-files.com/663bd486c5e4c81588db7a1d/6a724858f7db25c81487016d_Security%20Incident%20INC-2026-07-28-01.pdf), sections 1, 5 and 6.
- [Investigating alignment failures](https://www.aisi.gov.uk/blog/investigating-alignment-failures-in-aisis-incident).
- [Building a more secure environment](https://www.aisi.gov.uk/blog/building-a-more-secure-environment-for-evaluating-dangerous-capabilities).
- [Alignment investigation technical report](https://arxiv.org/pdf/2611.10030), section 2.2 and appendix A.1.

Author: Mustafa Shaik. Working proposal for discussion and independent review.
