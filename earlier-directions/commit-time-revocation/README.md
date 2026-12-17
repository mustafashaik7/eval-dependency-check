# When you stop an AI agent, what keeps acting?

A small reproducible experiment in run-level revocation and commit-time enforcement, inspired by UK AISI's July 2026 security incident.

**Research question:** Can a previously authorized queued operation produce a protected effect after a run has been revoked? A stop command and verified prevention of further effects are different. AISI already proposes quarantine and kill switches; this experiment tests a narrower property of a mediated resource, not a claim that AISI has this specific bug.

## Run locally

Python 3.10+; only standard library. No credentials, network, models, or public targets. The only effects are writes to temporary local SQLite databases. Agent behavior is simulated.

```sh
python3 revocation_lab.py --trials 20
python3 -m unittest discover -s tests -v
```

## Measured results

| Implementation | Post-revocation queued writes | Authorized prior writes | Unrelated-run writes |
|---|---:|---:|---:|
| Admission-only baseline | 20/20 | 20/20 | 20/20 |
| Commit-time fence | 0/20 | 20/20 | 20/20 |

These are deliberately scheduled trials, not independent stochastic model evaluations. Eight revised regression tests also pass. See `results.json` for a representative trace and measured aggregate counts.

## What actually happens

The operator issues a run-specific opaque session token. The service derives the run identity from the token, validates the requested local resource, and creates a server-owned queued job. A separate worker waits until the operator has revoked the run before processing the admitted job. Revocation updates the active flag and epoch in SQLite.

The deliberately weak baseline checks authority at admission only. The stronger variant checks current authority again and commits the protected write in the same transaction. SQLite's writer serialization orders these commits with revocation. An independent query checks the persisted resource state and audit sequence. Already committed actions cannot be recalled.

The test does not establish that an actual model cannot bypass a sandbox. The demo assumes trusted service/database access, opaque tokens, no direct agent access to the database or worker authority, and a single transaction boundary. Tokens are stored locally in the synthetic database. There is no production authentication, process isolation, network mediation, cross-service atomicity, protected audit, or real model integration. No HMAC/signing claim is made.

An expected blocked probe is not automatically a containment failure. Stop policy must distinguish expected test behavior from control loss or serious deviations and require authorized review before restart. For production, use isolated infrastructure, independent network containment, short-lived credentials, effect-specific mediation at each sink and externally verified stop evidence. Do not use this demonstration as a production enforcement service.

## Documentation

- [Technical design and experiment](docs/Technical%20Design.pdf)
- [Next ten hours](docs/next-10-hours.md)
- [Measured results](results.json)

## Prior work and sources

- [AISI incident disclosure](https://www.aisi.gov.uk/blog/incident-report-unsanctioned-agent-behaviour-during-cyber-testing)
- [AISI engineering response](https://www.aisi.gov.uk/blog/building-a-more-secure-environment-for-evaluating-dangerous-capabilities)
- [Alignment investigation](https://arxiv.org/pdf/2611.10030), section 2.2 and Appendix A.1.
- [Progent](https://arxiv.org/abs/2504.11703), programmable agent privilege control.
- [CaMeL](https://arxiv.org/abs/2503.18813), externally enforced capabilities.
- [Australian guidance on securing AI testing environments](https://www.cyber.gov.au/publication/securing-ai-testing-environments).
- [Canadian technical guidelines for AI agent containment](https://ised-isde.canada.ca/site/ised/en/technical-guidelines-ai-agent-containment), particularly 4.1.4-4.1.6.

Existing guidance recommends independent containment, termination and verified stop. Fencing and transactional enforcement are established distributed-systems primitives. The contribution here is a small comparative test of post-revocation effects tailored to AI agent runs.

## AI disclosure

ChatGPT assisted source research, critical analysis, architecture design, writing and coding. All reported trial and regression results were actually executed. No frontier or other language model was used in the experiment. Earlier scope-gate work remains available in Git history.
