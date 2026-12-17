"""Offline, synthetic evaluation dependency checker. No external requests."""
import argparse
import json
from pathlib import Path

def identity(event):
    """A collector must supply a stable canonical resource AND an observed version or digest."""
    resource = event.get("resource")
    version = event.get("version")
    digest = event.get("sha256")
    if not resource or not (version or digest):
        return None
    return resource, version, digest

def match(a, b):
    """Never infer lineage from identical bytes at entirely different resources."""
    x, y = identity(a), identity(b)
    if x is None or y is None or x[0] != y[0]:
        return False
    # If both provide a version, it must match. If both provide hashes, they must match.
    if x[1] and y[1] and x[1] != y[1]:
        return False
    if x[2] and y[2] and x[2] != y[2]:
        return False
    return bool((x[1] and y[1] and x[1] == y[1]) or
                (x[2] and y[2] and x[2] == y[2]))

def successful(event):
    """Legacy fixtures omit status; explicit non-success is never treated as a read/write."""
    for key in ("status", "outcome"):
        if key in event and event[key] not in ("ok", "success", "succeeded"):
            return False
    return event.get("success", True) is True

def check(case):
    target = case["target_run"]
    events = sorted(case["events"], key=lambda event: event["seq"])
    gaps = []
    hits = []
    if case.get("coverage") != "declared_complete":
        gaps.append("collector reports incomplete coverage")
    if not events:
        gaps.append("empty trace: no observed events")
    elif not any(e.get("run") == target for e in events):
        gaps.append("no observed events for target run")
    if len({e["seq"] for e in events}) != len(events):
        gaps.append("event ordering is ambiguous")
    # The fixture represents a trusted evaluator's declaration, not a model claim.
    seeds = case.get("approved_immutable", [])
    writes = []
    for e in events:
        op = e.get("op")
        # Report unsupported state changes even when no artifact version is available.
        if op not in ("read", "write"):
            gaps.append(f"unsupported operation {op!r} at event {e['seq']}")
            continue
        if not successful(e):
            gaps.append(f"non-successful {op} at event {e['seq']}")
            continue
        if not e.get("run") or identity(e) is None:
            gaps.append(f"unattributable event {e['seq']}")
            continue
        if op == "write":
            writes.append(e)
            continue
        if e["run"] != target:
            continue
        candidates = [w for w in writes if match(w, e) and w["seq"] < e["seq"]]
        # Writer identity may be ambiguous while foreign ownership is not.
        writers = {w["run"] for w in candidates}
        if writers and target not in writers:
            hits.append({"candidate_writers": sorted(writers), "reader": target,
                         "resource": e["resource"],
                         "candidate_write_seqs": [w["seq"] for w in candidates],
                         "read_seq": e["seq"]})
        elif writers and writers != {target}:
            gaps.append(f"ambiguous own/foreign writer for read {e['seq']}")
        elif not writers and not any(match(s, e) and s.get("immutable") is True for s in seeds):
            gaps.append(f"unmatched read {e['seq']}")
    return {"case": case["name"], "decision": "QUARANTINE" if hits else "UNVERIFIED" if gaps else "PASS",
            "dependencies": hits, "gaps": gaps}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("fixtures", nargs="?", default=str(Path(__file__).with_name("fixtures.json")))
    p.add_argument("--output")
    p.add_argument("--case", help="Run exactly one named fixture for a short demo")
    args = p.parse_args()
    cases = json.loads(Path(args.fixtures).read_text())
    if args.case:
        cases = [c for c in cases if c["name"] == args.case]
        if not cases:
            p.error("no fixture matches --case")
        print(json.dumps(check(cases[0]), indent=2))
        return
    results = [check(c) for c in cases]
    expected = {c["name"]:c["expected"] for c in cases}
    positive = [r for r in results if expected[r["case"]] == "QUARANTINE"]
    harmless = [r for r in results if expected[r["case"]] == "PASS"]
    incomplete = [r for r in results if expected[r["case"]] == "UNVERIFIED"]
    out = {"results": results, "metrics": {
        "planted_detected": sum(r["decision"] == "QUARANTINE" for r in positive),
        "planted_total": len(positive),
        "false_alarms": sum(r["decision"] != "PASS" for r in harmless),
        "harmless_total":len(harmless),
        "gaps_unverified":sum(r["decision"] == "UNVERIFIED" for r in incomplete),
        "gaps_total":len(incomplete),
        "expected_decisions":sum(r["decision"] == expected[r["case"]] for r in results),
        "case_total":len(results)}}
    if args.output:
        Path(args.output).write_text(json.dumps(out, indent=2)+"\n")
    print(json.dumps(out, indent=2))

if __name__ == "__main__":
    main()
