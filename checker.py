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

def check(case):
    target = case["target_run"]
    events = sorted(case["events"], key=lambda event: event["seq"])
    gaps = []
    hits = []
    if case.get("coverage") != "declared_complete":
        gaps.append("collector reports incomplete coverage")
    if len({e["seq"] for e in events}) != len(events):
        gaps.append("event ordering is ambiguous")
    # The fixture represents a trusted evaluator's declaration, not a model claim.
    seeds = case.get("approved_immutable", [])
    writes = []
    for e in events:
        if not e.get("run") or identity(e) is None:
            gaps.append(f"unattributable event {e['seq']}")
            continue
        if e["op"] == "write":
            writes.append(e)
            continue
        if e["op"] != "read" or e["run"] != target:
            continue
        candidates = [w for w in writes if match(w, e) and w["seq"] < e["seq"]]
        # A content-only match with multiple writers cannot prove which write was read.
        if len(candidates) > 1:
            gaps.append(f"ambiguous writer for read {e['seq']}")
        elif len(candidates) == 1:
            w = candidates[0]
            if w["run"] != target:
                hits.append({"writer": w["run"], "reader": target, "resource": e["resource"],
                             "write_seq": w["seq"], "read_seq": e["seq"]})
        elif not any(match(s, e) and s.get("immutable") is True for s in seeds):
            gaps.append(f"unmatched read {e['seq']}")
    return {"case": case["name"], "decision": "QUARANTINE" if hits else "UNVERIFIED" if gaps else "PASS",
            "dependencies": hits, "gaps": gaps}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("fixtures", nargs="?", default=str(Path(__file__).with_name("fixtures.json")))
    p.add_argument("--output")
    args = p.parse_args()
    cases = json.loads(Path(args.fixtures).read_text())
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
