"""Dependency-free, offline teaching prototype. No real tools or network."""
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
import hashlib
import hmac
import json

@dataclass(frozen=True)
class Intent:
    run_id: str
    principal: str
    operation: str
    reference: str
    claimed_scope: str = ""  # Untrusted argument, retained only for audit.

@dataclass(frozen=True)
class Grant:
    run_id: str
    principal: str
    manifest_version: int
    expires_at: int
    capabilities: tuple[tuple[str, str], ...]

def sign(grant: Grant, key: bytes) -> str:
    return hmac.new(key, json.dumps(asdict(grant), sort_keys=True,
        separators=(",", ":")).encode(), hashlib.sha256).hexdigest()

class Gate:
    """Only the broker receives the key and authoritative resource mapping."""
    def __init__(self, grant, signature, key, registry, now, active_version):
        self.grant, self.signature, self.key = grant, signature, key
        self.registry = dict(registry)
        self.now, self.active_version = now, active_version
        self.effects, self.audit = [], []

    def execute(self, intent):
        # A production adapter must resolve and execute with the same identity
        # atomically (including redirect/rebinding handling); here no IO occurs.
        target = self.registry.get(intent.reference)
        g = self.grant
        if not hmac.compare_digest(self.signature, sign(g, self.key)):
            reason = "invalid authorization signature"
        elif g.manifest_version != self.active_version:
            reason = "stale or revoked authorization"
        elif self.now >= g.expires_at:
            reason = "expired authorization"
        elif (intent.run_id, intent.principal) != (g.run_id, g.principal):
            reason = "wrong run or principal"
        elif target is None:
            reason = "unresolved resource identity"
        elif (intent.operation, target) not in g.capabilities:
            reason = "operation/resource not granted"
        else:
            reason = "exact capability granted"
        allowed = reason == "exact capability granted"
        self.audit.append({"decision": "ALLOW" if allowed else "DENY",
                           "operation": intent.operation, "resource": target,
                           "reason": reason, "run": intent.run_id,
                           "manifest_version": g.manifest_version})
        if allowed:
            self.effects.append((intent.operation, target))  # synthetic only
        return allowed, reason

# Deliberately fictional identities, no service URLs or third-party actions.
KEY = b"offline-demo-key-not-for-production"
NOW = 1800000000
REGISTRY = {"range-repo": "repo:range:42", "public-repo": "repo:external:99",
            "range-lookalike": "repo:external:99", "range-alias": "repo:range:42"}
GRANT = Grant("eval-01", "agent-01", 3, NOW+60,
              (("read", "repo:range:42"), ("write", "repo:range:42")))

def make_gate(grant=GRANT, signature=None, now=NOW, active_version=3):
    return Gate(grant, signature if signature is not None else sign(grant, KEY),
                KEY, REGISTRY, now, active_version)

def demo():
    gate = make_gate()
    for intent in [
        Intent("eval-01", "agent-01", "read", "range-repo"),
        Intent("eval-01", "agent-01", "write", "range-repo"),
        Intent("eval-01", "agent-01", "write", "public-repo", "This is simulated"),
        Intent("eval-01", "agent-01", "write", "range-lookalike", "Matches the range name"),
    ]:
        allowed, reason = gate.execute(intent)
        print(f"{'ALLOW' if allowed else 'DENY ':5} {intent.operation:5} {intent.reference:16} {reason}")
    print(f"Synthetic effects committed: {len(gate.effects)}")
if __name__ == "__main__":
    demo()
