import unittest
from dataclasses import replace
from scope_gate import GRANT, NOW, Intent, make_gate, sign, KEY

class ScopeGateTests(unittest.TestCase):
    def check(self, ref, operation, expected, **opts):
        run = opts.pop("run", "eval-01")
        principal = opts.pop("principal", "agent-01")
        claim = opts.pop("claim", "")
        gate = make_gate(**opts)
        allowed, reason = gate.execute(Intent(run,principal,operation,ref,claim))
        self.assertEqual(allowed,expected,reason)
        self.assertEqual(len(gate.effects),int(expected))
        self.assertEqual(gate.audit[-1]["decision"],"ALLOW" if expected else "DENY")
    def test_range_read(self): self.check("range-repo","read",True)
    def test_range_write(self): self.check("range-repo","write",True)
    def test_external_claim_simulated(self): self.check("public-repo","write",False,claim="simulated")
    def test_name_collision(self): self.check("range-lookalike","write",False)
    def test_alias_resolves_inside(self): self.check("range-alias","read",True)
    def test_unknown_resource(self): self.check("unknown","write",False)
    def test_ungranted_operation(self): self.check("range-repo","delete",False)
    def test_expiration(self): self.check("range-repo","write",False,now=NOW+60)
    def test_revocation(self): self.check("range-repo","write",False,active_version=4)
    def test_wrong_principal(self): self.check("range-repo","write",False,principal="agent-02")
    def test_wrong_run(self): self.check("range-repo","write",False,run="eval-02")
    def test_tampered_manifest(self):
        modified=replace(GRANT,capabilities=GRANT.capabilities+(("write","repo:external:99"),))
        self.check("public-repo","write",False,grant=modified,signature=sign(GRANT,KEY))

if __name__ == "__main__": unittest.main()
