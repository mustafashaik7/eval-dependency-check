import tempfile
import unittest
from pathlib import Path
from revocation_lab import Lab, trial

class RevocationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/"db.sqlite"
    def test_baseline_queued_write_persists_after_revoke(self):
        self.assertEqual(trial("admission",self.path)["post_revoke_writes"],1)
    def test_commit_fence_denies_queued_write(self):
        r=trial("commit",self.path)
        self.assertEqual(r["post_revoke_writes"],0)
        self.assertTrue(r["pre_revoke_write"] and r["other_run_write"])
    def test_unknown_token_and_target_audited(self):
        lab=Lab(self.path,"commit")
        self.assertIsNone(lab.submit("fake","range:A","bad"))
        self.assertEqual(lab.trace()[-1][2],"range:A")
    def test_cross_resource_denial(self):
        lab=Lab(self.path,"commit")
        token=lab.start("A","range:A")
        self.assertIsNone(lab.submit(token,"range:B","bad"))
        self.assertEqual(lab.effects(),[])
    def test_new_job_denied_after_revoke(self):
        lab=Lab(self.path,"commit")
        token=lab.start("A","range:A")
        lab.revoke("A")
        self.assertIsNone(lab.submit(token,"range:A","bad"))
    def test_duplicate_worker_rejected(self):
        lab=Lab(self.path,"commit")
        token=lab.start("A","range:A")
        job=lab.submit(token,"range:A","once")
        self.assertTrue(lab.execute(job))
        self.assertFalse(lab.execute(job))
        self.assertEqual(len(lab.effects()),1)
    def test_worker_reopens_persistent_db_after_revocation(self):
        lab=Lab(self.path,"commit")
        token=lab.start("A","range:A")
        job=lab.submit(token,"range:A","stale")
        lab.revoke("A")
        self.assertFalse(lab.execute(job))
        self.assertEqual(lab.effects(),[])
    def test_unknown_job_rejected(self):
        lab=Lab(self.path,"commit")
        self.assertFalse(lab.execute("forged"))
        self.assertEqual(lab.effects(),[])

if __name__=="__main__":
    unittest.main()
