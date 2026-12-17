import json, unittest
from pathlib import Path
from checker import check, match

FIXTURES = {c["name"]: c for c in json.loads(Path(__file__).with_name("fixtures.json").read_text())}

class TestFixtures(unittest.TestCase):
    def test_expected_decisions(self):
        for case in FIXTURES.values():
            with self.subTest(case=case["name"]):
                self.assertEqual(check(case)["decision"], case["expected"])

    def test_different_versions_never_match(self):
        self.assertFalse(match({"resource":"r","version":"1","sha256":"x"},{"resource":"r","version":"2","sha256":"x"}))

    def test_same_digest_different_resources_do_not_match(self):
        self.assertFalse(match({"resource":"r","sha256":"x"},{"resource":"s","sha256":"x"}))

    def test_mixed_own_and_foreign_writer_unverified(self):
        self.assertEqual(check(FIXTURES["Mixed own and foreign candidate writers"])["decision"],"UNVERIFIED")

    def test_two_foreign_writers_quarantine_without_invented_attribution(self):
        result = check(FIXTURES["Two foreign candidate writers"])
        self.assertEqual(result["decision"], "QUARANTINE")
        self.assertEqual(result["dependencies"][0]["candidate_writers"], ["A","C"])
        self.assertEqual(result["dependencies"][0]["candidate_write_seqs"], [1,2])

    def test_delete_and_failed_read_never_pass(self):
        result = check(FIXTURES["Foreign deletion then failed read"])
        self.assertEqual(result["decision"], "UNVERIFIED")
        self.assertTrue(any("delete" in gap for gap in result["gaps"]))
        self.assertTrue(any("non-successful read" in gap for gap in result["gaps"]))

    def test_append_cannot_hide_behind_approved_seed(self):
        result = check(FIXTURES["Append to approved seed"])
        self.assertEqual(result["decision"], "UNVERIFIED")
        self.assertTrue(any("append" in gap for gap in result["gaps"]))

    def test_failed_write_never_establishes_dependency(self):
        result = check(FIXTURES["Failed write cannot establish provenance"])
        self.assertEqual(result["decision"], "UNVERIFIED")
        self.assertFalse(result["dependencies"])

    def test_empty_or_targetless_trace_never_passes(self):
        empty = FIXTURES["Empty trace declared complete"]
        for case in (empty, {**empty, "events": [
                {"seq":1,"run":"A","op":"write","resource":"r","version":"1","status":"success"}
        ]}):
            with self.subTest(events=case["events"]):
                result = check(case)
                self.assertEqual(result["decision"], "UNVERIFIED")
                self.assertTrue(result["gaps"])
                self.assertFalse(result["dependencies"])

if __name__=="__main__":
    unittest.main()
