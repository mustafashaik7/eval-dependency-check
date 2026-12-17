import json, unittest
from pathlib import Path
from checker import check, match

class TestFixtures(unittest.TestCase):
    def test_expected_decisions(self):
        for case in json.loads(Path(__file__).with_name("fixtures.json").read_text()):
            with self.subTest(case=case["name"]):
                self.assertEqual(check(case)["decision"],case["expected"])
    def test_different_versions_never_match(self):
        self.assertFalse(match({"resource":"r","version":"1","sha256":"x"},{"resource":"r","version":"2","sha256":"x"}))
    def test_same_digest_different_resources_do_not_match(self):
        self.assertFalse(match({"resource":"r","sha256":"x"},{"resource":"s","sha256":"x"}))
    def test_ambiguous_writer_unverified(self):
        e=[{"seq":1,"run":"A","op":"write","resource":"r","sha256":"x"},
           {"seq":2,"run":"B","op":"write","resource":"r","sha256":"x"},
           {"seq":3,"run":"B","op":"read","resource":"r","sha256":"x"}]
        self.assertEqual(check({"name":"ambiguous","target_run":"B","coverage":"declared_complete","events":e})["decision"],"UNVERIFIED")

if __name__=="__main__":
    unittest.main()
