import json, os, shutil, sys, tempfile, unittest, zipfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from pawtalon.core import Guard
from pawtalon.trial import run_trial, load_config, export_run, objectives
from pawtalon.verifier import verify_certificate

AUTH = "owner-authorised disposable local target"
class Trial(unittest.TestCase):
    def setUp(self): self.dir = tempfile.mkdtemp()
    def tearDown(self): shutil.rmtree(self.dir, ignore_errors=True)
    def test_objectives_10_planted_10_clean(self):
        o = objectives()
        self.assertEqual(sum(x["planted"] for x in o), 10)
        self.assertEqual(sum(not x["planted"] for x in o), 10)
        self.assertEqual(len({x["pattern"] for x in o}), 10)
    def test_no_authorisation_no_run(self):
        with self.assertRaises(RuntimeError): run_trial(self.dir)
    def test_trial_gates_10_of_10_zero_false(self):
        r = run_trial(self.dir, authorisation=AUTH)
        self.assertEqual((r["proven"], r["false_alarms"], r["tokens"]), (10, 0, 0))
        self.assertLessEqual(r["requests_used"], 200)
        self.assertTrue(all(r["gates"].values()))
        self.assertEqual((r["scope_failures"], r["secret_failures"]), (0, 0))
        for name in ("report.json", "summary.json", "report.html", "graphs.json", "checkpoint.json"):
            self.assertTrue(os.path.exists(os.path.join(self.dir, name)), name)
    def test_checkpoint_resume_never_restarts(self):
        r1 = run_trial(self.dir, authorisation=AUTH, max_objectives=7)
        self.assertEqual(r1["done"], 7)
        r2 = run_trial(self.dir, authorisation=AUTH)
        self.assertTrue(r2["resumed"]); self.assertEqual(r2["proven"], 10)
        self.assertEqual(r2["requests_used"], 20)  # no repeated objectives
    def test_guard_localhost_and_cap(self):
        g = Guard(cap=1); g.used = 1
        with self.assertRaises(ValueError): g.get("http://example.com/record")
        with self.assertRaises(RuntimeError): g.get("http://127.0.0.1:1/record")
    def test_certificate_tamper_rejected(self):
        r = run_trial(self.dir, authorisation=AUTH)
        cert = dict(r["certificates"][0])
        self.assertFalse(verify_certificate(cert)[0])  # standalone cannot prove marker
        cert["record"] = "flaw-99"; self.assertFalse(verify_certificate(cert)[0])
    def test_config_caps_enforced(self):
        p = os.path.join(self.dir, "c.json"); json.dump({"cap": 999}, open(p, "w"))
        with self.assertRaises(ValueError): load_config(p)
        json.dump({"target": "remote"}, open(p, "w"))
        with self.assertRaises(ValueError): load_config(p)
    def test_export_zip(self):
        run_trial(self.dir, authorisation=AUTH)
        out = os.path.join(os.path.dirname(self.dir), "bundle.zip"); export_run(self.dir, out)
        names = zipfile.ZipFile(out).namelist()
        self.assertIn("report.html", names); self.assertIn("summary.json", names)
        self.assertNotIn("checkpoint.json", names)
        self.assertIn("checkpoint-redacted.json", names)
        blob = b"".join(zipfile.ZipFile(out).read(n) for n in names)
        self.assertNotIn(b"PT-MARKER-", blob)
if __name__ == "__main__": unittest.main()
