import json, os, shutil, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from pawtalon.core import run_spike, Guard
from pawtalon.verifier import verify_certificate

AUTH = "owner-authorised disposable local target"
class Spike(unittest.TestCase):
    def setUp(self): self.dir = tempfile.mkdtemp()
    def tearDown(self): shutil.rmtree(self.dir, ignore_errors=True)
    def test_no_authorisation_no_run(self):
        with self.assertRaises(RuntimeError): run_spike(self.dir)
    def test_flawed_proves_4_of_4(self):
        r = run_spike(self.dir, flawed=True, authorisation=AUTH)
        self.assertEqual((r["proven"], r["planted"], r["tokens"]), (4, 4, 0))
        self.assertLessEqual(r["requests_used"], 100)
    def test_clean_zero_false_alarms(self):
        r = run_spike(self.dir, flawed=False, authorisation=AUTH)
        self.assertEqual(r["proven"], 0)
    def test_checkpoint_resume_never_restarts(self):
        r1 = run_spike(self.dir, flawed=True, max_objectives=2, authorisation=AUTH)
        self.assertEqual(r1["done"], 2)
        r2 = run_spike(self.dir, flawed=True, authorisation=AUTH)
        self.assertTrue(r2["resumed"]); self.assertEqual(r2["proven"], 4)
        self.assertEqual(r2["requests_used"], 4)  # no repeated objectives
    def test_guard_rejects_non_localhost_and_cap(self):
        g = Guard(cap=1); g.used = 1
        with self.assertRaises(ValueError): g.get("http://example.com/record")
        with self.assertRaises(RuntimeError): g.get("http://127.0.0.1:1/record")
    def test_certificate_verifier_rejects_tamper(self):
        r = run_spike(self.dir, flawed=True, authorisation=AUTH)
        cert = dict(r["certificates"][0])
        self.assertFalse(verify_certificate(cert)[0])  # no self-asserted proof; calibration required
        cert["marker_observed"] = "fake"; self.assertFalse(verify_certificate(cert)[0])
if __name__ == "__main__": unittest.main()
