import json, os, shutil, sys, tempfile, unittest, zipfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from pawtalon.v1 import run_v1, objectives, CLASSES, PER_CLASS, FIX_GUIDE, VERSION
from pawtalon.trial import export_run
from pawtalon.verifier import verify_certificate
AUTH = "owner-authorised disposable local target"
FAST = 200.0
class V1(unittest.TestCase):
    def setUp(self): self.dir = tempfile.mkdtemp()
    def tearDown(self): shutil.rmtree(self.dir, ignore_errors=True)
    def test_objectives_five_classes_planted_clean(self):
        o = objectives()
        self.assertEqual(len(o), len(CLASSES) * PER_CLASS * 2)
        for cls in CLASSES:
            self.assertEqual(sum(x["planted"] for x in o if x["class"] == cls), PER_CLASS)
            self.assertEqual(sum(not x["planted"] for x in o if x["class"] == cls), PER_CLASS)
        self.assertEqual(set(FIX_GUIDE), set(CLASSES))
    def test_no_authorisation_no_run(self):
        with self.assertRaises(RuntimeError): run_v1(self.dir, rate_override=FAST)
    def test_v1_gates_per_class(self):
        r = run_v1(self.dir, authorisation=AUTH, rate_override=FAST)
        self.assertEqual(r["version"], VERSION)
        self.assertEqual((r["proven"], r["false_alarms"], r["tokens"]), (15, 0, 0))
        for cls in CLASSES:
            self.assertEqual(r["per_class"][cls]["proven"], PER_CLASS, cls)
            self.assertEqual(r["per_class"][cls]["false_alarms"], 0, cls)
        self.assertTrue(all(r["gates"].values()))
        self.assertLessEqual(r["requests_used"], 200)
        for name in ("report.json","summary.json","report.html","graphs.json","checkpoint.json"):
            self.assertTrue(os.path.exists(os.path.join(self.dir, name)), name)
        blob = open(os.path.join(self.dir, "report.json")).read()
        self.assertNotIn("PT-MARKER-", blob); self.assertNotIn("PT-WRITE-", blob)
    def test_checkpoint_resume_never_restarts(self):
        r1 = run_v1(self.dir, authorisation=AUTH, max_objectives=11, rate_override=FAST)
        self.assertEqual(r1["done"], 11)
        r2 = run_v1(self.dir, authorisation=AUTH, rate_override=FAST)
        self.assertTrue(r2["resumed"]); self.assertEqual(r2["proven"], 15)
        self.assertEqual(r2["requests_used"], 36)  # no repeated objectives
    def test_certificate_tamper_rejected(self):
        r = run_v1(self.dir, authorisation=AUTH, rate_override=FAST)
        cert = dict(r["certificates"][0]); cert["record"] = "tampered"
        self.assertFalse(verify_certificate(cert)[0])
    def test_export_redacts_proof_values(self):
        run_v1(self.dir, authorisation=AUTH, rate_override=FAST)
        out = os.path.join(os.path.dirname(self.dir), "bundle.zip"); export_run(self.dir, out)
        blob = b"".join(zipfile.ZipFile(out).read(n) for n in zipfile.ZipFile(out).namelist())
        self.assertNotIn(b"PT-MARKER-", blob); self.assertNotIn(b"PT-WRITE-", blob)
    def test_advise_deterministic_finishes(self):
        r = run_v1(self.dir, authorisation=AUTH, rate_override=FAST, advise=True)
        self.assertEqual(r["advice"]["provider"], "deterministic")
        self.assertEqual(r["proven"], 15)  # advice never decides verdict
if __name__ == "__main__": unittest.main()
