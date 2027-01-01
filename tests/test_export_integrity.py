import json, os, shutil, sys, tempfile, unittest, zipfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from pawtalon.core import Guard
from pawtalon.trial import run_trial, export_run

class ExportIntegrity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = tempfile.mkdtemp()
        cls.src = os.path.join(cls.base, "run")
        r = run_trial(cls.src, authorisation="owner-approved local disposable")
        assert r["proven"] == 10 and r["false_alarms"] == 0, r
    @classmethod
    def tearDownClass(cls): shutil.rmtree(cls.base, ignore_errors=True)
    def copy(self):
        d = tempfile.mkdtemp(dir=self.base)
        dst = os.path.join(d, "run"); shutil.copytree(self.src, dst); return dst
    def test_clean_export_deterministic(self):
        a, b = self.copy(), self.copy()
        oa, ob = a + "-a.zip", b + "-b.zip"
        export_run(a, oa); export_run(b, ob)
        self.assertEqual(open(oa, "rb").read(), open(ob, "rb").read())
        with zipfile.ZipFile(oa) as z:
            self.assertEqual(z.namelist(), sorted(z.namelist()))
            rep = json.loads(z.read("report.json"))
        self.assertEqual((rep["proven"], rep["false_alarms"]), (10, 0))
        self.assertIn("fix_guide", rep)
    def test_tampered_checkpoint_refused(self):
        d = self.copy(); p = os.path.join(d, "checkpoint.json")
        s = json.load(open(p)); s["requests"] = 1; json.dump(s, open(p, "w"))
        with self.assertRaises(ValueError): export_run(d, os.path.join(d, "x.zip"))
    def test_corrupt_chain_refused(self):
        d = self.copy(); p = os.path.join(d, "checkpoint.json")
        s = json.load(open(p)); s["evidence"][0]["status"] = 403
        json.dump(s, open(p, "w"))
        with self.assertRaises(ValueError): export_run(d, os.path.join(d, "x.zip"))
    def test_symlink_checkpoint_refused(self):
        d = self.copy(); p = os.path.join(d, "checkpoint.json")
        os.rename(p, p + ".real"); os.symlink(p + ".real", p)
        with self.assertRaises(ValueError): export_run(d, os.path.join(d, "x.zip"))
    def test_hardlink_key_refused(self):
        d = self.copy()
        os.link(os.path.join(d, ".checkpoint-key"), os.path.join(d, "key-copy"))
        with self.assertRaises(ValueError): export_run(d, os.path.join(d, "x.zip"))
    def test_missing_key_refused(self):
        d = self.copy(); os.remove(os.path.join(d, ".checkpoint-key"))
        with self.assertRaises(ValueError): export_run(d, os.path.join(d, "x.zip"))
    def test_paused_run_refused(self):
        d = os.path.join(self.base, "paused")
        run_trial(d, max_objectives=3, authorisation="owner-approved local disposable")
        with self.assertRaises(ValueError): export_run(d, os.path.join(d, "x.zip"))
    def test_guard_rejects_nonfinite_and_empty_userinfo(self):
        for bad in (float("nan"), float("inf"), -1, 0):
            with self.assertRaises(ValueError): Guard(deadline_s=bad)
        g = Guard()
        with self.assertRaises(ValueError): g.get("http://@127.0.0.1:9/record")
        self.assertEqual(g.used, 0)

if __name__ == "__main__": unittest.main()

class MediumRegressions(unittest.TestCase):
    def test_guard_cap_validated(self):
        for bad in (float("nan"), float("inf"), "100", True, 2.5, 0, -1, 2101):
            with self.assertRaises(ValueError): Guard(cap=bad)
    def test_guard_cap_ceiling_is_per_version_opt_in(self):
        # Default ceiling stays at the legacy 2100: V10's 2500 must not
        # leak into the shared Guard for older versions.
        with self.assertRaises(ValueError): Guard(cap=2500)
        # V10 opts in explicitly; its ceiling is still enforced.
        g = Guard(cap=2500, max_cap=2500); self.assertEqual(g.cap, 2500)
        with self.assertRaises(ValueError): Guard(cap=2501, max_cap=2500)
        for bad_max in ("2500", True, 2.5, 0, -1):
            with self.assertRaises(ValueError): Guard(cap=10, max_cap=bad_max)
    def test_unsafe_destination_and_stale_bundle(self):
        base = tempfile.mkdtemp(); run = os.path.join(base, "run")
        run_trial(run, authorisation="owner-approved local disposable")
        with self.assertRaises(ValueError):
            export_run(run, os.path.join(run, "checkpoint.json"))
        stale = os.path.join(base, "stale.zip"); open(stale, "wb").write(b"old")
        p = os.path.join(run, "checkpoint.json")
        s = json.load(open(p)); s["requests"] = 1; json.dump(s, open(p, "w"))
        with self.assertRaises(ValueError): export_run(run, stale)
        self.assertFalse(os.path.exists(stale))
        shutil.rmtree(base, ignore_errors=True)
