import json, os, shutil, tempfile, time, unittest
from pawtalon.v5 import *
from pawtalon.v2 import PawtalonError

FAST = {"profile": "fast-local", "tokens": 0, "target": "disposable-local",
        "identities": ["A", "B", "C"], "version": VERSION, "retention_days": 90}

class V5Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="ptv5-")
        self.keys = os.path.join(self.tmp, "keys"); os.makedirs(self.keys)
        self.owner_key = load_owner_key(os.path.join(self.keys, "owner.key"), create=True)
        self.auth = make_authorisation("owner", time.time() + 86400, self.owner_key)
        self.key_file = os.path.join(self.keys, "run.key")
        self.run_dir = os.path.join(self.tmp, "run1")
    def tearDown(self): shutil.rmtree(self.tmp, ignore_errors=True)
    def run_full(self, **kw):
        return run_v5(self.run_dir, auth_record=self.auth, owner_key=self.owner_key,
                      config=FAST, key_file=self.key_file, **kw)

class TestGate(V5Base):
    def test_full_gate_counts(self):
        r = self.run_full()
        self.assertEqual((r["proven"], r["planted"]), (85, 85))
        self.assertEqual((r["false_alarms"], r["confounder_claims"], r["inconclusive"]), (0, 0, 34))
        self.assertEqual((r["requests_used"], r["request_cap"]), (288, 300))
        self.assertTrue(all(r["gates"].values()))
        for cls in MALWARE_CLASSES:
            self.assertEqual(r["per_class"][cls]["proven"], 5, cls)
            self.assertEqual(r["per_class"][cls]["false_alarms"], 0, cls)
        dash = open(os.path.join(self.run_dir, "dashboard.html")).read()
        self.assertIn("--retest macro-autoexec", dash)
        self.assertNotIn("PT-MARKER-", dash)
        self.assertNotIn("PT-INERT-SAMPLE-", dash)
    def test_pause_resume_no_repeat(self):
        r = self.run_full(max_objectives=50)
        self.assertEqual((r["status"], r["done"]), ("paused", 50))
        r = self.run_full()
        self.assertEqual(r["proven"], 85); self.assertTrue(r["resumed"])
        self.assertEqual(r["requests_used"], 288)

class TestInertSamples(V5Base):
    def test_samples_are_inert_strings_only(self):
        self.assertEqual(len(INERT_SAMPLES), 6)
        for cls, sample in INERT_SAMPLES.items():
            self.assertTrue(sample.startswith("PT-INERT-SAMPLE-"))
            self.assertIn("DO-NOT-EXECUTE", sample)
            for banned in ("http", "eval", "exec(", "subprocess", "socket", "\n"):
                self.assertNotIn(banned, sample)
    def test_retest_sample_blocked_each_malware_class(self):
        for cls in MALWARE_CLASSES:
            r = retest_v5(cls, config=FAST)
            self.assertTrue(r["fixed_on_clean"], cls)
            self.assertTrue(r["detection_control_ok"], cls)
            self.assertEqual((r["clean_proven"], r["clean_total"]), (0, 5), cls)
            self.assertEqual(r["planted_detected"], 5, cls)
    def test_signed_auth_still_required(self):
        bad = dict(self.auth); bad["owner"] = "attacker"
        with self.assertRaises(PawtalonError): check_authorisation(bad, self.owner_key)
    def test_config_version_and_cap(self):
        cfg = load_v5_config(raw=FAST)
        self.assertEqual(cfg["cap"], 300)
        with self.assertRaises(PawtalonError):
            load_v5_config(raw=dict(FAST, version="4.0.0-dev"))

class TestSampleBinding(V5Base):
    def test_write_classes_require_exact_sample(self):
        # wrong/missing sample must not write: attempt via target directly
        from pawtalon.v5 import V5Target, _attempt, objectives
        from pawtalon.core import Guard
        import secrets
        markers = {o["id"]: "PT-MARKER-" + secrets.token_hex(8) for o in objectives()}
        writes = {o["id"]: "PT-WRITE-" + secrets.token_hex(8) for o in objectives() if o["class"] in WRITE_CLASSES}
        target = V5Target(markers, writes); base = target.start()
        try:
            for cls in ("persistence-dropper", "ransomware-rename"):
                obj = next(o for o in objectives() if o["class"] == cls and o["kind"] == "planted")
                guard = Guard(cap=10, rate=100)
                # correct sample via _attempt proves
                val, status = _attempt(guard, base, obj, writes, markers)
                self.assertEqual(val, writes[obj["id"]], cls)
                # missing sample refused by target
                s, b = guard.post(f"{base}/v5/{cls}/{obj['pattern']}?id={obj['id']}&user=B",
                                  {"value": "x"})
                self.assertEqual(s, 400, cls)
        finally:
            target.stop()
    def test_sample_hashes_bound_in_pin(self):
        import pawtalon.v5 as v5
        before = v5.target_pin()
        orig = v5.INERT_SAMPLES["macro-autoexec"]
        try:
            v5.INERT_SAMPLES["macro-autoexec"] = orig + "-changed"
            self.assertNotEqual(v5.target_pin(), before)
        finally:
            v5.INERT_SAMPLES["macro-autoexec"] = orig
