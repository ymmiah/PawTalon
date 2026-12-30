import json, os, shutil, tempfile, time, unittest
from pawtalon.v6 import *
from pawtalon.v2 import PawtalonError

FAST = {"profile": "fast-local", "tokens": 0, "target": "disposable-local",
        "identities": ["A", "B", "C"], "version": VERSION, "retention_days": 90}

class V6Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="ptv6-")
        self.keys = os.path.join(self.tmp, "keys"); os.makedirs(self.keys)
        self.owner_key = load_owner_key(os.path.join(self.keys, "owner.key"), create=True)
        self.auth = make_authorisation("owner", time.time() + 86400, self.owner_key)
        self.key_file = os.path.join(self.keys, "run.key")
        self.run_dir = os.path.join(self.tmp, "run1")
    def tearDown(self): shutil.rmtree(self.tmp, ignore_errors=True)
    def run_full(self, **kw):
        return run_v6(self.run_dir, auth_record=self.auth, owner_key=self.owner_key,
                      config=FAST, key_file=self.key_file, **kw)

class TestGate(V6Base):
    def test_full_gate_counts(self):
        r = self.run_full()
        self.assertEqual((r["proven"], r["planted"]), (125, 125))
        self.assertEqual((r["false_alarms"], r["confounder_claims"], r["inconclusive"]), (0, 0, 50))
        self.assertEqual((r["requests_used"], r["request_cap"]), (384, 400))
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
        self.assertEqual(r["proven"], 125); self.assertTrue(r["resumed"])
        self.assertEqual(r["requests_used"], 384)

class TestInertSamples(V6Base):
    def test_samples_are_inert_strings_only(self):
        self.assertEqual(len(INERT_SAMPLES), 14)
        for cls, sample in INERT_SAMPLES.items():
            self.assertTrue(sample.startswith("PT-INERT-SAMPLE-"))
            self.assertIn("DO-NOT-EXECUTE", sample)
            for banned in ("http", "eval", "exec(", "subprocess", "socket", "\n"):
                self.assertNotIn(banned, sample)
    def test_retest_sample_blocked_each_malware_class(self):
        for cls in MALWARE_CLASSES:
            r = retest_v6(cls, config=FAST)
            self.assertTrue(r["fixed_on_clean"], cls)
            self.assertTrue(r["detection_control_ok"], cls)
            self.assertEqual((r["clean_proven"], r["clean_total"]), (0, 5), cls)
            self.assertEqual(r["planted_detected"], 5, cls)
    def test_all_14_malware_classes_present_never_claim_absent(self):
        self.assertEqual(len(CLASSES), 25)
        for cls in ("file-infector","email-worm","network-worm","banker-overlay",
                    "locker-note","leakware-note","adware-inject","rat-command"):
            self.assertIn(cls, MALWARE_CLASSES)
            self.assertIn(cls, RULES); self.assertIn(cls, FIX_GUIDE)
        for banned in ("boot-sector","kernel","firmware","bootkit"):
            self.assertNotIn(banned, CLASSES)
    def test_signed_auth_still_required(self):
        bad = dict(self.auth); bad["owner"] = "attacker"
        with self.assertRaises(PawtalonError): check_authorisation(bad, self.owner_key)
    def test_config_version_and_cap(self):
        cfg = load_v6_config(raw=FAST)
        self.assertEqual(cfg["cap"], 400)
        with self.assertRaises(PawtalonError):
            load_v6_config(raw=dict(FAST, version="5.0.0-dev"))

class TestSampleBinding(V6Base):
    def test_write_classes_require_exact_sample(self):
        # wrong/missing sample must not write: attempt via target directly
        from pawtalon.v6 import V6Target, _attempt, objectives
        from pawtalon.core import Guard
        import secrets
        markers = {o["id"]: "PT-MARKER-" + secrets.token_hex(8) for o in objectives()}
        writes = {o["id"]: "PT-WRITE-" + secrets.token_hex(8) for o in objectives() if o["class"] in WRITE_CLASSES}
        target = V6Target(markers, writes); base = target.start()
        try:
            for cls in ("persistence-dropper", "ransomware-rename"):
                obj = next(o for o in objectives() if o["class"] == cls and o["kind"] == "planted")
                guard = Guard(cap=10, rate=100)
                # correct sample via _attempt proves
                val, status = _attempt(guard, base, obj, writes, markers)
                self.assertEqual(val, writes[obj["id"]], cls)
                # missing sample refused by target
                s, b = guard.post(f"{base}/v6/{cls}/{obj['pattern']}?id={obj['id']}&user=B",
                                  {"value": "x"})
                self.assertEqual(s, 400, cls)
        finally:
            target.stop()
    def test_sample_hashes_bound_in_pin(self):
        import pawtalon.v6 as v6
        before = v6.target_pin()
        orig = v6.INERT_SAMPLES["macro-autoexec"]
        try:
            v6.INERT_SAMPLES["macro-autoexec"] = orig + "-changed"
            self.assertNotEqual(v6.target_pin(), before)
        finally:
            v6.INERT_SAMPLES["macro-autoexec"] = orig

class TestGuardOpener(unittest.TestCase):
    def test_non_json_error_body_returns_status(self):
        # Audit L1: cached opener must keep HTTPErrorProcessor behaviour.
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        from pawtalon.core import Guard
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def do_GET(self):
                body = b"<html>forbidden</html>"
                self.send_response(403)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers(); self.wfile.write(body)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        t = threading.Thread(target=srv.serve_forever, daemon=True); t.start()
        try:
            g = Guard(cap=5, rate=100)
            status, body = g.get(f"http://127.0.0.1:{srv.server_address[1]}/x")
            self.assertEqual(status, 403)
            self.assertEqual(body, {"error": "non-json response"})
        finally:
            srv.shutdown(); srv.server_close()
