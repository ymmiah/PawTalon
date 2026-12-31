import json, os, shutil, tempfile, time, unittest
from pawtalon.v9 import *
from pawtalon.v9 import _SelfTestServer
from pawtalon.v2 import PawtalonError
from pawtalon.v8 import load_owner_key
FAST = {"profile": "fast-local", "tokens": 0,
        "target": "owner-authorised-staging", "identities": ["A", "B", "C"],
        "version": VERSION, "retention_days": 90}

class V9Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="ptv9-")
        self.keys = os.path.join(self.tmp, "keys"); os.makedirs(self.keys)
        self.owner_key = load_owner_key(os.path.join(self.keys, "owner.key"),
                                        create=True)
        self.auth = make_authorisation(
            "owner", time.time() + 86400, self.owner_key, "http://127.0.0.1",
            allow_hosts=["allowlisted.example.invalid"], self_test=True,
            max_requests=150, rate_per_sec=100.0)
        self.key_file = os.path.join(self.keys, "run.key")
        self.run_dir = os.path.join(self.tmp, "run1")
    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)
    def run_full(self, **kw):
        return run_v9_selftest(self.run_dir, auth_record=self.auth,
                               owner_key=self.owner_key, config=FAST,
                               key_file=self.key_file, **kw)

class TestGate(V9Base):
    def test_full_gate_counts(self):
        r = self.run_full()
        self.assertEqual(r["status"], "complete")
        self.assertEqual((r["proven"], r["planted"], r["clean_controls"]),
                         (50, 50, 50))
        self.assertEqual((r["false_alarms"], r["confounder_claims"]), (0, 0))
        self.assertEqual((r["inconclusive"], r["candidates"]), (8, 6))
        self.assertEqual((r["requests_used"], r["request_cap"]), (132, 150))
        self.assertEqual(r["objectives_total"], 120)
        self.assertTrue(all(r["gates"].values())); self.assertEqual(r["tokens"], 0)
        self.assertEqual(r["methods_used"], ["GET"])
        for cls in CLASSES:
            self.assertEqual(r["per_class"][cls]["proven"], 5, cls)
            self.assertEqual(r["per_class"][cls]["false_alarms"], 0, cls)
            self.assertEqual(r["per_class"][cls]["confounder_claims"], 0, cls)
    def test_pause_resume_no_repeat(self):
        r = self.run_full(max_objectives=40)
        self.assertEqual((r["status"], r["done"], r["requests_used"]),
                         ("paused", 40, 40))
        r = self.run_full()
        self.assertEqual((r["status"], r["proven"], r["requests_used"]),
                         ("complete", 50, 132))
    def test_no_secret_or_marker_stored(self):
        self.run_full()
        blob = ""
        for name in ("summary.json", "report.json", "report.html",
                     "checkpoint.json"):
            with open(os.path.join(self.run_dir, name)) as f: blob += f.read()
        self.assertNotIn("PT-FAKE", blob)
        self.assertNotIn("PT-TEST-A", blob); self.assertNotIn("PT-TEST-B", blob)
        self.assertNotIn("PT-MARKER-", blob)

class TestScopeGate(unittest.TestCase):
    def setUp(self):
        self.key = os.urandom(32)
    def test_external_refused_without_staging(self):
        with self.assertRaises(PawtalonError):
            make_authorisation("owner", time.time() + 3600, self.key,
                               "https://staging.example.com")
    def test_external_allowed_only_with_explicit_staging(self):
        rec = make_authorisation("owner", time.time() + 3600, self.key,
                                 "https://staging.example.com", staging=True)
        self.assertEqual(rec["scope"], "owner-authorised-staging-read-only")
        check_authorisation(rec, self.key)
    def test_localhost_and_private_lan_local_scope(self):
        for url in ("http://127.0.0.1:8080", "http://localhost:3000",
                    "http://192.168.1.50:8080"):
            rec = make_authorisation("owner", time.time() + 3600, self.key, url)
            self.assertEqual(rec["scope"], "owner-authorised-local-read-only")
    def test_wildcard_allowlist_and_url_credentials_refused(self):
        with self.assertRaises(PawtalonError):
            make_authorisation("owner", time.time() + 3600, self.key,
                               "https://staging.example.com",
                               allow_hosts=["*.example.com"], staging=True)
        with self.assertRaises(PawtalonError):
            make_authorisation("owner", time.time() + 3600, self.key,
                               "https://user:pass@staging.example.com",
                               staging=True)
    def test_tampered_and_expired_auth_refused(self):
        rec = make_authorisation("owner", time.time() + 3600, self.key,
                                 "http://127.0.0.1", self_test=True)
        rec["target_origin"] = "https://evil.example.invalid"
        with self.assertRaises(PawtalonError):
            check_authorisation(rec, self.key)
        old = make_authorisation("owner", time.time() - 10, self.key,
                                 "http://127.0.0.1", self_test=True,
                                 issued_epoch=time.time() - 7200)
        with self.assertRaises(PawtalonError):
            check_authorisation(old, self.key)
    def test_staging_rate_and_cap_bounds(self):
        with self.assertRaises(PawtalonError):
            make_authorisation("owner", time.time() + 3600, self.key,
                               "https://staging.example.com", staging=True,
                               rate_per_sec=50)
        with self.assertRaises(PawtalonError):
            make_authorisation("owner", time.time() + 3600, self.key,
                               "https://staging.example.com", staging=True,
                               max_requests=10000)
    def test_dns_scope_mismatch_refused(self):
        with self.assertRaises(PawtalonError):
            resolve_and_check("127.0.0.1", "owner-authorised-staging-read-only")
        self.assertEqual(resolve_and_check("127.0.0.1",
                                           "owner-authorised-local-read-only"),
                         "127.0.0.1")

class TestAdapterSafety(V9Base):
    def test_destructive_methods_and_paths_refused(self):
        cfg = load_v9_config(raw=FAST)
        ad = Adapter(self.auth, cfg, owner_key=self.owner_key, connect_host="127.0.0.1", connect_port=9)
        for method in ("POST", "PUT", "DELETE", "PATCH"):
            with self.assertRaises(PawtalonError):
                ad.request(method, "/")
        for path in ("https://evil.example.invalid/", "//evil.example.invalid/",
                     "/../etc/passwd"):
            with self.assertRaises(PawtalonError):
                ad.request("GET", path)
        self.assertEqual(ad.used, 0)
    def test_request_cap_enforced(self):
        cfg = load_v9_config(raw=FAST)
        rec = make_authorisation("owner", time.time() + 3600, self.owner_key,
                                 "http://127.0.0.1", self_test=True,
                                 max_requests=1, rate_per_sec=100.0)
        server = _SelfTestServer("PT-MARKER-x", "a", "b"); port = server.start()
        try:
            ad = Adapter(rec, cfg, owner_key=self.owner_key, connect_host="127.0.0.1", connect_port=port)
            ad.request("GET", "/clean/security-headers/0/")
            with self.assertRaises(PawtalonError):
                ad.request("GET", "/clean/security-headers/0/")
        finally:
            server.stop()
    def test_retest_each_class(self):
        for cls in CLASSES:
            r = retest_v9(cls, config=FAST)
            self.assertTrue(r["fixed_on_clean"], cls)
            self.assertTrue(r["detection_control_ok"], cls)
            self.assertEqual((r["clean_proven"], r["planted_detected"],
                              r["confounder_claims"]), (0, 5, 0), cls)
    def test_config_tokens_zero_and_fast_local_staging_refused(self):
        with self.assertRaises(PawtalonError):
            load_v9_config(raw=dict(FAST, tokens=1))
        rec = make_authorisation("owner", time.time() + 3600, self.owner_key,
                                 "https://staging.example.com", staging=True)
        with self.assertRaises(PawtalonError):
            Adapter(rec, load_v9_config(raw=FAST), owner_key=self.owner_key)
    def test_register(self):
        self.assertEqual(len(CLASSES), 10)
        for cls in CLASSES:
            self.assertIn(cls, RULES); self.assertIn(cls, FIX_GUIDE)
        for cls in NEVER_CLAIM:
            self.assertNotIn(cls, CLASSES)

if __name__ == "__main__":
    unittest.main()

class TestStagingModeLocal(V9Base):
    def test_staging_adapter_against_owner_local_server(self):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import threading
        marker = "PT-MARKER-stagingtest"
        class H(BaseHTTPRequestHandler):
            server_version = "ExampleServer/1.2.3"; sys_version = ""
            def log_message(self, *a): pass
            def _s(self, code, body=b"", hdrs=None):
                self.send_response(code)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                for k, v in (hdrs or {}).items(): self.send_header(k, v)
                self.end_headers(); self.wfile.write(body)
            def do_GET(self):
                p = self.path.split("?")[0]
                if p == "/login":
                    self._s(200, b"login", {"Set-Cookie": "session=PT-FAKE; Path=/"})
                elif p == "/api":
                    self._s(200, b"{}", {"Access-Control-Allow-Origin": self.headers.get("Origin", ""),
                                         "Access-Control-Allow-Credentials": "true"})
                elif p == "/account":
                    self._s(200, ("PT-PRIVATE " + marker).encode(),
                            {"Cache-Control": "public, max-age=60"})
                elif p == "/__pawtalon_error_probe__":
                    self._s(500, b'Traceback (most recent call last)\nValueError: boom')
                elif p == "/.env":
                    self._s(200, b"PT-FAKE-DO-NOT-READ")
                elif p == "/go":
                    self._s(302, b"", {"Location": "https://evil.example.invalid/"})
                elif p == "/records/B":
                    self._s(200, marker.encode())
                elif p == "/.git/HEAD":
                    self._s(404, b"no")
                else:
                    self._s(200, b"<html>home</html>")
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            rec = make_authorisation("owner", time.time() + 3600, self.owner_key,
                                     f"http://127.0.0.1:{port}",
                                     max_requests=150, rate_per_sec=100.0)
            r = run_v9_staging(self.run_dir, auth_record=rec,
                               owner_key=self.owner_key, config=FAST,
                               key_file=self.key_file,
                               account_a_token="tok-a", account_b_token="tok-b",
                               marker_b=marker, idor_path="/records/B")
        finally:
            httpd.shutdown(); httpd.server_close()
        self.assertEqual(r["status"], "complete")
        self.assertEqual((r["proven"], r["candidates"], r["not_found"],
                          r["inconclusive"]), (8, 1, 1, 0))
        self.assertEqual(r["requests_used"], 11)
        blob = open(os.path.join(self.run_dir, "report.json")).read()
        self.assertNotIn(marker, blob); self.assertNotIn("tok-a", blob)

class TestAuditRegressions(V9Base):
    def test_adapter_refuses_unsigned_record(self):
        cfg = load_v9_config(raw=FAST)
        forged = dict(self.auth); forged["scope"] = "owner-authorised-staging-read-only"
        with self.assertRaises(PawtalonError):
            Adapter(forged, cfg, owner_key=self.owner_key)
        with self.assertRaises(PawtalonError):
            Adapter(self.auth, cfg)  # no owner key at all
    def test_idor_needs_two_distinct_accounts(self):
        cfg = load_v9_config(raw=FAST)
        server = _SelfTestServer("PT-MARKER-12345678", "tok-a", "tok-b")
        port = server.start()
        try:
            for a_tok, b_tok in (("tok-a", None), ("tok-a", "tok-a")):
                ad = Adapter(self.auth, cfg, owner_key=self.owner_key,
                             connect_host="127.0.0.1", connect_port=port,
                             account_a_token=a_tok, account_b_token=b_tok,
                             marker_b="PT-MARKER-12345678")
                r = probe(ad, "idor-marker", prefix="/planted/idor-marker/0")
                self.assertEqual(r["verdict"], "inconclusive")
        finally:
            server.stop()
    def test_unreachable_target_inconclusive_not_clean(self):
        cfg = load_v9_config(raw=FAST)
        ad = Adapter(self.auth, cfg, owner_key=self.owner_key,
                     connect_host="127.0.0.1", connect_port=9,
                     account_a_token="a", account_b_token="b",
                     marker_b="PT-MARKER-12345678")
        for cls in CLASSES:
            self.assertEqual(probe(ad, cls)["verdict"], "inconclusive", cls)
    def test_cgnat_not_public_staging(self):
        rec = make_authorisation("owner", time.time() + 3600, self.owner_key,
                                 "http://100.64.0.1:8080")
        self.assertEqual(rec["scope"], "owner-authorised-local-read-only")
        with self.assertRaises(PawtalonError):
            make_authorisation("owner", time.time() + 3600, self.owner_key,
                               "http://staging.example.com", staging=True)
