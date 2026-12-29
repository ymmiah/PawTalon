import copy, json, os, random, shutil, tempfile, time, unittest, zipfile
from pawtalon.v4 import *
from pawtalon.v4 import _anchor_write, _anchor_load
from pawtalon.v2 import PawtalonError
from pawtalon.core import h

FAST = {"profile": "fast-local", "tokens": 0, "target": "disposable-local",
        "identities": ["A", "B", "C"], "version": VERSION, "retention_days": 90}

class V4Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="ptv4-")
        self.keys = os.path.join(self.tmp, "keys"); os.makedirs(self.keys)
        self.owner_key = load_owner_key(os.path.join(self.keys, "owner.key"), create=True)
        self.auth = make_authorisation("owner", time.time() + 86400, self.owner_key)
        self.key_file = os.path.join(self.keys, "run.key")
        self.run_dir = os.path.join(self.tmp, "run1")
        json.dump(self.auth, open(os.path.join(self.tmp, "auth.json"), "w"))
    def tearDown(self): shutil.rmtree(self.tmp, ignore_errors=True)
    def run_full(self, run_dir=None, key_file=None, **kw):
        return run_v4(run_dir or self.run_dir, auth_record=self.auth,
                      owner_key=self.owner_key, config=FAST,
                      key_file=key_file or self.key_file, **kw)

class TestGate(V4Base):
    def test_full_gate_counts(self):
        r = self.run_full()
        self.assertEqual((r["proven"], r["planted"]), (55, 55))
        self.assertEqual((r["false_alarms"], r["confounder_claims"], r["inconclusive"]), (0, 0, 22))
        self.assertEqual(r["requests_used"], 192); self.assertTrue(all(r["gates"].values()))
        for cls in ("csrf", "open-redirect", "rate-limit"):
            self.assertEqual(r["per_class"][cls]["proven"], 5)
        dash = open(os.path.join(self.run_dir, "dashboard.html")).read()
        self.assertIn("font-size:22px", dash); self.assertIn("--retest csrf", dash)
        self.assertNotIn("PT-MARKER-", dash)
    def test_pause_resume_no_repeat(self):
        r = self.run_full(max_objectives=30)
        self.assertEqual((r["status"], r["done"]), ("paused", 30))
        r = self.run_full()
        self.assertEqual(r["proven"], 55); self.assertTrue(r["resumed"])
        self.assertEqual(r["requests_used"], 192)

class TestSignedAuth(V4Base):
    def test_tampered_auth_refused(self):
        bad = dict(self.auth); bad["owner"] = "attacker"
        with self.assertRaises(PawtalonError): check_authorisation(bad, self.owner_key)
    def test_wrong_owner_key_refused(self):
        other = load_owner_key(os.path.join(self.keys, "other.key"), create=True)
        with self.assertRaises(PawtalonError): check_authorisation(self.auth, other)
    def test_unsigned_refused(self):
        bad = {k: v for k, v in self.auth.items() if k != "signature"}
        with self.assertRaises(PawtalonError): check_authorisation(bad, self.owner_key)
    def test_expired_and_future_refused(self):
        exp = make_authorisation("o", time.time() - 1, self.owner_key)
        with self.assertRaises(PawtalonError): check_authorisation(exp, self.owner_key)
        fut = make_authorisation("o", time.time() + 99999, self.owner_key,
                                 issued_epoch=time.time() + 9999)
        with self.assertRaises(PawtalonError): check_authorisation(fut, self.owner_key)
    def test_auth_change_mid_run_refused(self):
        self.run_full(max_objectives=5)
        other = make_authorisation("owner", time.time() + 86400, self.owner_key)
        with self.assertRaises(PawtalonError):
            run_v4(self.run_dir, auth_record=other, owner_key=self.owner_key,
                   config=FAST, key_file=self.key_file)

class TestLockAnchor(V4Base):
    def test_concurrency_lock_refuses_second(self):
        with RunLock(self.run_dir):
            with self.assertRaises(PawtalonError): self.run_full()
        self.assertFalse(os.path.exists(os.path.realpath(self.run_dir) + ".lock"))
    def test_passphrase_needs_external_anchor(self):
        with self.assertRaises(PawtalonError):
            run_v4(self.run_dir, auth_record=self.auth, owner_key=self.owner_key,
                   config=FAST, passphrase="correct horse battery")
    def test_passphrase_with_external_anchor_and_rollback_refused(self):
        anchor = os.path.join(self.keys, "anchor.json")
        r = run_v4(self.run_dir, auth_record=self.auth, owner_key=self.owner_key,
                   config=FAST, passphrase="correct horse battery",
                   anchor_file=anchor, max_objectives=10)
        self.assertEqual(r["done"], 10)
        snap = open(os.path.join(self.run_dir, "checkpoint.json"), "rb").read()
        run_v4(self.run_dir, auth_record=self.auth, owner_key=self.owner_key,
               config=FAST, passphrase="correct horse battery",
               anchor_file=anchor, max_objectives=20)
        open(os.path.join(self.run_dir, "checkpoint.json"), "wb").write(snap)
        with self.assertRaises(PawtalonError):
            run_v4(self.run_dir, auth_record=self.auth, owner_key=self.owner_key,
                   config=FAST, passphrase="correct horse battery", anchor_file=anchor)
    def test_anchor_inside_run_refused(self):
        with self.assertRaises(PawtalonError):
            self.run_full(anchor_file=os.path.join(self.run_dir, "a.json"))

class TestExport(V4Base):
    def test_signed_export_verify_and_tamper(self):
        self.run_full()
        out = os.path.join(self.tmp, "bundle.zip")
        r = export_v4(self.run_dir, out, key_file=self.key_file, config=FAST,
                      approve_redaction=True, auth_record=self.auth,
                      owner_key=self.owner_key,
                      owner_key_file=os.path.join(self.keys, "owner.key"),
                      auth_path=os.path.join(self.tmp, "auth.json"))
        self.assertTrue(r["signed"])
        v = verify_export_v4(out, self.owner_key)
        self.assertTrue(v["verified"]); self.assertEqual(v["proven"], 55)
        # tamper a file inside, keep manifest
        bad = os.path.join(self.tmp, "bad.zip")
        with zipfile.ZipFile(out) as zin, zipfile.ZipFile(bad, "w") as zout:
            for n in zin.namelist():
                data = zin.read(n)
                if n == "summary.json": data = data.replace(b'"proven": 55', b'"proven": 54')
                zout.writestr(n, data)
        with self.assertRaises(PawtalonError): verify_export_v4(bad, self.owner_key)
        with self.assertRaises(PawtalonError): verify_export_v4(out, b"x" * 32)
        with self.assertRaises(PawtalonError): verify_export_v4(out, "str-key")
    def test_export_needs_approval_and_auth(self):
        self.run_full()
        with self.assertRaises(PawtalonError):
            export_v4(self.run_dir, os.path.join(self.tmp, "b.zip"),
                      key_file=self.key_file, config=FAST, auth_record=self.auth,
                      owner_key=self.owner_key,
                      owner_key_file=os.path.join(self.keys, "owner.key"),
                      auth_path=os.path.join(self.tmp, "auth.json"))

class TestRetention(V4Base):
    def _token(self):
        return h({"pin": target_pin(),
                  "run": os.path.basename(os.path.realpath(self.run_dir))})[:12]
    def test_early_delete_refused_then_override(self):
        self.run_full(max_objectives=3)
        with self.assertRaises(PawtalonError):
            delete_evidence_v4(self.run_dir, confirm=self._token(),
                               key_file=self.key_file, config=FAST,
                               auth_record=self.auth, owner_key=self.owner_key,
                               owner_key_file=os.path.join(self.keys, "owner.key"),
                               auth_path=os.path.join(self.tmp, "auth.json"))
        self.assertTrue(os.path.exists(os.path.join(self.run_dir, "checkpoint.json")))
        r = delete_evidence_v4(self.run_dir, confirm=self._token(),
                               key_file=self.key_file, config=FAST, early_override=True,
                               auth_record=self.auth, owner_key=self.owner_key,
                               owner_key_file=os.path.join(self.keys, "owner.key"),
                               auth_path=os.path.join(self.tmp, "auth.json"))
        self.assertTrue(r["early_override"]); self.assertFalse(r["retention_due"])
    def test_due_delete_allowed(self):
        self.run_full(max_objectives=3)
        r = delete_evidence_v4(self.run_dir, confirm=self._token(),
                               key_file=self.key_file, config=FAST,
                               auth_record=self.auth, owner_key=self.owner_key,
                               owner_key_file=os.path.join(self.keys, "owner.key"),
                               auth_path=os.path.join(self.tmp, "auth.json"),
                               now=time.time() + 91 * 86400)
        self.assertTrue(r["retention_due"]); self.assertFalse(r["early_override"])

class TestFuzz(V4Base):
    def test_corrupt_checkpoint_fuzz_never_crashes_unclean(self):
        self.run_full(max_objectives=8)
        path = os.path.join(self.run_dir, "checkpoint.json")
        original = open(path, "rb").read(); state = json.loads(original)
        rng = random.Random(20261229); refused = 0
        for i in range(60):
            mutated = copy.deepcopy(state)
            mode = i % 4
            if mode == 0:
                k = rng.choice(list(mutated))
                choices = [v for v in [None, 0, "x", [], {}, True, -1, 1e308]
                           if v != mutated[k]]
                mutated[k] = rng.choice(choices)
            elif mode == 1:
                mutated["evidence"] = mutated["evidence"][:rng.randrange(8)]
            elif mode == 2:
                mutated["done"] = mutated["done"] + ["bogus-objective"]
            else:
                mutated["certs"] = [{"record": "x"}]
            open(path, "w").write(json.dumps(mutated))
            try:
                self.run_full()
            except PawtalonError:
                refused += 1
            except Exception as e:
                self.fail(f"unclean crash {type(e).__name__}: {e}")
            else:
                self.fail("mutated checkpoint was accepted")
        self.assertEqual(refused, 60)
        # raw byte corruption
        for junk in (b"", b"{", b"[]", b"\x00\xff", original[:50]):
            open(path, "wb").write(junk)
            with self.assertRaises(PawtalonError): self.run_full()
        open(path, "wb").write(original)

class TestRetestAndPerf(V4Base):
    def test_retest_each_new_class(self):
        for cls in ("csrf", "open-redirect", "rate-limit"):
            r = retest_v4(cls, config=FAST)
            self.assertTrue(r["fixed_on_clean"], r)
            self.assertTrue(r["detection_control_ok"], r)
            self.assertEqual(r["clean_proven"], 0)
    def test_retest_unknown_class(self):
        with self.assertRaises(PawtalonError): retest_v4("nope", config=FAST)
    def test_large_evidence_dashboard_fast(self):
        report = {"proven": 5000, "planted": 5000, "false_alarms": 0,
                  "confounder_claims": 0, "inconclusive": 0,
                  "requests_used": 192, "request_cap": 200,
                  "per_class": {c: {"proven": 5, "planted": 5, "false_alarms": 0,
                                    "confounder_claims": 0, "inconclusive": 2}
                                for c in CLASSES},
                  "certificates": [{"class": "csrf", "record": f"r-{i}",
                                    "cert_hash": "a" * 64} for i in range(5000)]}
        t0 = time.time(); page = build_dashboard(report); dt = time.time() - t0
        self.assertLess(dt, 2.0); self.assertIn("r-4999", page)
    def test_config_rejects_lookalike_and_bad_version(self):
        for bad in (dict(FAST, target="disposable-local.evil.example"),
                    dict(FAST, version="3.0.0-dev"), dict(FAST, tokens=5)):
            with self.assertRaises(PawtalonError): load_v4_config(raw=bad)

if __name__ == "__main__":
    unittest.main()


class TestAuditRegressions(V4Base):
    def _token(self):
        return h({"pin": target_pin(),
                  "run": os.path.basename(os.path.realpath(self.run_dir))})[:12]
    def test_retention_cannot_be_shortened_at_delete(self):
        self.run_full(max_objectives=3)
        short = dict(FAST, retention_days=1)
        with self.assertRaises(PawtalonError):
            delete_evidence_v4(self.run_dir, confirm=self._token(),
                               key_file=self.key_file, config=short,
                               auth_record=self.auth, owner_key=self.owner_key,
                               now=time.time() + 2 * 86400)
    def test_delete_without_signed_auth_refused(self):
        self.run_full(max_objectives=3)
        with self.assertRaises(PawtalonError):
            delete_evidence_v4(self.run_dir, confirm=self._token(),
                               key_file=self.key_file, config=FAST, early_override=True)
    def test_owner_key_inside_run_or_same_as_run_key_refused(self):
        inside = os.path.join(self.run_dir, "owner.key")
        os.makedirs(self.run_dir, exist_ok=True)
        load_owner_key(inside, create=True)
        with self.assertRaises(PawtalonError):
            run_v4(self.run_dir, auth_record=self.auth, owner_key=self.owner_key,
                   config=FAST, key_file=self.key_file, owner_key_file=inside)
        with self.assertRaises(PawtalonError):
            run_v4(self.run_dir, auth_record=self.auth, owner_key=self.owner_key,
                   config=FAST, key_file=self.key_file,
                   owner_key_file=self.key_file)
    def test_checkpoint_deletion_restart_refused(self):
        self.run_full(max_objectives=5)
        os.remove(os.path.join(self.run_dir, "checkpoint.json"))
        with self.assertRaises(PawtalonError): self.run_full()
    def test_export_cannot_overwrite_key(self):
        self.run_full()
        with self.assertRaises(PawtalonError):
            export_v4(self.run_dir, self.key_file, key_file=self.key_file,
                      config=FAST, approve_redaction=True, auth_record=self.auth,
                      owner_key=self.owner_key,
                      owner_key_file=os.path.join(self.keys, "owner.key"),
                      auth_path=os.path.join(self.tmp, "auth.json"))
        self.assertEqual(len(open(self.key_file, "rb").read()), 32)
    def test_export_wrong_auth_record_refused(self):
        self.run_full()
        other = make_authorisation("owner", time.time() + 86400, self.owner_key)
        with self.assertRaises(PawtalonError):
            export_v4(self.run_dir, os.path.join(self.tmp, "b.zip"),
                      key_file=self.key_file, config=FAST, approve_redaction=True,
                      auth_record=other, owner_key=self.owner_key)
    def test_auth_validity_window_bounded(self):
        long_rec = make_authorisation("o", time.time() + 100 * 365 * 86400,
                                      self.owner_key, issued_epoch=time.time())
        with self.assertRaises(PawtalonError):
            check_authorisation(long_rec, self.owner_key)

class TestReauditRegressions(V4Base):
    def test_owner_key_bytes_equal_run_key_refused(self):
        # pre-create run key with same bytes as owner key
        open(self.key_file, "wb").write(self.owner_key); os.chmod(self.key_file, 0o600)
        with self.assertRaises(PawtalonError): self.run_full()
    def test_export_dest_lock_refused(self):
        self.run_full()
        with self.assertRaises(PawtalonError):
            export_v4(self.run_dir, os.path.realpath(self.run_dir) + ".lock",
                      key_file=self.key_file, config=FAST, approve_redaction=True,
                      auth_record=self.auth, owner_key=self.owner_key,
                               owner_key_file=os.path.join(self.keys, "owner.key"),
                               auth_path=os.path.join(self.tmp, "auth.json"))
    def test_anchor_never_regresses(self):
        anchor = os.path.join(self.keys, "a.json"); key = b"k" * 32
        st = {"run_id": "r1", "saves": 10, "done": [1, 2, 3], "requests": 50}
        _anchor_write(anchor, key, st, run_dir=self.run_dir)
        st2 = {"run_id": "r1", "saves": 3, "done": [1], "requests": 5}
        _anchor_write(anchor, key, st2, run_dir=self.run_dir)
        entry = _anchor_load(anchor, key)["runs"]["r1"]
        self.assertEqual((entry["saves"], entry["done"], entry["requests"]), (10, 3, 50))
    def test_dashboard_per_class_xss_cast(self):
        report = {"proven": 1, "planted": 1, "false_alarms": 0,
                  "confounder_claims": 0, "inconclusive": 0,
                  "requests_used": 1, "request_cap": 200,
                  "per_class": {"csrf": {"proven": "<script>alert(1)</script>",
                    "planted": 5, "false_alarms": 0, "confounder_claims": 0,
                    "inconclusive": 2}}, "certificates": []}
        with self.assertRaises(ValueError): build_dashboard(report)
