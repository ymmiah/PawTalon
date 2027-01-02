import base64, json, os, shutil, subprocess, sys, tempfile, unittest, zipfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from pawtalon.v2 import (run_v2, objectives, load_v2_config, PawtalonError,
                         export_v2, restore_backup, encrypt_blob, decrypt_blob,
                         PER_CLASS, CONFOUNDERS)
from pawtalon.core import Guard
AUTH = "owner-authorised disposable local target"
FAST = 500.0

class V2(unittest.TestCase):
    def setUp(self): self.dir = tempfile.mkdtemp()
    def tearDown(self): shutil.rmtree(self.dir, ignore_errors=True)
    def run_dir(self, name="run"): return os.path.join(self.dir, name)

    def test_objectives_wider_patterns_confounders(self):
        o = objectives()
        self.assertEqual(len(o), 60)
        for cls in {x["class"] for x in o}:
            self.assertEqual(sum(x["kind"] == "planted" for x in o if x["class"] == cls), PER_CLASS)
            self.assertEqual(sum(x["kind"] == "clean" for x in o if x["class"] == cls), PER_CLASS)
            self.assertEqual(sum(x["kind"] == "confounder" for x in o if x["class"] == cls), CONFOUNDERS)

    def test_v2_gates_confounders_inconclusive_never_claimed(self):
        r = run_v2(self.run_dir(), authorisation=AUTH, rate_override=FAST, test_mode=True)
        self.assertEqual((r["proven"], r["false_alarms"], r["confounder_claims"]), (25, 0, 0))
        self.assertEqual(r["inconclusive"], 10)
        self.assertEqual(r["requests_used"], 72)
        self.assertTrue(all(r["gates"].values()))
        self.assertEqual(r["progress_percent"], 100)
        for name in ("report.json", "summary.json", "report.html", "graphs.json",
                     "checkpoint.json", "checkpoint.prev.json"):
            self.assertTrue(os.path.exists(os.path.join(self.run_dir(), name)), name)

    def test_no_plaintext_markers_anywhere_in_run_folder(self):
        run_v2(self.run_dir(), authorisation=AUTH, rate_override=FAST, test_mode=True)
        for root, _d, files in os.walk(self.run_dir()):
            for f in files:
                blob = open(os.path.join(root, f), "rb").read()
                self.assertNotIn(b"PT-MARKER-", blob, f)
                self.assertNotIn(b"PT-WRITE-", blob, f)

    def test_checkpoint_resume_equivalence_kill_at_boundaries(self):
        for pause in (1, 17, 37, 59):
            d = self.run_dir(f"r{pause}")
            r1 = run_v2(d, authorisation=AUTH, max_objectives=pause, rate_override=FAST, test_mode=True)
            self.assertEqual(r1["done"], pause)
            r2 = run_v2(d, authorisation=AUTH, rate_override=FAST, test_mode=True)
            self.assertTrue(r2["resumed"])
            self.assertEqual((r2["proven"], r2["requests_used"]), (25, 72), pause)

    def test_progress_callback_monotonic_to_100(self):
        seen = []
        run_v2(self.run_dir(), authorisation=AUTH, rate_override=FAST, test_mode=True,
               progress=lambda pct, done, total: seen.append(pct))
        self.assertEqual(seen, sorted(seen)); self.assertEqual(seen[-1], 100)

    def test_config_fuzz_rejected_plainly(self):
        bad = [{"cap": 0}, {"cap": 201}, {"cap": True}, {"cap": "200"},
               {"rate": float("inf")}, {"rate": -1}, {"deadline_s": float("nan")},
               {"tokens": 5}, {"identities": ["A", "B"]},
               {"version": "9.9.9"}, {"unknown": 1},
               {"target": "evil.example.com"}, {"target": "127.0.0.1"},
               {"target": "disposable-local.evil.com"},
               {"target": "disposable-locaI"},  # lookalike capital i
               ]
        for raw in bad:
            with self.assertRaises(PawtalonError, msg=str(raw)):
                load_v2_config(raw=raw)
        for raw in ([], "x", 5, None.__class__):
            if isinstance(raw, type): continue
            with self.assertRaises(PawtalonError):
                load_v2_config(raw=raw)
        self.assertEqual(load_v2_config(raw={})["cap"], 200)

    def test_config_file_errors_plain(self):
        with self.assertRaises(PawtalonError):
            load_v2_config(os.path.join(self.dir, "missing.json"))
        p = os.path.join(self.dir, "bad.json"); open(p, "w").write("{not json")
        with self.assertRaises(PawtalonError) as cm:
            load_v2_config(p)
        self.assertIn("Fix:", str(cm.exception))

    def test_guard_firewall_exact_localhost_only(self):
        g = Guard(cap=10, rate=FAST)
        for url in ("http://example.com:80/x", "https://127.0.0.1:80/x",
                    "http://127.0.0.1.evil.com:80/x", "http://user@127.0.0.1:80/x",
                    "http://localhost:80/x", "http://[::1]:80/x"):
            with self.assertRaises(ValueError, msg=url):
                g.get(url)
        self.assertEqual(g.used, 0)

    def test_encrypted_blob_roundtrip_and_tamper(self):
        key = b"k" * 32
        blob = encrypt_blob(key, {"a": "PT-MARKER-secret"})
        self.assertNotIn("PT-MARKER", json.dumps(blob))
        self.assertEqual(decrypt_blob(key, blob), {"a": "PT-MARKER-secret"})
        blob["cipher"] = base64.b64encode(b"tampered!!").decode()
        with self.assertRaises(PawtalonError):
            decrypt_blob(key, blob)

    def test_corrupt_checkpoint_plain_error_and_backup_restore(self):
        d = self.run_dir()
        run_v2(d, authorisation=AUTH, max_objectives=10, rate_override=FAST, test_mode=True)
        with open(os.path.join(d, "checkpoint.json"), "w") as f:
            f.write("{corrupt")
        with self.assertRaises(PawtalonError):
            run_v2(d, authorisation=AUTH, rate_override=FAST, test_mode=True)
        stage = restore_backup(d)
        self.assertTrue(stage)
        r = run_v2(d, authorisation=AUTH, rate_override=FAST, test_mode=True)
        self.assertEqual(r["proven"], 25)

    def test_symlink_run_dir_refused(self):
        real = self.run_dir("real"); os.makedirs(real)
        link = self.run_dir("link"); os.symlink(real, link)
        with self.assertRaises(PawtalonError):
            run_v2(link, authorisation=AUTH, rate_override=FAST, test_mode=True)

    def test_export_canonical_redacted_encoded_scan(self):
        d = self.run_dir()
        run_v2(d, authorisation=AUTH, rate_override=FAST, test_mode=True)
        out = os.path.join(self.dir, "bundle.zip")
        info = export_v2(d, out)
        self.assertEqual(info["proven"], 25)
        blob = b"".join(zipfile.ZipFile(out).read(n)
                        for n in zipfile.ZipFile(out).namelist())
        self.assertNotIn(b"PT-MARKER-", blob); self.assertNotIn(b"PT-WRITE-", blob)
        with self.assertRaises(PawtalonError):
            export_v2(d, os.path.join(d, "inside.zip"))

    def test_anomaly_isolation_pauses_safely(self):
        # normal confounder lookalikes alert but do not isolate by default
        r = run_v2(self.run_dir(), authorisation=AUTH, rate_override=FAST, test_mode=True)
        self.assertEqual(r["status"], "complete")
        self.assertEqual(len(r["alerts"]), 10)
        # isolated stage requires acknowledgement to resume
        d = self.run_dir("iso")
        run_v2(d, authorisation=AUTH, max_objectives=5, rate_override=FAST, test_mode=True)
        from pawtalon.core import Checkpoint
        ck = Checkpoint(d); ck.save("isolated-anomaly")
        with self.assertRaises(PawtalonError):
            run_v2(d, authorisation=AUTH, rate_override=FAST, test_mode=True)
        r2 = run_v2(d, authorisation=AUTH, rate_override=FAST,
                    test_mode=True, acknowledge_anomaly=True)
        self.assertEqual(r2["proven"], 25)

    def test_no_authorisation_plain(self):
        with self.assertRaises(PawtalonError) as cm:
            run_v2(self.run_dir(), rate_override=FAST, test_mode=True)
        self.assertIn("no authorisation", str(cm.exception))

    def test_report_large_print_accessible(self):
        run_v2(self.run_dir(), authorisation=AUTH, rate_override=FAST, test_mode=True)
        page = open(os.path.join(self.run_dir(), "report.html")).read()
        for needle in ("font-size:20px", "lang=en", "<main>", "scope=col",
                       "prefers-color-scheme", "Inconclusive is never claimed"):
            self.assertIn(needle, page)

    def test_cli_help_and_plain_error_exit_code(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        help_out = subprocess.run([sys.executable, "-m", "pawtalon", "--help"],
                                  capture_output=True, text=True, cwd=root)
        self.assertEqual(help_out.returncode, 0)
        self.assertIn("--v2", help_out.stdout)
        err = subprocess.run([sys.executable, "-m", "pawtalon", "--v2",
                              "--run-dir", self.run_dir("cli")],
                             capture_output=True, text=True, cwd=root)
        self.assertEqual(err.returncode, 2)
        self.assertIn("Paused safely", err.stderr)
        self.assertNotIn("Traceback", err.stderr)

    def test_performance_measured(self):
        r = run_v2(self.run_dir(), authorisation=AUTH, rate_override=FAST, test_mode=True)
        p = r["performance"]
        self.assertGreater(p["checkpoint_saves_this_invocation"], 60)
        self.assertLess(p["checkpoint_write_ms_avg"], 50)
        self.assertEqual(p["requests_per_objective"], 1.2)
        self.assertIsNotNone(p["max_rss"])

    def test_checkpoint_intermediate_saves_skip_fsync(self):
        # Windows CI measured 62.91ms average per checkpoint save against
        # the 50ms budget: the cost is the fsync (FlushFileBuffers) paid
        # on every per-objective save. Intermediate saves must skip it;
        # boundary saves must keep it; a non-durable save must still
        # leave a complete, integrity-verifiable checkpoint on disk.
        import pawtalon.core as core
        from unittest import mock
        d = tempfile.mkdtemp()
        ck = core.Checkpoint(d)
        real_fsync = os.fsync
        calls = [0]
        def counting(fd):
            calls[0] += 1
            return real_fsync(fd)
        with mock.patch("os.fsync", counting):
            ck.save("objective-done", durable=False)
            self.assertEqual(calls[0], 0)
            ck.save("complete")
            self.assertGreaterEqual(calls[0], 1)
        reloaded = core.Checkpoint(d)  # verifies HMAC + chain on load
        self.assertEqual(reloaded.state["stage"], "complete")
        self.assertEqual(reloaded.state["saves"], 2)

    def test_checkpoint_run_fsync_count_bounded(self):
        # Over a full V2 run, fsync calls (checkpoint + all outputs)
        # must stay far below the checkpoint save count: before the
        # durability policy, every one of the 60+ saves fsynced.
        from unittest import mock
        real_fsync = os.fsync
        calls = [0]
        def counting(fd):
            calls[0] += 1
            return real_fsync(fd)
        with mock.patch("os.fsync", counting):
            r = run_v2(self.run_dir(), authorisation=AUTH,
                       rate_override=FAST, test_mode=True)
        saves = r["performance"]["checkpoint_saves_this_invocation"]
        self.assertGreater(saves, 60)
        self.assertLess(calls[0], saves)

    def test_max_rss_windows_peak_working_set(self):
        # Windows has no resource module: _max_rss must use psapi
        # GetProcessMemoryInfo PeakWorkingSetSize, not return None.
        import ctypes
        from unittest import mock
        import pawtalon.v2 as v2
        def fake_get_info(handle, counters_ptr, cb):
            counters_ptr._obj.PeakWorkingSetSize = 12345678
            return 1
        fake_kernel32 = mock.Mock()
        fake_kernel32.GetCurrentProcess.return_value = 1
        fake_psapi = mock.Mock()
        fake_psapi.GetProcessMemoryInfo.side_effect = fake_get_info
        def fake_windll(name, use_last_error=False):
            return fake_kernel32 if name == "kernel32" else fake_psapi
        with mock.patch.object(v2.sys, "platform", "win32"), \
                mock.patch.object(ctypes, "WinDLL", fake_windll, create=True):
            self.assertEqual(v2._max_rss(),
                             {"value": 12345678, "unit": "bytes"})

if __name__ == "__main__":
    unittest.main()

class V2AuditRegressions(unittest.TestCase):
    def setUp(self): self.dir = tempfile.mkdtemp()
    def tearDown(self): shutil.rmtree(self.dir, ignore_errors=True)
    def rd(self, n="run"): return os.path.join(self.dir, n)
    def test_pattern_attempts_differ_on_wire(self):
        from pawtalon.v2 import _attempt, objectives
        urls = []
        class FakeGuard:
            def get(self, url): urls.append(url); return 403, {}
            def post(self, url, obj): urls.append(url); return 403, {}
        for o in objectives():
            if o["kind"] == "planted":
                _attempt(FakeGuard(), "http://127.0.0.1:9", o,
                         {o["id"]: "PT-WRITE-x"})
        self.assertEqual(len(urls), len(set(urls)))
    def test_backup_is_previous_generation_and_restore_keeps_it(self):
        d = self.rd()
        run_v2(d, authorisation=AUTH, max_objectives=5, rate_override=FAST, test_mode=True)
        cur = json.load(open(os.path.join(d, "checkpoint.json")))
        prev = json.load(open(os.path.join(d, "checkpoint.prev.json")))
        self.assertLess(len(prev["done"]), len(cur["done"]) + 1)
        self.assertNotEqual(open(os.path.join(d, "checkpoint.json"), "rb").read(),
                            open(os.path.join(d, "checkpoint.prev.json"), "rb").read())
        restore_backup(d)
        self.assertTrue(os.path.exists(os.path.join(d, "checkpoint.prev.json")))
    def test_symlinked_backup_refused_no_escape(self):
        d = self.rd(); os.makedirs(d)
        outside = os.path.join(self.dir, "outside.txt"); open(outside, "w").write("keep")
        os.symlink(outside, os.path.join(d, "checkpoint.prev.json"))
        with self.assertRaises(PawtalonError):
            run_v2(d, authorisation=AUTH, rate_override=FAST, test_mode=True)
        self.assertEqual(open(outside).read(), "keep")
    def test_export_refuses_tampered_counts(self):
        d = self.rd()
        run_v2(d, authorisation=AUTH, rate_override=FAST, test_mode=True)
        # integrity-valid tamper using folder key: duplicate cert
        from pawtalon.core import Checkpoint
        ck = Checkpoint(d); ck.state["certs"].append(dict(ck.state["certs"][0]))
        ck.save("complete")
        with self.assertRaises(PawtalonError):
            export_v2(d, os.path.join(self.dir, "b.zip"))
    def test_config_bypass_and_duplicate_keys_refused(self):
        with self.assertRaises(PawtalonError):
            run_v2(self.rd(), authorisation=AUTH,
                   config={"target": "evil.example.com"}, rate_override=FAST, test_mode=True)
        p = os.path.join(self.dir, "dup.json"); open(p, "w").write('{"cap":1,"cap":200}')
        with self.assertRaises(PawtalonError):
            load_v2_config(p)
    def test_cap_failure_persists_spent_requests(self):
        d = self.rd()
        cfg = load_v2_config(raw={"cap": 49})
        with self.assertRaises(PawtalonError):
            run_v2(d, authorisation=AUTH, config=cfg, rate_override=FAST, test_mode=True)
        state = json.load(open(os.path.join(d, "checkpoint.json")))
        self.assertEqual(state["requests"], 49)
        with self.assertRaises(PawtalonError):
            run_v2(d, authorisation=AUTH, config=cfg, rate_override=FAST, test_mode=True)
        state2 = json.load(open(os.path.join(d, "checkpoint.json")))
        self.assertEqual(state2["requests"], 49)  # never refills
