import json, os, shutil, tempfile, time, unittest, zipfile
from pawtalon.v3 import (run_v3, load_v3_config, export_v3, delete_evidence,
    make_authorisation, check_authorisation, resolve_key, target_pin,
    objectives, CLASSES, restore_v3)
from pawtalon.v2 import PawtalonError
from pawtalon.core import h

CFG = load_v3_config(raw={"profile": "fast-local"})

class V3Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="pt-v3-test-")
        cls.run_dir = os.path.join(cls.tmp, "run")
        cls.key = os.path.join(cls.tmp, "keys", "run.key")
        cls.paused = run_v3(cls.run_dir, authorisation="x", max_objectives=23,
                            config=CFG, key_file=cls.key)
        cls.report = run_v3(cls.run_dir, authorisation="x", config=CFG,
                            key_file=cls.key)
    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)
    def fresh(self, name):
        run = os.path.join(self.tmp, name)
        key = os.path.join(self.tmp, name + ".key")
        run_v3(run, authorisation="x", max_objectives=3, config=CFG, key_file=key)
        return run, key

class TestV3Gates(V3Base):
    def test_eight_classes(self):
        self.assertEqual(len(CLASSES), 8)
        self.assertEqual(len(objectives()), 96)
    def test_pause_resume_no_repeat(self):
        self.assertEqual(self.paused["done"], 23)
        self.assertEqual(self.report["requests_used"], 144)
        self.assertTrue(self.report["resumed"])
    def test_gates_exact(self):
        r = self.report
        self.assertEqual((r["proven"], r["false_alarms"],
                          r["confounder_claims"], r["inconclusive"]),
                         (40, 0, 0, 16))
        self.assertTrue(all(r["gates"].values()))
        for cls in CLASSES:
            self.assertEqual(r["per_class"][cls]["proven"], 5)
    def test_new_classes_proven(self):
        for cls in ("privilege-escalation", "session-fixation", "file-upload"):
            self.assertEqual(self.report["per_class"][cls]["proven"], 5)
            self.assertIn(cls, self.report["fix_guide"])
    def test_reports_large_print_and_review(self):
        page = open(os.path.join(self.run_dir, "report.html")).read()
        self.assertIn("font-size:20px", page)
        self.assertIn("lang=en", page)
        review = open(os.path.join(self.run_dir, "redaction-review.html")).read()
        self.assertIn("Redaction review", review)
    def test_no_marker_in_outputs(self):
        blob = ""
        for name in ("report.json", "summary.json", "report.html", "graphs.json"):
            blob += open(os.path.join(self.run_dir, name)).read()
        self.assertNotIn("PT-MARKER-", blob)
        self.assertNotIn("PT-WRITE-", blob)

class TestKeySeparation(V3Base):
    def test_key_inside_run_refused(self):
        with self.assertRaises(PawtalonError):
            resolve_key(self.run_dir, key_file=os.path.join(self.run_dir, "k"), create=True)
    def test_no_key_locked(self):
        with self.assertRaises(PawtalonError):
            run_v3(self.run_dir, authorisation="x", config=CFG)
    def test_wrong_key_cannot_decrypt(self):
        wrong = os.path.join(self.tmp, "wrong.key")
        with open(wrong, "wb") as f:
            f.write(b"\x01" * 32)
        with self.assertRaises(PawtalonError):
            run_v3(self.run_dir, authorisation="x", config=CFG, key_file=wrong)
    def test_checkpoint_has_no_key_file(self):
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, ".checkpoint-key")))
        self.assertTrue(os.path.exists(self.key))
        self.assertFalse(os.path.realpath(self.key).startswith(
            os.path.realpath(self.run_dir) + os.sep))
    def test_passphrase_roundtrip_and_wrong(self):
        run = os.path.join(self.tmp, "passrun")
        r = run_v3(run, authorisation="x", max_objectives=2, config=CFG,
                   passphrase="correct horse battery")
        self.assertEqual(r["done"], 2)
        with self.assertRaises(PawtalonError):
            run_v3(run, authorisation="x", config=CFG,
                   passphrase="wrong horse battery")
        r = run_v3(run, authorisation="x", max_objectives=4, config=CFG,
                   passphrase="correct horse battery")
        self.assertEqual(r["done"], 4)
    def test_short_passphrase_refused(self):
        with self.assertRaises(PawtalonError):
            resolve_key(self.run_dir, passphrase="short", create=True)

class TestGuardrails(V3Base):
    def test_authorisation_expiry(self):
        rec = make_authorisation("Owner", time.time() - 1)
        with self.assertRaises(PawtalonError):
            check_authorisation(rec)
        rec = make_authorisation("Owner", time.time() + 3600)
        self.assertEqual(check_authorisation(rec)["target_pin"], target_pin())
    def test_authorisation_pin_mismatch(self):
        rec = make_authorisation("Owner", time.time() + 3600)
        rec["target_pin"] = "0" * 64
        with self.assertRaises(PawtalonError):
            check_authorisation(rec)
    def test_profiles(self):
        for name, rate in (("gentle", 1.0), ("standard", 2.0), ("fast-local", 10.0)):
            cfg = load_v3_config(raw={"profile": name})
            self.assertEqual(cfg["rate"], rate)
            self.assertLessEqual(cfg["cap"], 200)
        with self.assertRaises(PawtalonError):
            load_v3_config(raw={"profile": "turbo"})
    def test_config_strict(self):
        with self.assertRaises(PawtalonError):
            load_v3_config(raw={"unknown": 1})
        with self.assertRaises(PawtalonError):
            load_v3_config(raw={"target": "127.0.0.1"})
    def test_exact_deadline_refuses_run_export_restore(self):
        run, key = self.fresh("deadline")
        # forge elapsed == deadline with valid integrity via module internals
        from pawtalon.v3 import V3Checkpoint
        k, _ = resolve_key(run, key_file=key)
        ck = V3Checkpoint(run, k)
        ck.state["elapsed_s"] = CFG["deadline_s"]
        ck.save("paused")
        # backup generation also at exact deadline: restore must refuse
        import shutil as _sh
        _sh.copyfile(os.path.join(run, "checkpoint.json"),
                     os.path.join(run, "checkpoint.prev.json"))
        with self.assertRaises(PawtalonError):
            run_v3(run, authorisation="x", config=CFG, key_file=key)
        with self.assertRaises(PawtalonError):
            export_v3(run, os.path.join(self.tmp, "d.zip"), key_file=key,
                      config=CFG, approve_redaction=True)
        with self.assertRaises(PawtalonError):
            restore_v3(run, key_file=key, config=CFG)
    def test_export_needs_redaction_approval(self):
        with self.assertRaises(PawtalonError):
            export_v3(self.run_dir, os.path.join(self.tmp, "x.zip"),
                      key_file=self.key, config=CFG)
        out = export_v3(self.run_dir, os.path.join(self.tmp, "x.zip"),
                        key_file=self.key, config=CFG, approve_redaction=True)
        self.assertEqual(out["proven"], 40)
        with zipfile.ZipFile(os.path.join(self.tmp, "x.zip")) as z:
            blob = "".join(z.read(n).decode() for n in z.namelist())
        self.assertNotIn("PT-MARKER-", blob)
    def test_delete_evidence_confirm_and_receipt(self):
        run, key = self.fresh("todelete")
        run_v3(run, authorisation="x", config=CFG, key_file=key)
        with self.assertRaises(PawtalonError):
            delete_evidence(run, confirm="wrong", key_file=key, config=CFG)
        want = h({"pin": target_pin(),
                  "run": os.path.basename(os.path.realpath(run))})[:12]
        receipt = delete_evidence(run, confirm=want, key_file=key, config=CFG)
        self.assertIn("checkpoint.json", receipt["deleted"])
        self.assertFalse(os.path.exists(os.path.join(run, "checkpoint.json")))
        self.assertTrue(os.path.exists(os.path.join(run, "deletion-receipt.json")))
        self.assertTrue(os.path.exists(key))  # separate key owner deletes
    def test_tamper_refused(self):
        run, key = self.fresh("tamper")
        path = os.path.join(run, "checkpoint.json")
        state = json.load(open(path)); state["requests"] = 0
        json.dump(state, open(path, "w"))
        with self.assertRaises(PawtalonError):
            run_v3(run, authorisation="x", config=CFG, key_file=key)

if __name__ == "__main__":
    unittest.main()

class TestAuditFixes(V3Base):
    def test_delete_hardlink_preflight_nothing_deleted(self):
        run, key = self.fresh("delhard")
        victim = os.path.join(self.tmp, "victim.txt")
        open(victim, "w").write("important")
        os.remove(os.path.join(run, "report.json")) if os.path.exists(
            os.path.join(run, "report.json")) else None
        os.link(victim, os.path.join(run, "report.json"))
        want = h({"pin": target_pin(),
                  "run": os.path.basename(os.path.realpath(run))})[:12]
        with self.assertRaises(PawtalonError):
            delete_evidence(run, confirm=want, key_file=key, config=CFG)
        self.assertEqual(open(victim).read(), "important")
        self.assertTrue(os.path.exists(os.path.join(run, "checkpoint.json")))
    def test_rollback_anchor_refused(self):
        run, key = self.fresh("rollback")
        snap = open(os.path.join(run, "checkpoint.json"), "rb").read()
        run_v3(run, authorisation="x", max_objectives=6, config=CFG, key_file=key)
        open(os.path.join(run, "checkpoint.json"), "wb").write(snap)
        with self.assertRaises(PawtalonError):
            run_v3(run, authorisation="x", config=CFG, key_file=key)
    def test_config_fuzz_clean_refusal(self):
        for raw in ({"profile": []}, {"profile": {}}, {"cap": 5},
                    {"rate": 1}, {1: "x", "a": 2}):
            with self.assertRaises(PawtalonError):
                load_v3_config(raw=raw)
    def test_world_readable_key_refused(self):
        if os.name != "posix":
            self.skipTest("posix only")
        run, key = self.fresh("keyperm")
        os.chmod(key, 0o644)
        with self.assertRaises(PawtalonError):
            run_v3(run, authorisation="x", config=CFG, key_file=key)
        os.chmod(key, 0o600)
    def test_alerts_forgery_refused(self):
        run, key = self.fresh("alertforge")
        from pawtalon.v3 import V3Checkpoint
        k, _ = resolve_key(run, key_file=key)
        ck = V3Checkpoint(run, k)
        ck.state["alerts"] = [{"objective": "record-access-flaw-1",
                               "kind": "x", "action": k.hex()}]
        ck.save("paused")
        with self.assertRaises(PawtalonError):
            run_v3(run, authorisation="x", config=CFG, key_file=key)

class TestReauditFixes(V3Base):
    def test_repeated_pause_resume_not_bricked(self):
        run, key = self.fresh("pauses")
        for _ in range(6):
            r = run_v3(run, authorisation="x", max_objectives=3,
                       config=CFG, key_file=key)
        self.assertEqual(r["done"], 3)
    def test_anchor_rename_and_delete_refused(self):
        import shutil as _sh
        run, key = self.fresh("anchorx")
        run_v3(run, authorisation="x", max_objectives=6, config=CFG, key_file=key)
        snap = open(os.path.join(run, "checkpoint.json"), "rb").read()
        run_v3(run, authorisation="x", max_objectives=9, config=CFG, key_file=key)
        renamed = os.path.join(self.tmp, "renamed-run")
        _sh.copytree(run, renamed)
        open(os.path.join(renamed, "checkpoint.json"), "wb").write(snap)
        with self.assertRaises(PawtalonError):
            run_v3(renamed, authorisation="x", config=CFG, key_file=key)
        os.remove(key + ".anchor")
        with self.assertRaises(PawtalonError):
            run_v3(run, authorisation="x", config=CFG, key_file=key)

class TestRestoreAnchor(V3Base):
    def test_prev_swap_restore_refused(self):
        run, key = self.fresh("prevswap")
        snap = open(os.path.join(run, "checkpoint.json"), "rb").read()
        run_v3(run, authorisation="x", max_objectives=9, config=CFG, key_file=key)
        open(os.path.join(run, "checkpoint.prev.json"), "wb").write(snap)
        with self.assertRaises(PawtalonError):
            restore_v3(run, key_file=key, config=CFG)
    def test_normal_restore_works(self):
        run, key = self.fresh("restoreok")
        stage = restore_v3(run, key_file=key, config=CFG)
        self.assertIsInstance(stage, str)
        r = run_v3(run, authorisation="x", max_objectives=4, config=CFG, key_file=key)
        self.assertEqual(r["done"], 4)
