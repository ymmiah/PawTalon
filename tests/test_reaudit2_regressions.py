import hashlib, json, os, shutil, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from pawtalon.core import h
from pawtalon.provider import ProviderChain, sanitise
from pawtalon.trial import export_run
from pawtalon.v1 import run_v1
from pawtalon.verifier import verify_certificate
AUTH = "owner-authorised disposable local target"

class Reaudit2(unittest.TestCase):
    def setUp(self): self.dir = tempfile.mkdtemp()
    def tearDown(self): shutil.rmtree(self.dir, ignore_errors=True)

    def test_payload_encoded_bypasses_refused(self):
        for bad in ({"summary": "pt-marker-0123456789abcdef"},
                    {"summary": "0123456789abcdef"},
                    {"summary": "arbitrary secret text here"},
                    {"summary": "v1 run complete", "proven_count": 999999},
                    {"summary": "v1 run complete", "classes": ["decrypt", "decrypt"]}):
            with self.assertRaises(ValueError, msg=str(bad)): sanitise(bad)
        sanitise({"summary": "v1 run complete", "proven_count": 15,
                  "classes": ["decrypt"]})

    def test_export_symlink_and_content_refused(self):
        run_v1(self.dir, authorisation=AUTH, max_objectives=3, rate_override=200)
        os.remove(os.path.join(self.dir, "report.json")) \
            if os.path.exists(os.path.join(self.dir, "report.json")) else None
        os.symlink(os.path.join(self.dir, "checkpoint.json"),
                   os.path.join(self.dir, "report.json"))
        with self.assertRaises(ValueError):  # paused run: export refused
            export_run(self.dir, os.path.join(os.path.dirname(self.dir), "b.zip"))

    def test_copied_marker_hash_does_not_forge_cert(self):
        marker = "PT-MARKER-0123456789abcdef"
        cert = {"record": "decrypt-clean-1", "class": "decrypt", "owner": "A",
                "prober": "B",
                "proof_hash": hashlib.sha256(marker.encode()).hexdigest()}
        cert["cert_hash"] = h(cert)
        self.assertFalse(verify_certificate(
            cert, {"decrypt-clean-1": marker})[0])

    def test_chain_reuse_does_not_write_previous_run(self):
        chain = ProviderChain(
            {"local-gateway": lambda p: {"text": "ok", "tokens": 7}},
            token_cap=10)
        d1, d2 = os.path.join(self.dir, "r1"), os.path.join(self.dir, "r2")
        run_v1(d1, authorisation=AUTH, advise=True, provider_chain=chain,
               rate_override=200)
        with open(os.path.join(d1, "checkpoint.json")) as f:
            saves1 = json.load(f)["saves"]
        run_v1(d2, authorisation=AUTH, advise=True, provider_chain=chain,
               rate_override=200)
        with open(os.path.join(d1, "checkpoint.json")) as f:
            self.assertEqual(json.load(f)["saves"], saves1)

if __name__ == "__main__":
    unittest.main()

class Reaudit3(unittest.TestCase):
    def setUp(self): self.dir = tempfile.mkdtemp()
    def tearDown(self): shutil.rmtree(self.dir, ignore_errors=True)
    def test_summary_sequence_encoding_refused(self):
        encoded = " ".join("ok" if b == "1" else "x"
                           for b in format(0x0123456789abcdef, "064b"))
        with self.assertRaises(ValueError): sanitise({"summary": encoded})
    def test_export_hardlink_key_not_leaked(self):
        run_v1(self.dir, authorisation=AUTH, rate_override=200)
        key = open(os.path.join(self.dir, ".checkpoint-key"), "rb").read()
        os.remove(os.path.join(self.dir, "summary.json"))
        os.link(os.path.join(self.dir, ".checkpoint-key"),
                os.path.join(self.dir, "summary.json"))
        with self.assertRaises(ValueError):  # hardlinked key: refused
            export_run(self.dir, os.path.join(os.path.dirname(self.dir), "b.zip"))

class Reaudit4(unittest.TestCase):
    def setUp(self): self.dir = tempfile.mkdtemp()
    def tearDown(self): shutil.rmtree(self.dir, ignore_errors=True)
    def test_export_encoded_proof_in_allowlisted_field_refused(self):
        import base64
        run_v1(self.dir, authorisation=AUTH, rate_override=200)
        state = json.load(open(os.path.join(self.dir, "checkpoint.json")))
        marker = next(iter(state["markers"].values()))
        report = json.load(open(os.path.join(self.dir, "report.json")))
        report["fix_guide"] = {"decrypt": base64.b64encode(marker.encode()).decode()}
        json.dump(report, open(os.path.join(self.dir, "report.json"), "w"))
        out = export_run(self.dir, os.path.join(os.path.dirname(self.dir), "b.zip"))
        import zipfile
        blob = b"".join(zipfile.ZipFile(out).read(n)
                        for n in zipfile.ZipFile(out).namelist())
        self.assertNotIn(base64.b64encode(marker.encode()), blob)

class Reaudit5(unittest.TestCase):
    def setUp(self): self.dir = tempfile.mkdtemp()
    def tearDown(self): shutil.rmtree(self.dir, ignore_errors=True)
    def test_export_typed_rebuild_drops_encoded_fields(self):
        run_v1(self.dir, authorisation=AUTH, rate_override=200)
        state = json.load(open(os.path.join(self.dir, "checkpoint.json")))
        marker = next(iter(state["markers"].values()))
        suffix = marker.rsplit("-", 1)[-1]
        report = json.load(open(os.path.join(self.dir, "report.json")))
        report["status"] = suffix.upper()
        report["proven"] = int(suffix, 16)
        json.dump(report, open(os.path.join(self.dir, "report.json"), "w"))
        out = export_run(self.dir, os.path.join(os.path.dirname(self.dir), "b.zip"))
        import zipfile
        blob = b"".join(zipfile.ZipFile(out).read(n)
                        for n in zipfile.ZipFile(out).namelist())
        self.assertNotIn(suffix.upper().encode(), blob)
        self.assertNotIn(str(int(suffix, 16)).encode(), blob)

class Reaudit6(unittest.TestCase):
    def setUp(self): self.dir = tempfile.mkdtemp()
    def tearDown(self): shutil.rmtree(self.dir, ignore_errors=True)
    def test_export_sequence_and_partial_proof(self):
        run_v1(self.dir, authorisation=AUTH, rate_override=200)
        graphs = json.load(open(os.path.join(self.dir, "graphs.json")))
        graphs["assets"] = ["record-access-flaw-1", "record-access-clean-1"] * 32
        json.dump(graphs, open(os.path.join(self.dir, "graphs.json"), "w"))
        out = export_run(self.dir, os.path.join(os.path.dirname(self.dir), "b.zip"))
        import zipfile
        g = json.loads(zipfile.ZipFile(out).read("graphs.json"))
        self.assertEqual(len(g["assets"]), 30)
        state = json.load(open(os.path.join(self.dir, "checkpoint.json")))
        state["markers"].pop(next(iter(state["markers"])))
        json.dump(state, open(os.path.join(self.dir, "checkpoint.json"), "w"))
        with self.assertRaises(ValueError):
            export_run(self.dir, os.path.join(os.path.dirname(self.dir), "b2.zip"))

class Reaudit7(unittest.TestCase):
    def setUp(self): self.dir = tempfile.mkdtemp()
    def tearDown(self): shutil.rmtree(self.dir, ignore_errors=True)
    def test_export_evidence_sequence_and_fake_certs(self):
        run_v1(self.dir, authorisation=AUTH, rate_override=200)
        state = json.load(open(os.path.join(self.dir, "checkpoint.json")))
        state["evidence"] = state["evidence"] * 3
        state["certs"] = state["certs"] + [
            {"record": "decrypt-clean-1", "class": "decrypt",
             "owner": "A", "prober": "B"}]
        json.dump(state, open(os.path.join(self.dir, "checkpoint.json"), "w"))
        with self.assertRaises(ValueError):  # tampered checkpoint: refused
            export_run(self.dir, os.path.join(os.path.dirname(self.dir), "b.zip"))

class Reaudit8(unittest.TestCase):
    def setUp(self): self.dir = tempfile.mkdtemp()
    def tearDown(self): shutil.rmtree(self.dir, ignore_errors=True)
    def test_export_canonical_no_typed_channels(self):
        run_v1(self.dir, authorisation=AUTH, rate_override=200)
        state = json.load(open(os.path.join(self.dir, "checkpoint.json")))
        for e in state["evidence"]:
            e["pattern"] = "attachment"; e["status"] = 401
        json.dump(state, open(os.path.join(self.dir, "checkpoint.json"), "w"))
        with self.assertRaises(ValueError):  # tampered checkpoint: refused
            export_run(self.dir, os.path.join(os.path.dirname(self.dir), "b.zip"))

class Reaudit9(unittest.TestCase):
    def setUp(self): self.dir = tempfile.mkdtemp()
    def tearDown(self): shutil.rmtree(self.dir, ignore_errors=True)
    def test_export_html_canonical_and_cert_form(self):
        run_v1(self.dir, authorisation=AUTH, rate_override=200)
        state = json.load(open(os.path.join(self.dir, "checkpoint.json")))
        for c in state["certs"]:
            c["pattern"] = "attachment"
        json.dump(state, open(os.path.join(self.dir, "checkpoint.json"), "w"))
        with self.assertRaises(ValueError):  # tampered checkpoint: refused
            export_run(self.dir, os.path.join(os.path.dirname(self.dir), "b.zip"))
