import base64, hashlib, json, os, shutil, sys, tempfile, unittest, zipfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from pawtalon.core import Guard, Checkpoint, h
from pawtalon.verifier import verify_certificate
from pawtalon.provider import ProviderChain, sanitise
from pawtalon.v1 import run_v1, V1Target, _xor, load_v1_config
from pawtalon.trial import export_run
AUTH = "owner-authorised disposable local target"

class Regressions(unittest.TestCase):
    def setUp(self): self.dir = tempfile.mkdtemp()
    def tearDown(self): shutil.rmtree(self.dir, ignore_errors=True)
    def test_guard_rejects_userinfo_and_external(self):
        g = Guard()
        for url in ("http://127.0.0.1:80@example.com/", "http://example.com/",
                    "https://127.0.0.1:9/", "http://127.0.0.1/record"):
            with self.assertRaises(ValueError, msg=url): g.get(url)
    def test_verifier_rejects_self_asserted_proof(self):
        cert = {"record": "x", "owner": "A", "prober": "B",
                "marker_observed": "PT-MARKER-fake",
                "marker_hash": hashlib.sha256(b"PT-MARKER-fake").hexdigest()}
        cert["cert_hash"] = h(cert)
        self.assertFalse(verify_certificate(cert)[0])
        self.assertFalse(verify_certificate(cert, {"x": "different"})[0])
    def test_clean_decrypt_key_not_predictable_and_readback_auth(self):
        markers = {"decrypt-clean-1": "PT-MARKER-secret",
                   "encrypt-write-clean-1": "PT-MARKER-other"}
        t = V1Target(markers, {}); base = t.start()
        try:
            g = Guard(rate=200)
            status, body = g.get(base + "/v1/vault?id=decrypt-clean-1&user=B")
            self.assertNotIn("key", body)
            guessed = _xor(base64.b64decode(body["ciphertext"]),
                           b"vault-key-decrypt-clean-1")
            self.assertNotEqual(guessed.decode(errors="replace"), markers["decrypt-clean-1"])
            for suffix in ("", "&user=B", "&user=C"):
                status, body = g.get(base + "/v1/write-readback?id=encrypt-write-clean-1" + suffix)
                self.assertEqual(status, 403)
            status, body = g.get(base + "/v1/write-readback?id=encrypt-write-clean-1&user=A")
            self.assertEqual(body["value"], "original-value")
        finally: t.stop()
    def test_provider_allowlist_refuses_bypasses(self):
        for bad in ({"summary": "PT-WRITE-abc"}, {"summary": "ok", "note": "secret"},
                    {"summary": "ok", "apiKey": "x"}, {"summary": "ok", "api-key": "x"},
                    {"summary": "ok", "my_secret_value": "x"}):
            with self.assertRaises(ValueError, msg=str(bad)): sanitise(bad)
    def test_provider_timeout_and_negative_tokens_switch(self):
        def timeout(payload): raise TimeoutError()
        def negative(payload): return {"text": "x", "tokens": -50}
        c = ProviderChain({"local-gateway": timeout, "online": negative,
                           "offline": lambda p: {"text": "ok", "tokens": 5}})
        r = c.advise({"summary": "x"})
        self.assertEqual(r["provider"], "offline"); self.assertEqual(c.tokens_used, 5)
    def test_checkpoint_tamper_refused(self):
        run_v1(self.dir, authorisation=AUTH, max_objectives=3, rate_override=200)
        path = os.path.join(self.dir, "checkpoint.json")
        state = json.load(open(path)); state["requests"] = 0
        state["certs"].append({"record": "fake"})
        json.dump(state, open(path, "w"))
        with self.assertRaises(RuntimeError):
            run_v1(self.dir, authorisation=AUTH, rate_override=200)
    def test_export_allowlist_excludes_extra_files(self):
        run_v1(self.dir, authorisation=AUTH, rate_override=200)
        open(os.path.join(self.dir, "extra.txt"), "w").write("PT-MARKER-leak")
        out = os.path.join(os.path.dirname(self.dir), "bundle.zip"); export_run(self.dir, out)
        names = zipfile.ZipFile(out).namelist()
        self.assertNotIn("extra.txt", names); self.assertNotIn(".checkpoint-key", names)
        blob = b"".join(zipfile.ZipFile(out).read(n) for n in names)
        self.assertNotIn(b"PT-MARKER-", blob)
    def test_config_rejects_nonpositive(self):
        p = os.path.join(self.dir, "c.json")
        for bad in ({"cap": -1}, {"rate": 0}, {"deadline_s": -5}):
            json.dump(bad, open(p, "w"))
            with self.assertRaises(ValueError, msg=str(bad)): load_v1_config(p)
if __name__ == "__main__": unittest.main()

class Regressions2(unittest.TestCase):
    def setUp(self): self.dir = tempfile.mkdtemp()
    def tearDown(self): shutil.rmtree(self.dir, ignore_errors=True)
    def test_provider_classes_and_summary_strict(self):
        for bad in ({"classes": ["PT-MARKER-x"]}, {"classes": ["PT-WRITE-x"]},
                    {"summary": "Secret123"}, {"proven_count": True},
                    {"proven_count": -1}):
            with self.assertRaises(ValueError, msg=str(bad)): sanitise(bad)
        sanitise({"summary": "v1 run complete", "proven_count": 15,
                  "classes": ["record-access", "decrypt"]})
    def test_clean_decrypt_known_prefix_reveals_nothing(self):
        markers = {"decrypt-clean-1": "PT-MARKER-0123456789abcdef"}
        t = V1Target(markers, {}); base = t.start()
        try:
            g = Guard(rate=200)
            status, body = g.get(base + "/v1/vault?id=decrypt-clean-1&user=B")
            cipher = base64.b64decode(body["ciphertext"])
            # known prefix PT-MARKER- reveals first key bytes; with 32-byte key
            # no key byte repeats within marker, tail stays hidden
            key_prefix = bytes(c ^ p for c, p in zip(cipher, b"PT-MARKER-"))
            tail = bytes(c ^ key_prefix[i % len(key_prefix)]
                         for i, c in enumerate(cipher[16:26]))
            self.assertNotEqual(tail.decode(errors="replace"), markers["decrypt-clean-1"][16:26])
        finally: t.stop()
    def test_supplied_chain_cap_persists(self):
        from pawtalon.provider import ProviderChain
        def ok(payload): return {"text": "advice", "tokens": 7}
        chain = ProviderChain({"offline": ok}, token_cap=10)
        r = run_v1(self.dir, authorisation=AUTH, rate_override=200,
                   provider_chain=chain, advise=True)
        self.assertEqual(r["advice"]["tokens"], 7)
        state = json.load(open(os.path.join(self.dir, "checkpoint.json")))
        self.assertEqual(state["tokens_used"], 7)
        chain2 = ProviderChain({"offline": ok}, token_cap=10)
        r2 = run_v1(self.dir, authorisation=AUTH, rate_override=200,
                    provider_chain=chain2, advise=True)
        self.assertEqual(r2["advice"]["provider"], "deterministic")  # cap not refilled
