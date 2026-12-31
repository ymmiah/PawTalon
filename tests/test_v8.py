import os, shutil, tempfile, time, unittest
from pawtalon.v8 import *
from pawtalon.v2 import PawtalonError
FAST={"profile":"fast-local","tokens":0,"target":"disposable-local","identities":["A","B","C"],"version":VERSION,"retention_days":90}
class V8Base(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.mkdtemp(prefix="ptv8-"); self.keys=os.path.join(self.tmp,"keys"); os.makedirs(self.keys)
        self.owner_key=load_owner_key(os.path.join(self.keys,"owner.key"),create=True)
        self.auth=make_authorisation("owner",time.time()+86400,self.owner_key)
        self.key_file=os.path.join(self.keys,"run.key"); self.run_dir=os.path.join(self.tmp,"run1")
    def tearDown(self): shutil.rmtree(self.tmp,ignore_errors=True)
    def run_full(self,**kw): return run_v8(self.run_dir,auth_record=self.auth,owner_key=self.owner_key,config=FAST,key_file=self.key_file,**kw)
class TestGate(V8Base):
    def test_full_gate_counts(self):
        r=self.run_full()
        self.assertEqual((r["proven"],r["planted"],r["clean_controls"]),(800,800,800))
        self.assertEqual((r["false_alarms"],r["confounder_claims"],r["inconclusive"]),(0,0,320))
        self.assertEqual((r["requests_used"],r["request_cap"]),(2076,2100))
        self.assertEqual(r["objectives_total"],1920)
        self.assertTrue(all(r["gates"].values())); self.assertEqual(r["tokens"],0)
        for cls in CLASSES:
            self.assertEqual(r["per_class"][cls]["proven"],5,cls)
            self.assertEqual(r["per_class"][cls]["false_alarms"],0,cls)
            self.assertEqual(r["per_class"][cls]["confounder_claims"],0,cls)
    def test_pause_resume(self):
        r=self.run_full(max_objectives=200); self.assertEqual((r["status"],r["done"],r["total"]),("paused",200,1920))
        r=self.run_full(); self.assertEqual(r["proven"],800); self.assertEqual(r["requests_used"],2076)
class TestRegister(unittest.TestCase):
    def test_image20_and_gap_register(self):
        self.assertEqual(len(CLASSES),160); self.assertEqual(len(IMAGE20),20)
        self.assertEqual(len(GAP_CLASSES),106); self.assertEqual(len(V8_NEW),126)
        self.assertEqual(len(CLASSES),len(set(CLASSES)))
        for cls in IMAGE20+GAP_CLASSES:
            self.assertIn(cls,CLASSES); self.assertIn(cls,RULES); self.assertIn(cls,FIX_GUIDE)
            self.assertEqual(len(PATTERNS[cls]),5,cls)
        for cls in NEVER_CLAIM: self.assertNotIn(cls,CLASSES)
    def test_retest_representative_each_area(self):
        for cls in ["http2-rapid-reset","username-truncation","saml-bypass","oauth-email-spoof",
                    "graphql-aliases","twofa-replay","redos-regex","jwt-alg-confusion",
                    "request-smuggling","cache-poisoning","spoofed-ip-header","rls-view-bypass",
                    "weak-random-tokens","timing-attack","padding-oracle","prototype-pollution",
                    "template-injection","xxe-file-read","websocket-hijack","unicode-homoglyph",
                    "ssrf","path-traversal","command-injection","insecure-deserialization",
                    "cors-misconfig","race-condition","mfa-fatigue","cloud-storage-exposed",
                    "cloud-metadata-endpoint","container-escape","orchestrator-rbac",
                    "ci-secret-leak","typosquat-package","mobile-exported-component",
                    "ai-tool-injection","dmarc-spoofing"]:
            r=retest_v8(cls,config=FAST)
            self.assertTrue(r["fixed_on_clean"],cls); self.assertTrue(r["detection_control_ok"],cls)
            self.assertEqual((r["clean_proven"],r["planted_detected"],r["confounder_claims"]),(0,5,0),cls)
    def test_no_llm_needed_config_tokens_zero(self):
        cfg=load_v8_config(raw=FAST); self.assertEqual(cfg["tokens"],0); self.assertEqual(cfg["cap"],2100)
        with self.assertRaises(PawtalonError): load_v8_config(raw=dict(FAST,tokens=1))
    def test_signed_auth_required(self):
        tmp=tempfile.mkdtemp(); k=load_owner_key(os.path.join(tmp,"o.key"),create=True)
        rec=make_authorisation("owner",time.time()+3600,k); rec["owner"]="attacker"
        with self.assertRaises(PawtalonError): check_authorisation(rec,k)
        shutil.rmtree(tmp,ignore_errors=True)
if __name__=="__main__": unittest.main()
