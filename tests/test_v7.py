import os, shutil, tempfile, time, unittest
from pawtalon.v7 import *
from pawtalon.v2 import PawtalonError
FAST={"profile":"fast-local","tokens":0,"target":"disposable-local","identities":["A","B","C"],"version":VERSION,"retention_days":90}
NEW=["price-tamper","negative-quantity","fake-payment","coupon-replay","signup-role","login-code-guess","prompt-injection","stored-xss-username","env-exposure"]
class V7Base(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.mkdtemp(prefix="ptv7-"); self.keys=os.path.join(self.tmp,"keys"); os.makedirs(self.keys)
        self.owner_key=load_owner_key(os.path.join(self.keys,"owner.key"),create=True)
        self.auth=make_authorisation("owner",time.time()+86400,self.owner_key)
        self.key_file=os.path.join(self.keys,"run.key"); self.run_dir=os.path.join(self.tmp,"run1")
    def tearDown(self): shutil.rmtree(self.tmp,ignore_errors=True)
    def run_full(self,**kw): return run_v7(self.run_dir,auth_record=self.auth,owner_key=self.owner_key,config=FAST,key_file=self.key_file,**kw)
class TestGate(V7Base):
    def test_full_gate_counts(self):
        r=self.run_full()
        self.assertEqual((r["proven"],r["planted"]),(170,170))
        self.assertEqual((r["false_alarms"],r["confounder_claims"],r["inconclusive"]),(0,0,68))
        self.assertEqual((r["requests_used"],r["request_cap"]),(564,600))
        self.assertTrue(all(r["gates"].values())); self.assertEqual(r["tokens"],0)
        for cls in NEW:
            self.assertEqual(r["per_class"][cls]["proven"],5,cls)
            self.assertEqual(r["per_class"][cls]["false_alarms"],0,cls)
    def test_pause_resume(self):
        r=self.run_full(max_objectives=100); self.assertEqual((r["status"],r["done"]),("paused",100))
        r=self.run_full(); self.assertEqual(r["proven"],170); self.assertEqual(r["requests_used"],564)
class TestAudit14(unittest.TestCase):
    def test_all_14_mapped_to_real_classes(self):
        self.assertEqual(len(AUDIT14),14)
        for check,classes in AUDIT14.items():
            self.assertTrue(classes,check)
            for cls in classes: self.assertIn(cls,CLASSES,check)
    def test_new_classes_rules_fix_retest(self):
        self.assertEqual(len(CLASSES),34)
        for cls in NEW:
            self.assertIn(cls,RULES); self.assertIn(cls,FIX_GUIDE)
            r=retest_v7(cls,config=FAST)
            self.assertTrue(r["fixed_on_clean"],cls); self.assertTrue(r["detection_control_ok"],cls)
            self.assertEqual((r["clean_proven"],r["planted_detected"],r["confounder_claims"]),(0,5,0),cls)
    def test_no_llm_needed_config_tokens_zero(self):
        cfg=load_v7_config(raw=FAST); self.assertEqual(cfg["tokens"],0); self.assertEqual(cfg["cap"],600)
        with self.assertRaises(PawtalonError): load_v7_config(raw=dict(FAST,tokens=1))
    def test_signed_auth_required(self):
        import tempfile,time
        tmp=tempfile.mkdtemp(); k=load_owner_key(os.path.join(tmp,"o.key"),create=True)
        rec=make_authorisation("owner",time.time()+3600,k); rec["owner"]="attacker"
        with self.assertRaises(PawtalonError): check_authorisation(rec,k)
        shutil.rmtree(tmp,ignore_errors=True)
if __name__=="__main__": unittest.main()
