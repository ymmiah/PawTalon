import os, shutil, tempfile, time, unittest
from pawtalon.v10 import *
from pawtalon.v2 import PawtalonError
FAST={"profile":"fast-local","tokens":0,"target":"disposable-local","identities":["A","B","C"],"version":VERSION,"retention_days":90}
class V10Base(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.mkdtemp(prefix="ptv10-"); self.keys=os.path.join(self.tmp,"keys"); os.makedirs(self.keys)
        self.owner_key=load_owner_key(os.path.join(self.keys,"owner.key"),create=True)
        self.auth=make_authorisation("owner",time.time()+86400,self.owner_key)
        self.key_file=os.path.join(self.keys,"run.key"); self.run_dir=os.path.join(self.tmp,"run1")
    def tearDown(self): shutil.rmtree(self.tmp,ignore_errors=True)
    def run_full(self,**kw): return run_v10(self.run_dir,auth_record=self.auth,owner_key=self.owner_key,config=FAST,key_file=self.key_file,**kw)
class TestGate(V10Base):
    def test_full_gate_counts(self):
        r=self.run_full()
        self.assertEqual((r["proven"],r["planted"],r["clean_controls"]),(870,870,870))
        self.assertEqual((r["false_alarms"],r["confounder_claims"],r["inconclusive"]),(0,0,348))
        self.assertEqual((r["requests_used"],r["request_cap"]),(2244,2500))
        self.assertEqual(r["objectives_total"],2088)
        self.assertTrue(all(r["gates"].values())); self.assertEqual(r["tokens"],0)
        for cls in CLASSES:
            self.assertEqual(r["per_class"][cls]["proven"],5,cls)
            self.assertEqual(r["per_class"][cls]["false_alarms"],0,cls)
            self.assertEqual(r["per_class"][cls]["confounder_claims"],0,cls)
    def test_pause_resume(self):
        r=self.run_full(max_objectives=200); self.assertEqual((r["status"],r["done"],r["total"]),("paused",200,2088))
        r=self.run_full(); self.assertEqual(r["proven"],870); self.assertEqual(r["requests_used"],2244)
class TestRegister(unittest.TestCase):
    def test_cyber_image_register(self):
        self.assertEqual(len(CLASSES),174); self.assertEqual(len(V10_NEW),14)
        self.assertEqual(len(CLASSES),len(set(CLASSES)))
        # image shows 24 labels; every one maps to a class or never-claim
        self.assertEqual(len(CYBER_IMAGE),24)
        for label, classes in CYBER_IMAGE.items():
            for cls in classes:
                self.assertTrue(cls in CLASSES or cls in NEVER_CLAIM,(label,cls))
        for cls in V10_NEW:
            self.assertIn(cls,CLASSES); self.assertIn(cls,RULES); self.assertIn(cls,FIX_GUIDE)
            self.assertEqual(len(PATTERNS[cls]),5,cls)
        for cls in NEVER_CLAIM: self.assertNotIn(cls,CLASSES)
        self.assertIn("wifi-evil-twin",NEVER_CLAIM); self.assertIn("live-dos",NEVER_CLAIM)
    def test_retest_new_classes(self):
        for cls in list(V10_NEW):
            r=retest_v10(cls,config=FAST)
            self.assertTrue(r["fixed_on_clean"],cls); self.assertTrue(r["detection_control_ok"],cls)
            self.assertEqual((r["clean_proven"],r["planted_detected"],r["confounder_claims"]),(0,5,0),cls)
    def test_no_llm_needed_config_tokens_zero(self):
        cfg=load_v10_config(raw=FAST); self.assertEqual(cfg["tokens"],0); self.assertEqual(cfg["cap"],2500)
        with self.assertRaises(PawtalonError): load_v10_config(raw=dict(FAST,tokens=1))
    def test_deadlines_scale_with_workload(self):
        # Deadline must cover pacing floor (2244 requests at profile rate)
        # plus per-objective compute allowance (2088 objectives x 0.25s,
        # ~6x the 41ms/objective measured on Linux). Flat inherited 300s
        # fast-local deadline failed on Windows CI: time budget reached.
        for name,rate in (("gentle",3.0),("standard",10.0),("fast-local",50.0)):
            cfg=load_v10_config(raw=dict(FAST,profile=name))
            self.assertGreaterEqual(cfg["deadline_s"],2244/rate+2088*0.25,(name,cfg))
        self.assertEqual(load_v10_config(raw=FAST)["deadline_s"],600)
    def test_signed_auth_required(self):
        tmp=tempfile.mkdtemp(); k=load_owner_key(os.path.join(tmp,"o.key"),create=True)
        rec=make_authorisation("owner",time.time()+3600,k); rec["owner"]="attacker"
        with self.assertRaises(PawtalonError): check_authorisation(rec,k)
        shutil.rmtree(tmp,ignore_errors=True)
if __name__=="__main__": unittest.main()
