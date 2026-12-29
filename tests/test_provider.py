import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from pawtalon.provider import ProviderChain, ProviderError, sanitise

def fail(kind):
    def fn(payload): raise ProviderError(kind)
    return fn
def ok(text="advice", tokens=10, seen=None):
    def fn(payload):
        if seen is not None: seen.append(dict(payload))
        return {"text": text, "tokens": tokens}
    return fn

class Provider(unittest.TestCase):
    def test_credit_exhaustion_switches_to_offline(self):
        c = ProviderChain({"local-gateway": fail("credit"), "online": fail("credit"),
                           "offline": ok("offline advice")})
        r = c.advise({"summary": "counts", "proven_count": 3})
        self.assertEqual(r["provider"], "offline")
        self.assertEqual([s["result"] for s in c.switches], ["credit", "credit"])
    def test_429_auth_timeout_gateway_down_all_switch(self):
        for kind in ("rate", "auth", "timeout", "down"):
            c = ProviderChain({"local-gateway": fail(kind), "online": fail(kind),
                               "offline": fail(kind), "keyless-local": fail(kind)})
            r = c.advise({"summary": "x"})
            self.assertEqual(r["provider"], "deterministic", kind)  # scan finishes
    def test_no_providers_deterministic_zero_tokens(self):
        r = ProviderChain().advise({"summary": "x"})
        self.assertEqual((r["provider"], r["tokens"]), ("deterministic", 0))
    def test_checkpoint_before_after_every_call(self):
        stages = []
        c = ProviderChain({"local-gateway": fail("credit"), "offline": ok()},
                          checkpoint=lambda s, i: stages.append((s, i["provider"])))
        c.advise({"summary": "x"})
        self.assertEqual(stages, [("before-model-call","local-gateway"),
                                  ("after-model-call","local-gateway"),
                                  ("model-call-skipped","online"),
                                  ("before-model-call","offline"),
                                  ("after-model-call","offline")])
    def test_combined_cap_no_refill_on_switch(self):
        c = ProviderChain({"local-gateway": ok(tokens=900), "online": ok(tokens=900)},
                          token_cap=1000)
        r1 = c.advise({"summary": "x"}); self.assertEqual(r1["tokens"], 900)
        r2 = c.advise({"summary": "x"})  # 900+900 would exceed; no refill
        self.assertEqual(r2["provider"], "deterministic")
        self.assertEqual(c.tokens_used, 900)
    def test_secrets_and_markers_never_sent(self):
        seen = []
        c = ProviderChain({"local-gateway": ok(seen=seen)})
        c.advise({"summary": "counts only", "proven_count": 15})
        self.assertEqual(seen, [{"summary": "counts only", "proven_count": 15}])
        for bad in ({"marker": "x"}, {"summary": "PT-MARKER-abc"},
                    {"nested": {"api_key": "x"}}, {"raw_target_data": "x"}):
            with self.assertRaises(ValueError): sanitise(bad)
            with self.assertRaises(ValueError): c.advise(bad)
        self.assertEqual(len(seen), 1)  # refused payloads never reached provider
    def test_adviser_only_flag(self):
        r = ProviderChain({"offline": ok()}).advise({"summary": "x"})
        self.assertTrue(r["adviser_only"])
if __name__ == "__main__": unittest.main()
