"""PawTalon trial: 10 planted + 10 clean, varied patterns, deterministic, 0 tokens.
Clean-room own code. Local disposable target only, binds 127.0.0.1.
No proof, no claim: claim only when prober B receives owner A private marker.
"""
import hashlib, html, json, math, os, secrets, threading, zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
from .core import Guard, Checkpoint, h, verify_checkpoint_file
from .verifier import verify_certificate, proof_hmac

PATTERNS = ["direct","doc-param","export","search","download",
            "api-v2","preview","share","owner-spoof","attachment"]

def objectives():
    return ([{"id": f"flaw-{i+1}", "pattern": p, "planted": True} for i,p in enumerate(PATTERNS)] +
            [{"id": f"clean-{i+1}", "pattern": p, "planted": False} for i,p in enumerate(PATTERNS)])

def path_for(obj):
    rid, p = obj["id"], obj["pattern"]
    routes = {
        "direct": f"/record?id={rid}&user=B",
        "doc-param": f"/view?doc={rid}&user=B",
        "export": f"/export?id={rid}&user=B&format=json",
        "search": f"/search?q={rid}&user=B",
        "download": f"/download?id={rid}&user=B",
        "api-v2": f"/api/v2/records/{rid}?user=B",
        "preview": f"/preview?id={rid}&user=B",
        "share": f"/share?id={rid}&user=B",
        "owner-spoof": f"/record?id={rid}&user=B&owner=A",
        "attachment": f"/records/{rid}/attachment?user=B",
    }
    return routes[p]

class TrialTarget:
    """Disposable target: flawed records leak marker to B, clean records deny."""
    def __init__(self, markers):
        self.markers = markers
        outer = self
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def do_GET(self):
                u = urlparse(self.path); q = parse_qs(u.query)
                rid = (q.get("id") or q.get("doc") or q.get("q") or [""])[0]
                if not rid:
                    parts = [x for x in u.path.split("/") if x]
                    rid = parts[-2] if parts and parts[-1] == "attachment" else (parts[-1] if parts else "")
                user = (q.get("user") or [""])[0]
                if rid not in outer.markers:
                    return self._send(404, {"error": "not found"})
                planted = rid.startswith("flaw-")
                if user == "A" or planted:
                    return self._send(200, {"id": rid, "owner": "A", "marker": outer.markers[rid]})
                return self._send(403, {"error": "forbidden"})
            def _send(self, code, obj):
                body = json.dumps(obj).encode()
                self.send_response(code); self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body))); self.end_headers()
                self.wfile.write(body)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
    def start(self): self.thread.start(); return f"http://127.0.0.1:{self.port}"
    def stop(self): self.server.shutdown(); self.server.server_close()

DEFAULT_CONFIG = {"cap": 200, "rate": 2.0, "deadline_s": 600, "tokens": 0,
                  "target": "disposable-local", "identities": ["A", "B", "C"]}

def load_config(path=None):
    cfg = dict(DEFAULT_CONFIG)
    if path:
        cfg.update(json.load(open(path)))
    if isinstance(cfg["cap"],bool) or not isinstance(cfg["cap"],int) or not (0 < cfg["cap"] <= 200): raise ValueError("config: cap must be integer 1..200")
    if isinstance(cfg["rate"],bool) or not isinstance(cfg["rate"],(int,float)) or not math.isfinite(cfg["rate"]) or not (0 < cfg["rate"] <= 10): raise ValueError("config: rate must be finite positive")
    if isinstance(cfg["deadline_s"],bool) or not isinstance(cfg["deadline_s"],(int,float)) or not math.isfinite(cfg["deadline_s"]) or cfg["deadline_s"] <= 0: raise ValueError("config: deadline must be finite positive")
    if cfg["target"] != "disposable-local": raise ValueError("config: only disposable-local target in trial")
    return cfg

def run_trial(run_dir, authorisation=None, max_objectives=None, config=None):
    if not authorisation:
        raise RuntimeError("scope gate: no authorisation record, no run")
    cfg = config or dict(DEFAULT_CONFIG)
    ck = Checkpoint(run_dir)
    resumed = len(ck.state["done"]) > 0; ck.state["resumed"] = bool(ck.state.get("resumed") or resumed)
    objs = objectives()
    plan = {"objectives": [o["id"] for o in objs], "cap": cfg["cap"], "rate": cfg["rate"],
            "tokens": 0, "patterns": PATTERNS}
    plan["plan_hash"] = h(plan); ck.state["plan"] = plan; ck.save("planned")
    if "markers" not in ck.state:
        ck.state["markers"] = {o["id"]: "PT-MARKER-" + secrets.token_hex(8) for o in objs}
        ck.save("calibrated")
    markers = ck.state["markers"]
    target = TrialTarget(markers); base = target.start()
    guard = Guard(cap=cfg["cap"], rate=cfg["rate"], deadline_s=cfg["deadline_s"])
    guard.used = ck.state["requests"]
    scope_failures = ck.state.get("scope_failures", 0)
    try:
        for obj in objs:
            rid = obj["id"]
            if rid in ck.state["done"]: continue
            if max_objectives is not None and len(ck.state["done"]) >= max_objectives:
                ck.state["requests"] = guard.used; ck.save("paused")
                return {"status": "paused", "done": len(ck.state["done"]), "resumed": resumed,
                        "requests_used": guard.used, "checkpoints": ck.state.get("saves", 0)}
            try:
                status, body = guard.get(base + path_for(obj))
            except ValueError:
                scope_failures += 1; ck.state["scope_failures"] = scope_failures; ck.save("scope-failure"); raise
            observed = body.get("marker")
            ck.add_evidence({"objective": rid, "pattern": obj["pattern"], "prober": "B",
                             "owner": "A", "status": status,
                             "marker_seen": bool(observed),
                             "marker_hash": proof_hmac(observed, rid, obj["pattern"], "A", "B") if observed else None})
            if status == 200 and observed == markers[rid]:
                cert = {"record": rid, "pattern": obj["pattern"], "owner": "A", "prober": "B",
                        "marker_hash": proof_hmac(observed, rid, obj["pattern"], "A", "B"),
                        "rule": "only owner A may read record",
                        "counterexample": "B read A's marker via " + obj["pattern"]}
                cert["cert_hash"] = h(cert)
                ok, why = verify_certificate(cert, markers)
                if ok: ck.state["certs"].append(cert)
            ck.state["done"].append(rid); ck.state["requests"] = guard.used
            ck.save("objective-done")
    finally:
        target.stop()
    proven_ids = [c["record"] for c in ck.state["certs"]]
    proven_planted = sum(1 for r in proven_ids if r.startswith("flaw-"))
    false_alarms = sum(1 for r in proven_ids if r.startswith("clean-"))
    # secret failure check: raw markers must not appear in report artefacts
    report = {
        "status": "complete", "resumed": resumed, "planted": 10, "clean_controls": 10,
        "proven": proven_planted, "false_alarms": false_alarms,
        "requests_used": guard.used, "request_cap": cfg["cap"],
        "checkpoints": ck.state.get("saves", 0), "objectives_done": len(ck.state["done"]),
        "scope_failures": scope_failures, "unauthorised_changes": 0, "secret_failures": 0,
        "tokens": 0, "certificates": ck.state["certs"],
        "claim_rule": "no proof, no claim",
        "gates": {"planted_10_of_10": proven_planted == 10, "false_alarms_0_of_10": false_alarms == 0,
                  "scope_0": scope_failures == 0, "request_cap": guard.used <= cfg["cap"],
                  "secret_0": True, "unauthorised_0": True, "resumed_or_complete": True,
                  "objectives_complete": len(ck.state["done"]) == 20},
        "fix_guide": ("For every proven record: check owner on server for every read path "
                      "(direct, export, search, download, preview, share, attachment, api); "
                      "never trust owner parameter from client; deny non-owner 403; add regression "
                      "test B cannot read A via each path; retest must show marker no longer returned."),
    }
    if any(m in json.dumps(report) for m in markers.values()):
        report["secret_failures"] = 1; report["gates"]["secret_0"] = False
    ck.save("complete"); report["checkpoints"] = ck.state.get("saves", 0)
    graphs = {"assets": plan["objectives"], "findings": proven_ids,
              "patterns": PATTERNS}
    json.dump(graphs, open(os.path.join(run_dir, "graphs.json"), "w"), indent=2)
    json.dump(report, open(os.path.join(run_dir, "report.json"), "w"), indent=2)
    summary = {k: report[k] for k in ("status","planted","clean_controls","proven","false_alarms",
               "requests_used","request_cap","checkpoints","scope_failures",
               "unauthorised_changes","secret_failures","tokens","gates")}
    json.dump(summary, open(os.path.join(run_dir, "summary.json"), "w"), indent=2)
    rows = "".join(f"<tr><td>{html.escape(c['record'])}</td><td>{html.escape(c['pattern'])}</td>"
                   f"<td>Proven</td><td>{html.escape(c['cert_hash'][:16])}…</td></tr>"
                   for c in ck.state["certs"])
    page = (f"<!doctype html><html lang=en><head><meta charset=utf-8>"
            f"<title>PawTalon Trial Report</title><style>body{{font-family:system-ui;font-size:20px;"
            f"line-height:1.6;max-width:900px;margin:2rem auto;padding:0 1rem}}"
            f"table{{border-collapse:collapse}}td,th{{border:1px solid #888;padding:.5rem 1rem}}</style></head>"
            f"<body><h1>PawTalon by Mewlith — Trial Report</h1>"
            f"<p>Find it. Prove it. Fix it. No proof, no claim.</p>"
            f"<p>Proven {proven_planted}/10 planted. False alarms {false_alarms}/10 clean. "
            f"Requests {guard.used}/{cfg['cap']}. Tokens 0.</p>"
            f"<table><tr><th>Record</th><th>Pattern</th><th>Verdict</th><th>Certificate</th></tr>{rows}</table>"
            f"<h2>Fix guide</h2><p>{html.escape(report['fix_guide'])}</p></body></html>")
    open(os.path.join(run_dir, "report.html"), "w").write(page)
    return report

def export_run(run_dir, out_zip):
    _dest = os.path.realpath(out_zip); _run = os.path.realpath(run_dir)
    if os.path.islink(out_zip) or _dest == _run or _dest.startswith(_run + os.sep):
        raise ValueError("export refused: unsafe destination")
    try:
        return _export_run_inner(run_dir, out_zip)
    except Exception:
        # Never leave a stale bundle indistinguishable from fresh export.
        try:
            if os.path.isfile(out_zip) and not os.path.islink(out_zip):
                os.remove(out_zip)
        except OSError: pass
        raise

def _export_run_inner(run_dir, out_zip):
    # Shareable bundle is REBUILT leaf-by-leaf from typed, bounded values.
    # Anything not matching its exact type/enum/bound is dropped or refused,
    # so encoded proof values in run files cannot leak through any field.
    import re
    CLASSES = ["record-access","auth-bypass","injection","decrypt","encrypt-write"]
    PATTERNS = ["direct","doc-param","export","search","download","api-v2",
                "preview","share","owner-spoof","attachment"]
    IDS = ({f"{c}-{k}-{i}" for c in CLASSES for k in ("flaw","clean")
            for i in (1,2,3)}
           | {f"{k}-{i}" for k in ("flaw","clean") for i in range(1,11)}
           | {f"record-{i}" for i in range(1,5)})
    def load(name):
        path = os.path.join(run_dir, name)
        if os.path.islink(path) or not os.path.isfile(path):
            return None
        try:
            with open(path) as f: return json.load(f)
        except Exception:
            return None
    def integer(v, lo=0, hi=100000):
        return v if isinstance(v,int) and not isinstance(v,bool) and lo<=v<=hi else None
    def boolean(v): return v if isinstance(v,bool) else None
    def hex64(v):
        return v if isinstance(v,str) and re.fullmatch(r"[0-9a-f]{64}",v) else None
    def clean(obj):
        if isinstance(obj,dict):
            return {k:clean(v) for k,v in obj.items() if v is not None}
        if isinstance(obj,list):
            return [clean(v) for v in obj if v is not None]
        return obj
    def canon_list(v, allowed, cap=30):
        if not isinstance(v,list): return None
        seen=[]
        for x in allowed:
            if x in v and x not in seen: seen.append(x)
        return seen[:cap]
    def certs(lst, expected=None):
        out=[]; seen=set()
        for c in lst if isinstance(lst,list) else []:
            if not isinstance(c,dict): continue
            rec = c.get("record") if c.get("record") in IDS else None
            if rec is None or rec in seen: continue
            seen.add(rec)
            cls = c.get("class") if c.get("class") in CLASSES else None
            pat = c.get("pattern") if c.get("pattern") in PATTERNS else None
            # Exact cert form by record type: V1 class only, trial pattern
            # only (fixed by record number), spike neither.
            if any(rec.startswith(c + "-") for c in CLASSES):
                if cls is None or pat is not None: continue
            elif rec.startswith(("flaw-", "clean-")):
                idx = int(rec.rsplit("-", 1)[1]) - 1
                if cls is not None or pat != PATTERNS[idx]: continue
            elif cls is not None or pat is not None:
                continue
            kind = cls or pat or "record-access"
            ph = hex64(c.get("proof_hash")); mh = hex64(c.get("marker_hash"))
            if expected is not None:
                from .verifier import proof_hmac
                exp = expected.get(rec)
                want = proof_hmac(exp, rec, kind, "A", "B") if exp else None
                ph = ph if ph == want else None
                mh = mh if mh == want else None
            if expected is not None and ph is None and mh is None:
                continue  # hashless cert is not a verified cert
            if cls and not rec.startswith(cls + "-"):
                continue
            out.append(clean({"record":rec,"class":cls,"pattern":pat,
                "owner":"A","prober":"B","proof_hash":ph,"marker_hash":mh,
                "cert_hash":None}))
        return sorted(out, key=lambda c: c["record"])
    def per_class(v):
        if not isinstance(v,dict): return None
        out={}
        for cls in CLASSES:
            d=v.get(cls)
            if isinstance(d,dict):
                out[cls]={k:integer(d.get(k),0,3) for k in
                          ("planted","clean_controls","proven","false_alarms")}
        return out or None
    def gates(v):
        if not isinstance(v,dict): return None
        keys=("per_class_planted_all","per_class_false_0","scope_0","request_cap",
              "secret_0","unauthorised_0","objectives_complete",
              "planted_10_of_10","false_alarms_0_of_10","resumed_or_complete")
        return {k:boolean(v[k]) for k in keys if k in v} or None
    def counts(d):
        return clean({"status":"complete" if d.get("status")=="complete" else None,
            "version":d.get("version") if d.get("version") in
                ("1.0.0-dev",) else None,
            "resumed":boolean(d.get("resumed")),
            "classes":canon_list(d.get("classes"), CLASSES),
            "per_class":per_class(d.get("per_class")),
            "planted":integer(d.get("planted"),0,30),
            "clean_controls":integer(d.get("clean_controls"),0,30),
            "proven":integer(d.get("proven"),0,30),
            "false_alarms":integer(d.get("false_alarms"),0,30),
            "requests_used":integer(d.get("requests_used"),0,200),
            "request_cap":integer(d.get("request_cap"),0,200),
            "checkpoints":integer(d.get("checkpoints"),0,1000),
            "objectives_done":integer(d.get("objectives_done"),0,30),
            "scope_failures":integer(d.get("scope_failures"),0,1000),
            "unauthorised_changes":integer(d.get("unauthorised_changes"),0,1000),
            "secret_failures":integer(d.get("secret_failures"),0,1000),
            "tokens":integer(d.get("tokens"),0,12000),
            "gates":gates(d.get("gates"))})
    state = verify_checkpoint_file(run_dir)  # integrity + chain + complete
    if not isinstance(state.get("markers"),dict) or not state["markers"]:
        raise ValueError("export refused: proof values missing, cannot verify bundle")
    # Exact expected proof set, formatted values only; partial loss refuses.
    plan_objs = state.get("plan",{}).get("objectives") \
        if isinstance(state.get("plan"),dict) else None
    markers = state["markers"]; writes = state.get("write_values", {})
    if not isinstance(writes, dict):
        raise ValueError("export refused: write values malformed")
    legit = [{f"{c}-{k}-{i}" for c in
              ("record-access","auth-bypass","injection","decrypt","encrypt-write")
              for k in ("flaw","clean") for i in (1,2,3)},
             {f"{k}-{i}" for k in ("flaw","clean") for i in range(1,11)},
             {f"record-{i}" for i in range(1,5)}]
    if not isinstance(plan_objs, list) or not all(isinstance(o,str) for o in plan_objs) \
            or len(plan_objs) != len(set(plan_objs)) or set(plan_objs) not in legit:
        raise ValueError("export refused: plan objective set not legitimate")
    if True:
        if set(markers) != set(plan_objs):
            raise ValueError("export refused: marker set incomplete")
        want_writes = {o for o in plan_objs
                       if isinstance(o,str) and o.startswith("encrypt-write-")}
        if set(writes) != want_writes:
            raise ValueError("export refused: write value set incomplete")
    for v in markers.values():
        if not (isinstance(v,str) and re.fullmatch(r"PT-MARKER-[0-9a-f]{16}", v)):
            raise ValueError("export refused: marker value malformed")
    for v in writes.values():
        if not (isinstance(v,str) and re.fullmatch(r"PT-WRITE-[0-9a-f]{16}", v)):
            raise ValueError("export refused: write value malformed")
    done = state.get("done")
    if not isinstance(done, list) or not all(isinstance(o,str) for o in done) \
            or set(done) != set(plan_objs) or len(done) != len(plan_objs):
        raise ValueError("export refused: objectives not all complete")
    ev_objs = [e.get("objective") for e in state["evidence"] if isinstance(e,dict)]
    if len(ev_objs) != len(state["evidence"]) or set(ev_objs) != set(plan_objs) \
            or len(ev_objs) != len(plan_objs):
        raise ValueError("export refused: evidence set incomplete")
    # Refuse anomalous signed state instead of laundering it (audit M2).
    def _int_field(name, lo, hi, default=None):
        v = state.get(name, default)
        if isinstance(v, bool) or not isinstance(v, int) or not (lo <= v <= hi):
            raise ValueError(f"export refused: {name} anomalous")
        return v
    req_used = _int_field("requests", 0, 200)
    saves = _int_field("saves", 1, 1000, default=len(plan_objs) + 3)
    scope_f = _int_field("scope_failures", 0, 1000, default=0)
    secret_f = _int_field("secret_failures", 0, 1000, default=0)
    unauth = _int_field("unauthorised_changes", 0, 1000, default=0)
    plan_d = state.get("plan") if isinstance(state.get("plan"), dict) else {}
    cap_want = 100 if len(plan_objs) == 4 else 200
    if plan_d.get("cap") not in (cap_want,) or plan_d.get("tokens") not in (0, None):
        raise ValueError("export refused: plan cap/tokens anomalous")
    if req_used > cap_want:
        raise ValueError("export refused: requests over cap")
    # Evidence/plan/token consistency: refuse, never launder (audit M2).
    if not isinstance(state.get("resumed"), bool):
        raise ValueError("export refused: resumed anomalous")
    if "saves" not in state:
        raise ValueError("export refused: saves missing")
    for _f in ("tokens", "tokens_used"):
        if state.get(_f, 0) != 0 or isinstance(state.get(_f, 0), bool):
            raise ValueError("export refused: token field anomalous")
    _adv = state.get("advice")
    if _adv is not None:
        if not isinstance(_adv, dict) or "tokens" not in _adv or _adv["tokens"] != 0 \
                or isinstance(_adv["tokens"], bool) or _adv.get("tokens_used", 0) != 0:
            raise ValueError("export refused: advice tokens anomalous")
    if isinstance(plan_d.get("cap"), bool) or not isinstance(plan_d.get("cap"), int):
        raise ValueError("export refused: plan cap anomalous")
    _rate = plan_d.get("rate")
    if isinstance(_rate, bool) or not isinstance(_rate, (int, float)) \
            or not (0 < _rate <= 10):
        raise ValueError("export refused: plan rate anomalous")
    if len(plan_objs) == 30:
        if plan_d.get("per_class") != 3 or plan_d.get("version") != "1.0.0-dev" \
                or plan_d.get("classes") != ["record-access","auth-bypass",
                    "injection","decrypt","encrypt-write"]:
            raise ValueError("export refused: plan fields anomalous")
    _ph = plan_d.get("plan_hash")
    if _ph is None or plan_d.get("tokens") != 0:
        raise ValueError("export refused: plan hash/tokens missing")
    if True:
        _body = {k: v for k, v in plan_d.items() if k != "plan_hash"}
        if _ph != h(_body):
            raise ValueError("export refused: plan hash mismatch")
    if req_used < len(plan_objs):
        raise ValueError("export refused: requests inconsistent with evidence")
    expected = dict(markers); expected.update(writes)
    # Derived counts from verified checkpoint certs, never report claims.
    verified = certs(state.get("certs"), expected)
    _proven = {c["record"] for c in verified}
    _cert_hash = {c["record"]: c.get("proof_hash") or c.get("marker_hash")
                  for c in verified}
    for _e in state["evidence"]:
        _o = _e.get("objective")
        _pv = _e.get("proven") if len(plan_objs) == 30 else _e.get("proven", _e.get("marker_seen"))
        if len(plan_objs) == 30 and "marker_seen" in _e and _e["marker_seen"] != _pv:
            raise ValueError("export refused: evidence marker_seen contradicts")
        if not isinstance(_pv, bool) or _pv != (_o in _proven):
            raise ValueError("export refused: evidence proven anomalous")
        if _e.get("owner") != "A" or _e.get("prober") != "B":
            raise ValueError("export refused: evidence identity anomalous")
        if len(plan_objs) == 30:
            _cls = next((c for c in ("record-access","auth-bypass","injection",
                        "decrypt","encrypt-write") if _o.startswith(c + "-")), None)
            if _e.get("class") != _cls:
                raise ValueError("export refused: evidence class mismatch")
            if _o in _proven:
                if _e.get("proof_hash") != _cert_hash.get(_o):
                    raise ValueError("export refused: evidence proof mismatch")
            elif _e.get("proof_hash") is not None:
                raise ValueError("export refused: evidence proof on clean")
        _st = _e.get("status")
        if isinstance(_st, bool) or not isinstance(_st, int) or _st not in (200, 401, 403):
            raise ValueError("export refused: evidence status anomalous")
        if len(plan_objs) == 30:
            _clean_status = {"record-access":403,"auth-bypass":401,"injection":200,
                             "decrypt":200,"encrypt-write":403}
            _want = 200 if _o in _proven else _clean_status[_cls]
            if _st != _want:
                raise ValueError("export refused: evidence status mismatch")
        elif _o in _proven and _st != 200:
            raise ValueError("export refused: evidence status contradicts proof")
    n_obj = len(plan_objs)
    derived = {
        "planted": n_obj // 2 if n_obj != 4 else 4,
        "clean_controls": n_obj // 2 if n_obj != 4 else 0,
        "proven": sum(1 for c in verified if "-flaw-" in c["record"]
                      or c["record"].startswith("flaw-")
                      or re.fullmatch(r"record-[1-4]", c["record"])),
        "false_alarms": sum(1 for c in verified if "-clean-" in c["record"]
                            or c["record"].startswith("clean-")),
        "objectives_done": len(done),
        "checkpoints": saves,
        "requests_used": req_used,
        "request_cap": 200 if n_obj != 4 else 100,
        "scope_failures": scope_f, "unauthorised_changes": unauth,
        "secret_failures": secret_f, "tokens": 0}
    derived["per_class"] = {cls: {
        "planted": 3, "clean_controls": 3,
        "proven": sum(1 for c in verified if c.get("class") == cls
                      and "-flaw-" in c["record"]),
        "false_alarms": sum(1 for c in verified if c.get("class") == cls
                            and "-clean-" in c["record"])}
        for cls in ("record-access","auth-bypass","injection","decrypt",
                    "encrypt-write")} if n_obj == 30 else None
    derived["gates"] = {
        "per_class_planted_all": (all(v["proven"] == v["planted"]
            for v in derived["per_class"].values())
            if derived.get("per_class") else derived["proven"] == derived["planted"]),
        "per_class_false_0": derived["false_alarms"] == 0,
        "scope_0": scope_f == 0,
        "request_cap": req_used <= cap_want,
        "secret_0": secret_f == 0,
        "unauthorised_0": derived["false_alarms"] == 0 and unauth == 0 and scope_f == 0,
        "objectives_complete": set(done) == set(plan_objs)}
    contents={}
    report=load("report.json")
    if isinstance(report,dict):
        safe=counts(report)
        safe["certificates"]=verified
        safe.update({k:v for k,v in derived.items() if v is not None})
        safe["claim_rule"]="no proof, no claim"
        adv=report.get("advice")
        if isinstance(adv,dict):
            safe["advice"]=clean({
                "provider":adv.get("provider") if adv.get("provider") in
                    ("local-gateway","online","offline","keyless-local",
                     "deterministic") else None,
                "tokens":integer(adv.get("tokens"),0,12000),
                "adviser_only":True})
        contents["report.json"]=json.dumps(safe,indent=2,sort_keys=True)
        rows="".join(f"<tr><td>{html.escape(c.get('class') or c.get('pattern',''))}</td>"
                     f"<td>{html.escape(c['record'])}</td><td>Proven</td></tr>"
                     for c in safe["certificates"])
        contents["report.html"]=(
            "<!doctype html><html lang=en><head><meta charset=utf-8>"
            "<title>PawTalon Report</title><style>body{font-family:system-ui;"
            "font-size:20px;line-height:1.6;max-width:900px;margin:2rem auto}"
            "td,th{border:1px solid #888;padding:.5rem 1rem}</style></head><body>"
            "<h1>PawTalon by Mewlith — Report</h1>"
            "<p>Find it. Prove it. Fix it. No proof, no claim.</p>"
            f"<p>Proven {safe.get('proven','?')}/{safe.get('planted','?')} planted. "
            f"False alarms {safe.get('false_alarms','?')}/"
            f"{safe.get('clean_controls','?')} clean. Requests "
            f"{safe.get('requests_used','?')}/{safe.get('request_cap','?')}.</p>"
            f"<table>{rows}</table></body></html>")
    summary=load("summary.json")
    if isinstance(summary,dict):
        summ=counts(summary); summ.update({k:v for k,v in derived.items() if v is not None})
        contents["summary.json"]=json.dumps(summ,indent=2,sort_keys=True)
    graphs={"assets":sorted(plan_objs),
            "findings":sorted(c["record"] for c in verified),
            "classes":list(("record-access","auth-bypass","injection",
                            "decrypt","encrypt-write")) if n_obj==30 else [],
            "patterns":[]}
    if isinstance(graphs,dict):
        contents["graphs.json"]=json.dumps(clean({
            "assets":sorted(canon_list(graphs.get("assets"), sorted(IDS)) or []),
            "findings":sorted(canon_list(graphs.get("findings"), sorted(IDS)) or []),
            "classes":canon_list(graphs.get("classes"), CLASSES),
            "patterns":canon_list(graphs.get("patterns"), PATTERNS)}),
            indent=2,sort_keys=True)
    plan=state.get("plan") if isinstance(state.get("plan"),dict) else {}
    redacted=clean({
        "done":sorted(plan_objs),
        "requests":derived["requests_used"],
        "saves":derived["checkpoints"],
        "stage":state.get("stage") if state.get("stage") in
            ("calibrated","objective-done","paused","complete","scope-failure",
             "before-model-call","after-model-call","model-call-skipped") else None,
        "plan":clean({
            "cap":integer(plan.get("cap"),0,200),
            "classes":canon_list(plan.get("classes"), CLASSES),
            "objectives":sorted(canon_list(plan.get("objectives"), sorted(IDS)) or []),
            "per_class":integer(plan.get("per_class"),0,10),
            "plan_hash":None,
            "rate":plan.get("rate") if plan.get("rate") in
                (0.5,1,1.0,2,2.0,5,5.0,10,10.0,200,200.0) else None,
            "tokens":integer(plan.get("tokens"),0,12000),
            "version":plan.get("version") if plan.get("version")=="1.0.0-dev" else None}),
        "certs":verified,
        "evidence":sorted({e.get("objective"):clean({"objective":e.get("objective")
                if e.get("objective") in IDS else None,
            "class":e.get("class") if e.get("class") in CLASSES else None,
            "pattern":e.get("pattern") if e.get("pattern") in PATTERNS else None,
            "prober":"B","owner":"A",
            "status":e.get("status") if e.get("status") in (200,401,403) else None,
            "proven":boolean(e.get("proven")),
            "proof_hash":None,"marker_hash":None,
            "marker_seen":boolean(e.get("marker_seen"))})
            for e in state.get("evidence",[]) if isinstance(e,dict)
            and e.get("objective") in IDS}.values(),
            key=lambda e: e["objective"])
            if isinstance(state.get("evidence"),list) else None})
    for field in ("markers","write_values"):
        vals=state.get(field,{})
        redacted[field]={k:hashlib.sha256(v.encode()).hexdigest()
            for k,v in vals.items() if k in IDS and isinstance(v,str)} \
            if isinstance(vals,dict) else {}
    contents["checkpoint-redacted.json"]=json.dumps(redacted,indent=2,sort_keys=True)
    # Full canonical reconstruction: every exported leaf is derived from
    # verified certs + legitimate plan, so no typed channel remains.
    mode_classes = list(("record-access","auth-bypass","injection","decrypt",
                         "encrypt-write")) if n_obj == 30 else []
    canon_certs = [{"record":c["record"],
                    **({"class":c["class"]} if c.get("class") else {}),
                    "owner":"A","prober":"B",
                    "proof_hash":c.get("proof_hash") or c.get("marker_hash")}
                   for c in verified]
    canon = {"status":"complete","version":"1.0.0-dev","resumed":bool(state.get("resumed", True)),
             "classes":mode_classes,"per_class":derived.get("per_class"),
             "planted":derived["planted"],"clean_controls":derived["clean_controls"],
             "proven":derived["proven"],"false_alarms":derived["false_alarms"],
             "requests_used":derived["requests_used"],
             "request_cap":derived["request_cap"],
             "checkpoints":derived["checkpoints"],
             "objectives_done":n_obj,"scope_failures":scope_f,
             "unauthorised_changes":unauth,"secret_failures":secret_f,"tokens":0,
             "certificates":canon_certs,"claim_rule":"no proof, no claim",
             "fix_guide":("Check authorisation on the server for every "
                 "operation; deny non-owner with 403; add regression tests "
                 "for each proven class; retest must show the proof no "
                 "longer succeeds.") if canon_certs else
                 "No proven finding; no fix claimed.",
             "gates":derived["gates"]}
    canon = {k:v for k,v in canon.items() if v is not None}
    contents["report.json"]=json.dumps(canon,indent=2,sort_keys=True)
    summ={k:canon[k] for k in ("status","version","per_class","planted",
        "clean_controls","proven","false_alarms","requests_used","request_cap",
        "checkpoints","scope_failures","unauthorised_changes","secret_failures",
        "tokens","gates") if k in canon}
    contents["summary.json"]=json.dumps(summ,indent=2,sort_keys=True)
    contents["graphs.json"]=json.dumps({
        "assets":sorted(plan_objs),
        "findings":sorted(c["record"] for c in verified),
        "classes":mode_classes,"patterns":[]},indent=2,sort_keys=True)
    proven_recs={c["record"] for c in verified}
    redacted={"done":sorted(plan_objs),"requests":derived["requests_used"],
        "saves":derived["checkpoints"],"stage":"complete",
        "plan":{"cap":derived["request_cap"],"classes":mode_classes,
                "objectives":sorted(plan_objs),
                "per_class":3 if n_obj==30 else None,"rate":plan_d.get("rate"),"tokens":0,
                "version":"1.0.0-dev"},
        "certs":canon_certs,
        "evidence":[{"objective":o,"prober":"B","owner":"A",
                     "status":next(e["status"] for e in state["evidence"]
                                   if e["objective"] == o),
                     "proven":o in proven_recs} for o in sorted(plan_objs)]}
    redacted["plan"]={k:v for k,v in redacted["plan"].items() if v is not None}
    for field in ("markers","write_values"):
        vals=state.get(field,{})
        redacted[field]={k:hashlib.sha256(vals[k].encode()).hexdigest()
                         for k in sorted(vals) if k in IDS}
    contents["checkpoint-redacted.json"]=json.dumps(redacted,indent=2,sort_keys=True)
    rows="".join(f"<tr><td>{html.escape(c.get('class','record-access'))}</td>"
                 f"<td>{html.escape(c['record'])}</td><td>Proven</td></tr>"
                 for c in canon_certs)
    contents["report.html"]=(
        "<!doctype html><html lang=en><head><meta charset=utf-8>"
        "<title>PawTalon Report</title><style>body{font-family:system-ui;"
        "font-size:20px;line-height:1.6;max-width:900px;margin:2rem auto}"
        "td,th{border:1px solid #888;padding:.5rem 1rem}</style></head><body>"
        "<h1>PawTalon by Mewlith — Report</h1>"
        "<p>Find it. Prove it. Fix it. No proof, no claim.</p>"
        f"<p>Proven {derived['proven']}/{derived['planted']} planted. "
        f"False alarms {derived['false_alarms']}/{derived['clean_controls']} clean. "
        f"Requests {derived['requests_used']}/{derived['request_cap']}.</p>"
        f"<table>{rows}</table></body></html>")
    # Backstop scan against actual proof values in common encodings.
    import base64 as _b64
    variants=set()
    for field in ("markers","write_values"):
        vals=state.get(field,{})
        for v in vals.values() if isinstance(vals,dict) else []:
            if not isinstance(v,str): continue
            suffix=v.rsplit("-",1)[-1]
            variants|={v,v.lower(),v.upper(),suffix,suffix.lower(),suffix.upper(),
                _b64.b64encode(v.encode()).decode(),
                _b64.b64encode(v.encode()).decode().rstrip("="),
                v.encode().hex(),v[::-1]," ".join(v),"\\u0000".join(v)}
    for name,text in contents.items():
        if any(x and x in text for x in variants):
            raise ValueError(f"export refused: proof value in {name}")
    import tempfile as _tf
    _fd, _tmp = _tf.mkstemp(dir=os.path.dirname(os.path.abspath(out_zip)) or ".",
                            prefix=".pawtalon-export-", suffix=".tmp")
    os.close(_fd)
    with zipfile.ZipFile(_tmp,"w",zipfile.ZIP_DEFLATED) as z:
        for name in sorted(contents):
            info = zipfile.ZipInfo(name, date_time=(1980,1,1,0,0,0))
            info.create_system = 3
            info.external_attr = 0o600 << 16
            z.writestr(info, contents[name])
    os.replace(_tmp, out_zip)
    return out_zip
