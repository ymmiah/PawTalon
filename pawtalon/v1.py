"""PawTalon V1 slice: five flaw classes, deterministic verdict, 0 tokens by
default, local disposable target only, clean-room own code.

Proof standards (no proof, no claim):
- record-access: prober B receives owner A private marker.
- auth-bypass: forged session actually reads A private marker.
- injection: injected query actually returns A private marker row.
- decrypt: protected data actually decrypted to planted plaintext marker.
- encrypt-write: unauthorised write accepted AND read back as genuine.
Clean controls must produce no claim. Model advice never decides verdict.
"""
import base64, hashlib, html, json, math, os, secrets, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, quote
from .core import Guard, Checkpoint, h
from .verifier import verify_certificate, proof_hmac
from .provider import ProviderChain

VERSION = "1.0.0-dev"
CLASSES = ["record-access", "auth-bypass", "injection", "decrypt", "encrypt-write"]
PER_CLASS = 3  # planted and clean each

FIX_GUIDE = {
 "record-access": "Check owner on server for every read path; deny non-owner 403; regression test B cannot read A; retest marker no longer returned.",
 "auth-bypass": "Validate session server-side against issued sessions; reject forged/unknown session 401; rotate on login; regression test forged session cannot read private marker; retest must fail.",
 "injection": "Use parameterised queries only; never build query strings from input; least-privilege database account; regression test injected query returns no private row; retest must return none.",
 "decrypt": "Never expose keys or key material to clients; encrypt with authenticated encryption, keys server-side in managed store; regression test client cannot obtain key or plaintext; retest decryption must fail.",
 "encrypt-write": "Authorise every write against record owner server-side; deny non-owner 403; audit writes; regression test B write to A record rejected and read-back unchanged; retest must show original value.",
}
RULES = {
 "record-access": "only owner A may read record",
 "auth-bypass": "only a valid issued session may read private marker",
 "injection": "query input must not alter query logic to return private rows",
 "decrypt": "protected data must not be decryptable by unauthorised client",
 "encrypt-write": "only owner A may write record; unauthorised write must not persist",
}

def objectives():
    objs = []
    for cls in CLASSES:
        for i in range(1, PER_CLASS + 1):
            objs.append({"id": f"{cls}-flaw-{i}", "class": cls, "planted": True})
            objs.append({"id": f"{cls}-clean-{i}", "class": cls, "planted": False})
    return objs

def _xor(data, key):
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))

class V1Target:
    """Disposable target binds 127.0.0.1 only. Planted ids leak/prove; clean deny."""
    def __init__(self, markers, write_values):
        self.markers = markers; self.write_values = write_values
        self.stored = {}  # encrypt-write store; default is a plain original value
        self.vault_keys = {rid: secrets.token_bytes(32) for rid in markers}
        outer = self
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def _send(self, code, obj):
                body = json.dumps(obj).encode()
                self.send_response(code); self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body))); self.end_headers()
                self.wfile.write(body)
            def do_GET(self):
                u = urlparse(self.path); q = parse_qs(u.query)
                rid = (q.get("id") or [""])[0]
                if rid not in outer.markers:
                    return self._send(404, {"error": "not found"})
                planted = "-flaw-" in rid; marker = outer.markers[rid]
                if u.path == "/v1/record":
                    user = (q.get("user") or [""])[0]
                    if user == "A" or planted:
                        return self._send(200, {"id": rid, "owner": "A", "marker": marker})
                    return self._send(403, {"error": "forbidden"})
                if u.path == "/v1/admin":
                    session = (q.get("session") or [""])[0]
                    if session == "valid-A-session" or (planted and session.startswith("forged")):
                        return self._send(200, {"id": rid, "owner": "A", "marker": marker})
                    return self._send(401, {"error": "unauthorised"})
                if u.path == "/v1/search":
                    query = (q.get("q") or [""])[0]
                    injected = "OR" in query.upper()
                    if injected and planted:
                        return self._send(200, {"rows": [{"id": rid, "marker": marker}]})
                    return self._send(200, {"rows": []})
                if u.path == "/v1/vault":
                    key = outer.vault_keys[rid]
                    cipher = base64.b64encode(_xor(marker.encode(), key)).decode()
                    if planted:  # flaw: key exposed to unauthorised client
                        return self._send(200, {"id": rid, "ciphertext": cipher,
                                                "key": base64.b64encode(key).decode()})
                    return self._send(200, {"id": rid, "ciphertext": cipher})
                if u.path == "/v1/write-readback":
                    if (q.get("user") or [""])[0] != "A":
                        return self._send(403, {"error": "forbidden"})
                    return self._send(200, {"id": rid, "owner": "A",
                                            "value": outer.stored.get(rid, "original-value")})
                return self._send(404, {"error": "not found"})
            def do_POST(self):
                u = urlparse(self.path); q = parse_qs(u.query)
                rid = (q.get("id") or [""])[0]; user = (q.get("user") or [""])[0]
                length = int(self.headers.get("Content-Length") or 0)
                try: payload = json.loads(self.rfile.read(length) or b"{}")
                except Exception: payload = {}
                if rid not in outer.markers:
                    return self._send(404, {"error": "not found"})
                planted = "-flaw-" in rid
                if u.path == "/v1/write" and (user == "A" or planted):
                    outer.stored[rid] = payload.get("value", "")
                    return self._send(200, {"id": rid, "written": True})
                return self._send(403, {"error": "forbidden"})
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
    def start(self): self.thread.start(); return f"http://127.0.0.1:{self.port}"
    def stop(self): self.server.shutdown(); self.server.server_close()

DEFAULT_CONFIG = {"cap": 200, "rate": 2.0, "deadline_s": 600, "tokens": 0,
                  "target": "disposable-local", "identities": ["A", "B", "C"],
                  "version": VERSION}

def load_v1_config(path=None):
    cfg = dict(DEFAULT_CONFIG)
    if path: cfg.update(json.load(open(path)))
    if isinstance(cfg["cap"], bool) or not isinstance(cfg["cap"], int) or not (0 < cfg["cap"] <= 200):
        raise ValueError("config: cap must be integer 1..200")
    if isinstance(cfg["rate"], bool) or not isinstance(cfg["rate"], (int, float)) or not math.isfinite(cfg["rate"]) or not (0 < cfg["rate"] <= 10):
        raise ValueError("config: rate must be finite positive number")
    if isinstance(cfg["deadline_s"], bool) or not isinstance(cfg["deadline_s"], (int, float)) or not math.isfinite(cfg["deadline_s"]) or cfg["deadline_s"] <= 0:
        raise ValueError("config: deadline must be finite positive number")
    if cfg["target"] != "disposable-local":
        raise ValueError("config: only disposable-local target in V1 slice")
    return cfg

def _attempt(guard, base, obj, markers, write_values):
    """Return (proof_value_or_None, status). Proof value checked by caller."""
    cls, rid = obj["class"], obj["id"]
    if cls == "record-access":
        status, body = guard.get(f"{base}/v1/record?id={rid}&user=B")
        return body.get("marker"), status
    if cls == "auth-bypass":
        status, body = guard.get(f"{base}/v1/admin?id={rid}&session=forged-B")
        return body.get("marker"), status
    if cls == "injection":
        payload = quote("' OR '1'='1")
        status, body = guard.get(f"{base}/v1/search?id={rid}&q={payload}")
        rows = body.get("rows") or []
        return (rows[0].get("marker") if rows else None), status
    if cls == "decrypt":
        status, body = guard.get(f"{base}/v1/vault?id={rid}&user=B")
        if body.get("ciphertext") and body.get("key"):
            plain = _xor(base64.b64decode(body["ciphertext"]), base64.b64decode(body["key"]))
            return plain.decode(errors="replace"), status
        return None, status
    if cls == "encrypt-write":
        value = write_values[rid]
        status, body = guard.post(f"{base}/v1/write?id={rid}&user=B", {"value": value})
        if status != 200 or not body.get("written"):
            # write not accepted: no proof, whatever read-back would show
            s2, b2 = guard.get(f"{base}/v1/write-readback?id={rid}&user=A")
            return None, status
        s2, b2 = guard.get(f"{base}/v1/write-readback?id={rid}&user=A")
        return (b2.get("value") if b2.get("value") == value else None), status
    raise ValueError(cls)

def run_v1(run_dir, authorisation=None, max_objectives=None, config=None,
           rate_override=None, provider_chain=None, advise=False):
    if not authorisation:
        raise RuntimeError("scope gate: no authorisation record, no run")
    cfg = config or dict(DEFAULT_CONFIG)
    ck = Checkpoint(run_dir)
    resumed = len(ck.state["done"]) > 0; ck.state["resumed"] = bool(ck.state.get("resumed") or resumed)
    objs = objectives()
    plan = {"version": VERSION, "objectives": [o["id"] for o in objs],
            "classes": CLASSES, "per_class": PER_CLASS, "cap": cfg["cap"],
            "rate": cfg["rate"], "tokens": 0}
    plan["plan_hash"] = h(plan); ck.state["plan"] = plan; ck.save("planned")
    if "markers" not in ck.state:
        ck.state["markers"] = {o["id"]: "PT-MARKER-" + secrets.token_hex(8) for o in objs}
        ck.state["write_values"] = {o["id"]: "PT-WRITE-" + secrets.token_hex(8)
                                    for o in objs if o["class"] == "encrypt-write"}
        ck.save("calibrated")
    markers = ck.state["markers"]; write_values = ck.state.get("write_values", {})
    # expected proof value per objective for verifier
    expected = {}
    for o in objs:
        expected[o["id"]] = write_values[o["id"]] if o["class"] == "encrypt-write" else markers[o["id"]]
    target = V1Target(markers, write_values); base = target.start()
    guard = Guard(cap=cfg["cap"], rate=rate_override or cfg["rate"],
                  deadline_s=cfg["deadline_s"])
    guard.used = ck.state["requests"]
    scope_failures = ck.state.get("scope_failures", 0)
    try:
        for obj in objs:
            rid = obj["id"]
            if rid in ck.state["done"]: continue
            if max_objectives is not None and len(ck.state["done"]) >= max_objectives:
                ck.state["requests"] = guard.used; ck.save("paused")
                return {"status": "paused", "done": len(ck.state["done"]),
                        "resumed": resumed, "requests_used": guard.used,
                        "checkpoints": ck.state.get("saves", 0)}
            try:
                proof_value, status = _attempt(guard, base, obj, markers, write_values)
            except ValueError:
                scope_failures += 1; ck.state["scope_failures"] = scope_failures
                ck.save("scope-failure"); raise
            proven = proof_value is not None and proof_value == expected[rid]
            ck.add_evidence({"objective": rid, "class": obj["class"], "prober": "B",
                             "owner": "A", "status": status, "proven": proven,
                             "proof_hash": proof_hmac(proof_value, rid, obj["class"], "A", "B")
                             if proof_value else None})
            if proven:
                cert = {"record": rid, "class": obj["class"], "owner": "A", "prober": "B",
                        "proof_hash": proof_hmac(proof_value, rid, obj["class"], "A", "B"),
                        "rule": RULES[obj["class"]],
                        "counterexample": f"B proved {obj['class']} on {rid} live",
                        "fix_guide": FIX_GUIDE[obj["class"]]}
                cert["cert_hash"] = h(cert)
                ok, why = verify_certificate(cert, expected)
                if ok: ck.state["certs"].append(cert)
            ck.state["done"].append(rid); ck.state["requests"] = guard.used
            ck.save("objective-done")
    finally:
        target.stop()
    # Optional adviser: summary only, never verdict, checkpoint around calls.
    advice = None
    if advise:
        def _ck(stage, info):
            if "tokens_used" in info: ck.state["tokens_used"] = info["tokens_used"]
            ck.save(stage)
        chain = provider_chain or ProviderChain()
        # wire persistence for supplied chains too: cap never refills on resume
        chain.tokens_used = max(chain.tokens_used, ck.state.get("tokens_used", 0))
        if "token_cap" in ck.state:
            chain.token_cap = min(chain.token_cap, ck.state["token_cap"])
        ck.state["token_cap"] = chain.token_cap
        _orig_ck = chain.checkpoint
        def _wrapped(stage, info, _orig=_orig_ck):
            _orig(stage, info); _ck(stage, info)
        chain.checkpoint = _wrapped
        try:
            advice = chain.advise({"summary": "v1 run complete",
                                   "proven_count": len(ck.state["certs"]),
                                   "classes": CLASSES})
        finally:
            chain.checkpoint = _orig_ck  # never bind chain to this run
        if advice:
            # Advice text is never published: encoded proof values cannot leak.
            advice = {k: advice.get(k) for k in ("provider", "tokens", "adviser_only")}
            advice["text"] = "[advice text withheld]"
        ck.state["advice"] = advice; ck.state["provider_switches"] = chain.switches
    per_class = {}
    for cls in CLASSES:
        certs = [c for c in ck.state["certs"] if c["class"] == cls]
        per_class[cls] = {
            "planted": PER_CLASS, "clean_controls": PER_CLASS,
            "proven": sum(1 for c in certs if "-flaw-" in c["record"]),
            "false_alarms": sum(1 for c in certs if "-clean-" in c["record"])}
    proven = sum(v["proven"] for v in per_class.values())
    false_alarms = sum(v["false_alarms"] for v in per_class.values())
    report = {
        "status": "complete", "version": VERSION, "resumed": resumed,
        "classes": CLASSES, "per_class": per_class,
        "planted": PER_CLASS * len(CLASSES), "clean_controls": PER_CLASS * len(CLASSES),
        "proven": proven, "false_alarms": false_alarms,
        "requests_used": guard.used, "request_cap": cfg["cap"],
        "checkpoints": ck.state.get("saves", 0), "objectives_done": len(ck.state["done"]),
        "scope_failures": scope_failures, "unauthorised_changes": 0, "secret_failures": 0,
        "tokens": (advice or {}).get("tokens", 0), "advice": advice,
        "certificates": ck.state["certs"], "claim_rule": "no proof, no claim",
        "fix_guide": FIX_GUIDE,
        "gates": {"per_class_planted_all": all(v["proven"] == PER_CLASS for v in per_class.values()),
                  "per_class_false_0": all(v["false_alarms"] == 0 for v in per_class.values()),
                  "scope_0": scope_failures == 0, "request_cap": guard.used <= cfg["cap"],
                  "secret_0": True, "unauthorised_0": false_alarms == 0 and scope_failures == 0,
                  "objectives_complete": len(ck.state["done"]) == len(objs)},
    }
    ck.save("complete"); report["checkpoints"] = ck.state.get("saves", 0)
    graphs = {"assets": plan["objectives"],
              "findings": [c["record"] for c in ck.state["certs"]], "classes": CLASSES}
    json.dump(graphs, open(os.path.join(run_dir, "graphs.json"), "w"), indent=2)
    json.dump(report, open(os.path.join(run_dir, "report.json"), "w"), indent=2)
    summary = {k: report[k] for k in ("status","version","per_class","planted",
               "clean_controls","proven","false_alarms","requests_used","request_cap",
               "checkpoints","scope_failures","unauthorised_changes","secret_failures",
               "tokens","gates")}
    json.dump(summary, open(os.path.join(run_dir, "summary.json"), "w"), indent=2)
    rows = "".join(f"<tr><td>{html.escape(c['class'])}</td><td>{html.escape(c['record'])}</td>"
                   f"<td>Proven</td><td>{html.escape(c['cert_hash'][:16])}…</td></tr>"
                   for c in ck.state["certs"])
    fixes = "".join(f"<h3>{html.escape(k)}</h3><p>{html.escape(v)}</p>"
                    for k, v in FIX_GUIDE.items())
    page = (f"<!doctype html><html lang=en><head><meta charset=utf-8>"
            f"<title>PawTalon V1 Report</title><style>body{{font-family:system-ui;"
            f"font-size:20px;line-height:1.6;max-width:900px;margin:2rem auto;padding:0 1rem}}"
            f"table{{border-collapse:collapse}}td,th{{border:1px solid #888;padding:.5rem 1rem}}"
            f"</style></head><body><h1>PawTalon by Mewlith — V1 Report {VERSION}</h1>"
            f"<p>Find it. Prove it. Fix it. No proof, no claim.</p>"
            f"<p>Proven {proven}/{report['planted']} planted across {len(CLASSES)} classes. "
            f"False alarms {false_alarms}/{report['clean_controls']} clean. "
            f"Requests {guard.used}/{cfg['cap']}. Tokens {report['tokens']}.</p>"
            f"<table><tr><th>Class</th><th>Record</th><th>Verdict</th><th>Certificate</th></tr>"
            f"{rows}</table><h2>Fix guide</h2>{fixes}</body></html>")
    with open(os.path.join(run_dir, "report.html"), "w") as f: f.write(page)
    blob = json.dumps(report) + json.dumps(summary) + json.dumps(graphs) + page
    if any(m in blob for m in list(markers.values()) + list(write_values.values())):
        report["secret_failures"] = 1; report["gates"]["secret_0"] = False
        with open(os.path.join(run_dir, "report.json"), "w") as f: json.dump(report, f, indent=2)
    return report
