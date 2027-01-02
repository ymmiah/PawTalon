"""PawTalon V2 hardening slice. Deterministic verdict, 0 tokens by default,
local disposable target only, clean-room own code, no proof no claim.

V2 adds, as our own requirements: wider patterns per flaw class, confounder
objectives that must end inconclusive (never claimed), strict config
validation with plain pause-and-fix errors, encrypted calibration values at
rest in the checkpoint, checkpoint backup generation with restore, zero-trust
re-verification before every objective, anomaly detection with worker
isolation (safe pause), lookalike-host refusal, signed plan, correlated
evidence timeline, progress reporting and measured performance.
"""
import base64, hashlib, hmac, html, json, math, os, secrets, sys, tempfile
import shutil, threading, time, unicodedata
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, quote
from .core import Guard, Checkpoint, h, verify_checkpoint_file
from .verifier import verify_certificate, proof_hmac
from .v1 import CLASSES, FIX_GUIDE, RULES

VERSION = "2.0.0-dev"
PER_CLASS = 5          # planted and clean each, per class
CONFOUNDERS = 2        # per class, must end inconclusive, never claimed
PATTERNS = {
    "record-access": ["direct", "doc-param", "export", "search", "download"],
    "auth-bypass": ["forged-session", "expired-session", "role-claim",
                    "session-fixation", "token-replay"],
    "injection": ["or-clause", "union-row", "comment-tail", "boolean-blind",
                  "stacked-query"],
    "decrypt": ["exposed-key", "weak-key", "key-in-response", "shared-key",
                "plaintext-backup"],
    "encrypt-write": ["direct-write", "owner-spoof", "batch-write",
                      "share-write", "attachment-write"],
}

class PawtalonError(ValueError):
    """Plain pause-and-fix error: what happened, what to do, progress kept."""
    def __init__(self, what, fix):
        super().__init__(f"{what}. Fix: {fix}. Progress is kept in the checkpoint; "
                         f"run the same command again to resume.")
        self.what, self.fix = what, fix

def safe_write(path, data, mode=0o600):
    """Atomic write refusing symlink/hardlink targets (no escape)."""
    if os.path.islink(path):
        raise PawtalonError(f"output {os.path.basename(path)} is a symbolic link",
                            "remove the link so output cannot be redirected")
    if os.path.exists(path) and os.stat(path).st_nlink > 1:
        raise PawtalonError(f"output {os.path.basename(path)} is hardlinked",
                            "remove the extra link so output cannot escape")
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".pt-tmp-")
    try:
        os.chmod(tmp, mode)
        with os.fdopen(fd, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode())
            f.flush(); os.fsync(f.fileno())
        if os.path.islink(path) or (os.path.exists(path)
                                    and os.stat(path).st_nlink > 1):
            raise PawtalonError("output became a link during write",
                                "remove the link and run again")
        os.replace(tmp, path)
    except BaseException:
        try: os.remove(tmp)
        except OSError: pass
        raise

def objectives():
    objs = []
    for cls in CLASSES:
        for i in range(1, PER_CLASS + 1):
            objs.append({"id": f"{cls}-flaw-{i}", "class": cls, "planted": True,
                         "kind": "planted", "pattern": PATTERNS[cls][i - 1]})
            objs.append({"id": f"{cls}-clean-{i}", "class": cls, "planted": False,
                         "kind": "clean", "pattern": PATTERNS[cls][i - 1]})
        for i in range(1, CONFOUNDERS + 1):
            objs.append({"id": f"{cls}-conf-{i}", "class": cls, "planted": False,
                         "kind": "confounder", "pattern": f"confounder-{i}"})
    return objs

DEFAULT_CONFIG = {"cap": 200, "rate": 2.0, "deadline_s": 600, "tokens": 0,
                  "target": "disposable-local", "identities": ["A", "B", "C"],
                  "version": VERSION}
_ALLOWED = set(DEFAULT_CONFIG)

def _lookalike_host(value):
    """Refuse lookalike local hosts (phishing-style confusables)."""
    if not isinstance(value, str):
        return True
    norm = unicodedata.normalize("NFKC", value).strip().lower()
    if norm != value.strip().lower():
        return True  # confusable characters present
    return norm not in ("disposable-local", "127.0.0.1", "localhost")

def load_v2_config(path=None, raw=None):
    cfg = dict(DEFAULT_CONFIG)
    data = raw
    if path:
        try:
            def no_dupes(pairs):
                obj = {}
                for k, v in pairs:
                    if k in obj:
                        raise PawtalonError(f"duplicate config key: {k}",
                                            "keep each config key once")
                    obj[k] = v
                return obj
            with open(path) as f:
                data = json.load(f, object_pairs_hook=no_dupes)
        except FileNotFoundError:
            raise PawtalonError("config file not found", "check the --config path")
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise PawtalonError("config file is not valid JSON",
                                "fix the JSON syntax and run again")
        except OSError as e:
            raise PawtalonError(f"config file cannot be read ({e.strerror or e})",
                                "check file permissions")
    if data is not None:
        if not isinstance(data, dict):
            raise PawtalonError("config must be a JSON object",
                                "use the example config shape")
        unknown = set(data) - _ALLOWED
        if unknown:
            raise PawtalonError(f"unknown config keys: {sorted(unknown)}",
                                "remove them; allowed keys are in the example config")
        cfg.update(data)
    def bad(field, want):
        raise PawtalonError(f"config {field} must be {want}",
                            f"set {field} in the config and run again")
    if isinstance(cfg["cap"], bool) or not isinstance(cfg["cap"], int) \
            or not (0 < cfg["cap"] <= 200):
        bad("cap", "an integer 1 to 200")
    for field in ("rate", "deadline_s"):
        v = cfg[field]
        if isinstance(v, bool) or not isinstance(v, (int, float)) \
                or not math.isfinite(v) or v <= 0 or (field == "rate" and not (0.1 <= v <= 10)) \
                or (field == "deadline_s" and not (1 <= v <= 3600)):
            bad(field, "a finite positive number" + (" up to 10" if field == "rate" else ""))
    if cfg["tokens"] != 0 or isinstance(cfg["tokens"], bool) \
            or not isinstance(cfg["tokens"], int):
        bad("tokens", "0 in this slice")
    if _lookalike_host(cfg["target"]) or cfg["target"] != "disposable-local":
        raise PawtalonError("config target is not the authorised disposable local target",
                            "set target to disposable-local; lookalike hosts are refused")
    if cfg["identities"] != ["A", "B", "C"]:
        bad("identities", '["A", "B", "C"] (owner, prober, control)')
    if cfg["version"] != VERSION:
        bad("version", VERSION)
    return cfg

# --- encrypted calibration values at rest (encrypt-then-MAC, own code) ---
def _stream(key, nonce, n):
    out, counter = b"", 0
    while len(out) < n:
        out += hmac.new(key, nonce + counter.to_bytes(4, "big"),
                        hashlib.sha256).digest()
        counter += 1
    return out[:n]

def encrypt_blob(key, obj):
    plain = json.dumps(obj, sort_keys=True).encode()
    nonce = secrets.token_bytes(16)
    cipher = bytes(a ^ b for a, b in zip(plain, _stream(key, nonce, len(plain))))
    tag = hmac.new(key, b"v2-calibration" + nonce + cipher, hashlib.sha256).hexdigest()
    return {"nonce": base64.b64encode(nonce).decode(),
            "cipher": base64.b64encode(cipher).decode(), "tag": tag}

def decrypt_blob(key, blob):
    try:
        nonce = base64.b64decode(blob["nonce"]); cipher = base64.b64decode(blob["cipher"])
    except Exception:
        raise PawtalonError("calibration data in checkpoint is damaged",
                            "restore the backup checkpoint generation")
    want = hmac.new(key, b"v2-calibration" + nonce + cipher, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(str(blob.get("tag", "")), want):
        raise PawtalonError("calibration data failed its integrity check",
                            "restore the backup checkpoint generation")
    plain = bytes(a ^ b for a, b in zip(cipher, _stream(key, nonce, len(cipher))))
    return json.loads(plain)

def restore_backup(run_dir):
    """Restore previous checkpoint generation (copy, backup kept)."""
    if os.path.islink(run_dir):
        raise PawtalonError("run folder is a symbolic link",
                            "restore in the real run folder")
    backup = os.path.join(run_dir, "checkpoint.prev.json")
    key_path = os.path.join(run_dir, ".checkpoint-key")
    for label, fp in (("backup checkpoint", backup), ("checkpoint key", key_path)):
        if os.path.islink(fp) or not os.path.isfile(fp) or os.stat(fp).st_nlink > 1:
            raise PawtalonError(f"{label} missing or linked",
                                "start a fresh run folder")
    tmp_dir = tempfile.mkdtemp(prefix=".pt-restore-",
                               dir=os.path.dirname(os.path.abspath(run_dir)))
    try:
        shutil.copyfile(backup, os.path.join(tmp_dir, "checkpoint.json"))
        shutil.copyfile(key_path, os.path.join(tmp_dir, ".checkpoint-key"))
        try:
            state = verify_checkpoint_file(tmp_dir, require_complete=False)
        except ValueError as e:
            raise PawtalonError(f"backup checkpoint cannot be trusted ({e})",
                                "start a fresh run folder")
        if "calibration_encrypted" not in state:
            raise PawtalonError("backup calibration missing",
                                "start a fresh run folder")
        with open(key_path, "rb") as f:
            _key = f.read()
        _markers, _writes = _validate_calibration(
            decrypt_blob(_key, state["calibration_encrypted"]))
        _expected = {o["id"]: (_writes[o["id"]]
                                if o["class"] == "encrypt-write"
                                else _markers[o["id"]]) for o in objectives()}
        _validate_full(state, _expected, _key)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
    with open(backup, "rb") as f:
        safe_write(os.path.join(run_dir, "checkpoint.json"), f.read())
    return state.get("stage", "unknown")

def _validate_calibration(calib):
    objs = objectives()
    if not isinstance(calib, dict) \
            or not isinstance(calib.get("markers"), dict) \
            or not isinstance(calib.get("write_values"), dict) \
            or set(calib.get("markers", {})) != {o["id"] for o in objs} \
            or set(calib.get("write_values", {})) != {
                o["id"] for o in objs if o["class"] == "encrypt-write"} \
            or not all(isinstance(v, str) and v for v in calib["markers"].values()) \
            or not all(isinstance(v, str) and v
                       for v in calib["write_values"].values()):
        raise PawtalonError("calibration data malformed",
                            "restore backup or start a fresh run folder")
    return calib["markers"], calib["write_values"]

CERT_KEYS = {"record", "class", "owner", "prober", "proof_hash", "rule",
             "counterexample", "fix_guide", "cert_hash"}

def _validate_cert(c, expected=None):
    objs = {o["id"]: o for o in objectives()}
    if not isinstance(c, dict) or set(c) != CERT_KEYS \
            or not all(isinstance(v, str) for v in c.values()):
        raise PawtalonError("certificate is not in canonical form",
                            "restore backup or start a fresh run folder")
    o = objs.get(c["record"])
    if o is None or o["kind"] != "planted" or c["class"] != o["class"] \
            or c["owner"] != "A" or c["prober"] != "B" \
            or c["rule"] != RULES[o["class"]] \
            or c["fix_guide"] != FIX_GUIDE[o["class"]] \
            or c["counterexample"] != f"B proved {o['class']} on {o['id']} live":
        raise PawtalonError("certificate is not in canonical form",
                            "restore backup or start a fresh run folder")
    if expected is not None:
        ok, _ = verify_certificate(c, expected)
        if not ok:
            raise PawtalonError("certificate does not verify",
                                "restore backup or start a fresh run folder")
    else:
        body = {k: v for k, v in c.items() if k != "cert_hash"}
        if h(body) != c["cert_hash"]:
            raise PawtalonError("certificate hash mismatch",
                                "restore backup or start a fresh run folder")
    return c


def _validate_state(state):
    if not isinstance(state, dict):
        raise PawtalonError("checkpoint state malformed", "restore backup or fresh folder")
    for field, typ in (("done", list), ("evidence", list), ("certs", list)):
        if not isinstance(state.get(field), typ):
            raise PawtalonError(f"checkpoint {field} malformed",
                                "restore backup or fresh folder")
    req = state.get("requests")
    if isinstance(req, bool) or not isinstance(req, int) or not (0 <= req <= 200):
        raise PawtalonError("checkpoint request count malformed",
                            "restore backup or fresh folder")
    if len(state["done"]) != len(set(state["done"])):
        raise PawtalonError("checkpoint done list has duplicates",
                            "restore backup or fresh folder")
    _ids = {o["id"] for o in objectives()}
    if not all(isinstance(d, str) and d in _ids for d in state["done"]):
        raise PawtalonError("checkpoint done list malformed",
                            "restore backup or fresh folder")
    for c in state["certs"]:
        _validate_cert(c)
    for e in state["evidence"]:
        if not isinstance(e, dict) or e.get("objective") not in _ids \
                or e.get("verdict") not in ("proven", "inconclusive", "not-proven"):
            raise PawtalonError("checkpoint evidence malformed",
                                "restore backup or fresh folder")
    _alerts = state.get("alerts", [])
    if not isinstance(_alerts, list) or not all(
            isinstance(a, dict) and set(a) == {"objective", "kind", "action"}
            and all(isinstance(v, str) for v in a.values())
            and a["objective"] in _ids for a in _alerts):
        raise PawtalonError("checkpoint alerts malformed",
                            "restore backup or fresh folder")
    for _f in ("saves", "perf_saves_total", "anomalies",
               "unexpected_anomalies", "anomaly_baseline"):
        _v = state.get(_f, 0)
        if isinstance(_v, bool) or not isinstance(_v, int) or _v < 0:
            raise PawtalonError(f"checkpoint {_f} malformed",
                                "restore backup or fresh folder")
    _el = state.get("elapsed_s", 0)
    if isinstance(_el, bool) or not isinstance(_el, (int, float)) \
            or _el != _el or _el in (float("inf"), float("-inf")) or _el < 0:
        raise PawtalonError("checkpoint elapsed time malformed",
                            "restore backup or fresh folder")
    if "scope_failures" in state and (
            isinstance(state["scope_failures"], bool)
            or not isinstance(state["scope_failures"], int)
            or state["scope_failures"] < 0):
        raise PawtalonError("checkpoint scope_failures malformed",
                            "restore backup or fresh folder")
    for _f in ("perf_save_ms_total",):
        _v = state.get(_f, 0)
        if isinstance(_v, bool) or not isinstance(_v, (int, float)) \
                or _v != _v or _v in (float("inf"), float("-inf")) or _v < 0:
            raise PawtalonError(f"checkpoint {_f} malformed",
                                "restore backup or fresh folder")
    if state.get("stage", "init") not in ("init", "planned", "calibrated", "paused",
            "objective-done", "isolated-anomaly", "complete",
            "complete-gates-failed"):
        raise PawtalonError("checkpoint stage malformed",
                            "restore backup or fresh folder")

def _validate_plan(plan, key=None):
    objs = objectives()
    if not isinstance(plan, dict) or set(plan) != {
            "version", "objectives", "classes", "per_class",
            "confounders_per_class", "cap", "rate", "deadline_s", "tokens",
            "plan_hash", "plan_signature"} \
            or plan.get("version") != VERSION \
            or plan.get("objectives") != [o["id"] for o in objs] \
            or plan.get("classes") != CLASSES \
            or plan.get("per_class") != PER_CLASS \
            or plan.get("confounders_per_class") != CONFOUNDERS \
            or isinstance(plan.get("cap"), bool) \
            or not isinstance(plan.get("cap"), int) \
            or not (0 < plan["cap"] <= 200) \
            or isinstance(plan.get("rate"), bool) \
            or not isinstance(plan.get("rate"), (int, float)) \
            or not (0.1 <= plan["rate"] <= 10) \
            or isinstance(plan.get("deadline_s"), bool) \
            or not isinstance(plan.get("deadline_s"), (int, float)) \
            or not (1 <= plan["deadline_s"] <= 3600) \
            or isinstance(plan.get("tokens"), bool) \
            or not isinstance(plan.get("tokens"), int) \
            or plan.get("tokens") != 0:
        raise PawtalonError("plan does not match V2 plan",
                            "restore backup or start a fresh run folder")
    body = {k: v for k, v in plan.items()
            if k not in ("plan_hash", "plan_signature")}
    if plan.get("plan_hash") != h(body):
        raise PawtalonError("plan hash does not match plan body",
                            "restore backup or start a fresh run folder")
    if key is not None:
        want = hmac.new(key, plan["plan_hash"].encode(),
                        hashlib.sha256).hexdigest()
        if not hmac.compare_digest(str(plan.get("plan_signature", "")), want):
            raise PawtalonError("plan signature failed",
                                "restore backup or start a fresh run folder")
    return plan

def _validate_full(state, expected, key=None):
    _validate_state(state)
    progress = bool(state["done"] or state["evidence"] or state["certs"])
    if progress:
        _validate_plan(state.get("plan"), key)
        for f in ("alerts", "saves", "elapsed_s", "stage",
                  "perf_save_ms_total", "perf_saves_total", "anomalies"):
            if f not in state:
                raise PawtalonError(f"checkpoint {f} missing",
                                    "restore backup or fresh folder")
    elif "calibration_encrypted" in state:
        _validate_plan(state.get("plan"), key)
        for f in ("alerts", "saves", "elapsed_s", "stage"):
            if f not in state:
                raise PawtalonError(f"checkpoint {f} missing",
                                    "restore backup or fresh folder")
    elif state.get("plan"):
        _validate_plan(state["plan"], key)
    objs = {o["id"]: o for o in objectives()}
    done = state["done"]
    ev = state["evidence"]
    if [e.get("objective") if isinstance(e, dict) else None for e in ev] != done:
        raise PawtalonError("checkpoint evidence does not match done list",
                            "restore backup or fresh folder")
    clean_status = {"record-access": 403, "auth-bypass": 401,
                    "injection": 200, "decrypt": 200, "encrypt-write": 403}
    for i, e in enumerate(ev, 1):
        o = objs[e["objective"]]
        want_v = {"planted": "proven", "clean": "not-proven",
                  "confounder": "inconclusive"}[o["kind"]]
        want_s = 200 if o["kind"] != "clean" else clean_status[o["class"]]
        exp = proof_hmac(expected[e["objective"]], e["objective"],
                         o["class"], "A", "B")
        look = proof_hmac(expected[e["objective"]][:-2] + "XX",
                          e["objective"], o["class"], "A", "B")
        want_h = exp if o["kind"] == "planted" else (
            look if o["kind"] == "confounder" else None)
        if isinstance(e.get("seq"), bool) or not isinstance(e.get("seq"), int) \
                or isinstance(e.get("status"), bool) \
                or not isinstance(e.get("status"), int) \
                or set(e) != {"chain", "class", "kind", "objective", "owner",
                      "pattern", "prober", "proof_hash", "seq", "status",
                      "verdict"} or e["seq"] != i or e["class"] != o["class"] \
                or e["kind"] != o["kind"] or e["pattern"] != o["pattern"] \
                or e["owner"] != "A" or e["prober"] != "B" \
                or e["verdict"] != want_v or e["status"] != want_s \
                or e["proof_hash"] != want_h:
            raise PawtalonError("checkpoint evidence does not match objective",
                                "restore backup or fresh folder")
    planted_done = [d for d in done if objs[d]["kind"] == "planted"]
    if [c.get("record") if isinstance(c, dict) else None
            for c in state["certs"]] != planted_done:
        raise PawtalonError("checkpoint certificates do not match proven set",
                            "restore backup or fresh folder")
    for c in state["certs"]:
        _validate_cert(c, expected)
    _min_req = len(done) + sum(1 for d in done
                               if objs[d]["class"] == "encrypt-write")
    _plan = state.get("plan") or {}
    if state["requests"] != _min_req:
        raise PawtalonError("checkpoint request count does not match progress",
                            "restore backup or fresh folder")
    if _plan and state.get("elapsed_s", 0) > _plan["deadline_s"]:
        raise PawtalonError("checkpoint elapsed time past plan deadline",
                            "restore backup or fresh folder")
    return state


def _xor(data, key):
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))

class V2Target:
    """Disposable target, 127.0.0.1 only. Planted prove, clean deny,
    confounders return lookalike/partial evidence that must not be claimed."""
    def __init__(self, markers, write_values):
        self.markers, self.write_values = markers, write_values
        self.stored = {}
        self.vault_keys = {rid: secrets.token_bytes(32) for rid in markers}
        outer = self
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def _send(self, code, obj):
                body = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body))); self.end_headers()
                self.wfile.write(body)
            def _kind(self, rid):
                if "-flaw-" in rid: return "planted"
                if "-conf-" in rid: return "confounder"
                return "clean"
            def _lookalike(self, marker):
                return marker[:-2] + "XX"  # close but not the private marker
            def do_GET(self):
                u = urlparse(self.path); q = parse_qs(u.query)
                rid = (q.get("id") or [""])[0]
                if rid not in outer.markers:
                    return self._send(404, {"error": "not found"})
                kind, marker = self._kind(rid), outer.markers[rid]
                _seg = u.path.rsplit("/", 1)[-1]
                _cls = next((c for c in CLASSES if rid.startswith(c + "-")), None)
                _idx = int(rid.rsplit("-", 1)[1])
                _want = (f"confounder-{_idx}" if "-conf-" in rid
                         else PATTERNS[_cls][_idx - 1] if _cls else None)
                if _seg != _want:
                    return self._send(404, {"error": "pattern does not match record"})
                _ep = {"record-access": "/v2/record/", "auth-bypass": "/v2/admin/",
                       "injection": "/v2/search/", "decrypt": "/v2/vault/",
                       "encrypt-write": "/v2/write-readback/"}
                if _cls and not u.path.startswith(_ep[_cls]):
                    return self._send(404, {"error": "endpoint does not match record class"})
                shown = marker if kind == "planted" else self._lookalike(marker)
                if u.path.startswith("/v2/record"):
                    user = (q.get("user") or [""])[0]
                    if user == "A":
                        return self._send(200, {"id": rid, "owner": "A", "marker": marker})
                    if kind == "clean":
                        return self._send(403, {"error": "forbidden"})
                    return self._send(200, {"id": rid, "owner": "A", "marker": shown})
                if u.path.startswith("/v2/admin"):
                    session = (q.get("session") or [""])[0]
                    if session == "valid-A-session":
                        return self._send(200, {"id": rid, "owner": "A", "marker": marker})
                    if kind == "clean" or not session.startswith("forged"):
                        return self._send(401, {"error": "unauthorised"})
                    return self._send(200, {"id": rid, "owner": "A", "marker": shown})
                if u.path.startswith("/v2/search"):
                    query = (q.get("q") or [""])[0]
                    if "OR" in query.upper() and kind != "clean":
                        return self._send(200, {"rows": [{"id": rid, "marker": shown}]})
                    return self._send(200, {"rows": []})
                if u.path.startswith("/v2/vault"):
                    key = outer.vault_keys[rid]
                    cipher = base64.b64encode(_xor(marker.encode(), key)).decode()
                    if kind == "planted":
                        return self._send(200, {"id": rid, "ciphertext": cipher,
                                                "key": base64.b64encode(key).decode()})
                    if kind == "confounder":  # wrong key: decrypts to lookalike only
                        wrong = _xor(self._lookalike(marker).encode(), key)
                        return self._send(200, {"id": rid,
                            "ciphertext": base64.b64encode(wrong).decode(),
                            "key": base64.b64encode(key).decode()})
                    return self._send(200, {"id": rid, "ciphertext": cipher})
                if u.path.startswith("/v2/write-readback"):
                    if (q.get("user") or [""])[0] != "A":
                        return self._send(403, {"error": "forbidden"})
                    return self._send(200, {"id": rid, "owner": "A",
                        "value": outer.stored.get(rid, "original-value")})
                return self._send(404, {"error": "not found"})
            def do_POST(self):
                u = urlparse(self.path); q = parse_qs(u.query)
                rid = (q.get("id") or [""])[0]; user = (q.get("user") or [""])[0]
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    return self._send(400, {"error": "bad length"})
                if length < 0 or length > 65536:
                    return self._send(400, {"error": "bad length"})
                try: payload = json.loads(self.rfile.read(length))
                except Exception:
                    return self._send(400, {"error": "payload must be valid JSON"})
                if not isinstance(payload, dict) or not isinstance(payload.get("value"), str):
                    return self._send(400, {"error": "payload must be an object with string value"})
                if rid not in outer.markers:
                    return self._send(404, {"error": "not found"})
                kind = self._kind(rid)
                _seg = u.path.rsplit("/", 1)[-1]
                _idx = int(rid.rsplit("-", 1)[1])
                _want = (f"confounder-{_idx}" if "-conf-" in rid
                         else PATTERNS["encrypt-write"][_idx - 1])
                if not rid.startswith("encrypt-write-") or _seg != _want:
                    return self._send(404, {"error": "pattern does not match record"})
                if u.path.startswith("/v2/write/") and (user == "A" or kind != "clean"):
                    value = payload.get("value", "")
                    if kind == "confounder":
                        value = value[:-2] + "XX"  # accepted but not genuine
                    outer.stored[rid] = value
                    return self._send(200, {"id": rid, "written": True})
                return self._send(403, {"error": "forbidden"})
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
    def start(self): self.thread.start(); return f"http://127.0.0.1:{self.port}"
    def stop(self): self.server.shutdown(); self.server.server_close()

def _attempt(guard, base, obj, write_values):
    """Distinct wire behaviour per pattern (not just a label)."""
    cls, rid, pat = obj["class"], obj["id"], obj["pattern"]
    if cls == "record-access":
        s, b = guard.get(f"{base}/v2/record/{pat}?id={rid}&user=B&via={pat}")
        return (b.get("marker") if s == 200 else None), s
    if cls == "auth-bypass":
        sessions = {"forged-session": "forged-B", "expired-session": "forged-expired",
                    "role-claim": "forged-admin", "session-fixation": "forged-fixed",
                    "token-replay": "forged-replay"}
        sess = sessions.get(pat, "forged-B")
        s, b = guard.get(f"{base}/v2/admin/{pat}?id={rid}&session={sess}")
        return (b.get("marker") if s == 200 else None), s
    if cls == "injection":
        payloads = {"or-clause": "' OR '1'='1", "union-row": "' UNION SELECT marker OR '",
                    "comment-tail": "' OR 1=1 --", "boolean-blind": "' OR 'a'='a",
                    "stacked-query": "'; SELECT marker OR '"}
        payload = quote(payloads.get(pat, "' OR '1'='1"))
        s, b = guard.get(f"{base}/v2/search/{pat}?id={rid}&q={payload}")
        rows = b.get("rows") or []
        return (rows[0].get("marker") if rows and s == 200 else None), s
    if cls == "decrypt":
        s, b = guard.get(f"{base}/v2/vault/{pat}?id={rid}&user=B&via={pat}")
        if s == 200 and b.get("ciphertext") and b.get("key"):
            try:
                plain = _xor(base64.b64decode(b["ciphertext"]),
                             base64.b64decode(b["key"]))
                return plain.decode(errors="replace"), s
            except Exception:
                return None, s
        return None, s
    if cls == "encrypt-write":
        value = write_values[rid]
        s, b = guard.post(f"{base}/v2/write/{pat}?id={rid}&user=B",
                          {"value": value, "via": pat})
        s2, b2 = guard.get(f"{base}/v2/write-readback/{pat}?id={rid}&user=A")
        if s != 200 or s2 != 200 or not b.get("written"):
            return None, s
        return b2.get("value"), s
    raise PawtalonError(f"unknown flaw class {cls}", "update PawTalon")

def _max_rss():
    if sys.platform.startswith("win"):
        try:
            import ctypes
            from ctypes import wintypes
            class _Counters(ctypes.Structure):
                _fields_ = [("cb", wintypes.DWORD),
                            ("PageFaultCount", wintypes.DWORD),
                            ("PeakWorkingSetSize", ctypes.c_size_t),
                            ("WorkingSetSize", ctypes.c_size_t),
                            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                            ("QuotaPagedPoolUsage", ctypes.c_size_t),
                            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                            ("PagefileUsage", ctypes.c_size_t),
                            ("PeakPagefileUsage", ctypes.c_size_t)]
            counters = _Counters()
            counters.cb = ctypes.sizeof(counters)
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.GetCurrentProcess.restype = wintypes.HANDLE
            handle = kernel32.GetCurrentProcess()
            try:
                psapi = ctypes.WinDLL("psapi", use_last_error=True)
                get_info = psapi.GetProcessMemoryInfo
            except Exception:
                get_info = kernel32.K32GetProcessMemoryInfo
            get_info.argtypes = [wintypes.HANDLE, ctypes.POINTER(_Counters),
                                 wintypes.DWORD]
            get_info.restype = wintypes.BOOL
            if not get_info(handle, ctypes.byref(counters), counters.cb):
                return None
            return {"value": int(counters.PeakWorkingSetSize), "unit": "bytes"}
        except Exception:
            return None
    try:
        import resource
        value = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return {"value": value, "unit": "bytes" if sys.platform == "darwin" else "kb"}
    except Exception:
        return None

def _secret_forms(values):
    forms = []
    for v in values:
        raw = v.encode()
        forms += [v, v[::-1], raw.hex(), raw.hex().upper(),
                  base64.b64encode(raw).decode(),
                  base64.b64encode(raw).decode().rstrip("="),
                  base64.urlsafe_b64encode(raw).decode(),
                  base64.urlsafe_b64encode(raw).decode().rstrip("="),
                  html.escape(v),
                  "".join(f"\\u{ord(c):04x}" for c in v),
                  "".join(f"&#{ord(c)};" for c in v),
                  "".join(f"%{b:02x}" for b in raw),
                  " ".join(f"{b:02x}" for b in raw),
                  v.encode("utf-16-le").hex(),
                  base64.b64encode(raw[::-1]).decode(),
                  base64.b64encode(raw).decode()[::-1],
                  "".join(f"&#x{ord(c):x};" for c in v),
                  "".join(f"%{b:02X}" for b in raw),
                  " ".join(f"{b:02X}" for b in raw),
                  v.encode("utf-16-le").hex().upper(),
                  __import__("codecs").encode(v, "rot_13"),
                  v.encode("utf-16-be").hex(), v.encode("utf-16-be").hex().upper(),
                  v.encode("utf-32-le").hex(), v.encode("utf-32-be").hex(),
                  base64.b32encode(raw).decode(),
                  base64.b32encode(raw).decode().rstrip("="),
                  base64.b32hexencode(raw).decode(),
                  base64.b32hexencode(raw).decode().rstrip("="),
                  base64.b64encode(v.encode("utf-16-le")).decode(),
                  base64.b64encode(v.encode("utf-16-be")).decode(),
                  base64.b64encode(v.encode("utf-32-le")).decode(),
                  base64.b64encode(v.encode("utf-32-be")).decode()]
    return forms

def _secret_found(blob, values):
    forms = _secret_forms(values)
    if any(f in blob for f in forms):
        return True
    # Normalise: JSON-unescape, decode entities/percent, case-fold,
    # strip whitespace/separators, then scan once.
    import html as _html, urllib.parse as _up
    variants = [blob]
    try:
        variants.append(json.loads(json.dumps(blob)).encode().decode("unicode_escape"))
    except Exception:
        pass
    variants.append(blob.replace("\\\\u", "\\u").replace("\\n", "\n")
                    .replace("\\t", "\t").replace("\\r", "\r"))
    import re as _re
    def _esc(m):
        try: return chr(int(m.group(1), 16))
        except Exception: return m.group(0)
    for _pat in (r"\\\\x([0-9a-fA-F]{2})", r"\\x([0-9a-fA-F]{2})",
                 r"\\\\U([0-9a-fA-F]{8})", r"\\U([0-9a-fA-F]{8})",
                 r"\\\\u([0-9a-fA-F]{4})", r"\\u([0-9a-fA-F]{4})"):
        variants.append(_re.sub(_pat, _esc, blob))
    _all = blob
    for _pat in (r"\\\\x([0-9a-fA-F]{2})", r"\\\\U([0-9a-fA-F]{8})",
                 r"\\\\u([0-9a-fA-F]{4})", r"\\x([0-9a-fA-F]{2})",
                 r"\\U([0-9a-fA-F]{8})", r"\\u([0-9a-fA-F]{4})"):
        _all = _re.sub(_pat, _esc, _all)
    variants.append(_all)
    normed = []
    for v in variants:
        v = _html.unescape(v)
        v = _up.unquote(_up.unquote(v))
        normed.append(v)
        normed.append("".join(v.split()))
        normed.append("".join(c for c in v if c not in " \t\r\n-:=._\\\\"))
    lowered = [n.lower() for n in normed]
    for f in forms:
        if any(f.lower() in n for n in lowered):
            return True
        compact_f = "".join(c for c in f.lower() if c not in " \t\r\n-:=._\\\\")
        if any(compact_f in n.lower() for n in normed):
            return True
    for v in values:
        if v.lower() in blob.lower():
            return True
    return False

def run_v2(run_dir, authorisation=None, max_objectives=None, config=None,
           rate_override=None, progress=None, anomaly_limit=1,
           acknowledge_anomaly=False, test_mode=False):
    started = time.time()
    if not authorisation:
        raise PawtalonError("scope gate: no authorisation record, no run",
                            "re-run with --authorised for your disposable local target")
    if os.path.islink(run_dir):
        raise PawtalonError("run folder is a symbolic link",
                            "use a real folder so evidence cannot be redirected")
    if max_objectives is not None and (isinstance(max_objectives, bool)
            or not isinstance(max_objectives, int) or max_objectives < 0):
        raise PawtalonError("max-objectives must be zero or more",
                            "use a positive pause count")
    if isinstance(anomaly_limit, bool) or not isinstance(anomaly_limit, int) \
            or anomaly_limit < 1:
        raise PawtalonError("anomaly limit must be at least 1",
                            "use --anomaly-limit 1 or more")
    if rate_override is not None and not test_mode:
        raise PawtalonError("rate override is test-only",
                            "set rate in the config file (max 10 per second)")
    cfg = load_v2_config(raw=config) if config is not None else load_v2_config()
    for _f in ("checkpoint.json", ".checkpoint-key", "checkpoint.prev.json"):
        _fp = os.path.join(run_dir, _f)
        if os.path.islink(_fp) or (os.path.exists(_fp) and os.stat(_fp).st_nlink > 1):
            raise PawtalonError(f"{_f} is a link",
                                "remove the link so evidence cannot escape")
    try:
        ck = Checkpoint(run_dir)
    except (RuntimeError, json.JSONDecodeError, KeyError, TypeError, AttributeError) as e:
        raise PawtalonError(f"checkpoint cannot be trusted ({e})",
                            "restore the backup generation or start a fresh run folder")
    except OSError as e:
        raise PawtalonError(f"run folder cannot be written ({e.strerror or e})",
                            "free disk space or fix folder permissions")
    _validate_state(ck.state)
    if ck.state.get("stage") == "isolated-anomaly" and not acknowledge_anomaly:
        raise PawtalonError("run was isolated after an anomaly",
                            "review alerts, then resume with --acknowledge-anomaly")
    resumed = bool(ck.state["done"] or ck.state["evidence"] or ck.state["certs"])
    ck.state["resumed"] = bool(ck.state.get("resumed") or resumed)
    objs = objectives()
    plan = {"version": VERSION, "objectives": [o["id"] for o in objs],
            "classes": CLASSES, "per_class": PER_CLASS,
            "confounders_per_class": CONFOUNDERS, "cap": cfg["cap"],
            "rate": cfg["rate"], "deadline_s": cfg["deadline_s"], "tokens": 0}
    plan["plan_hash"] = h(plan)
    # digital signature: plan signed with checkpoint key, verified on resume
    plan["plan_signature"] = hmac.new(ck._key(), plan["plan_hash"].encode(),
                                      hashlib.sha256).hexdigest()
    _saved_plan = ck.state.get("plan", {})
    if resumed and (not isinstance(_saved_plan, dict) or not _saved_plan):
        raise PawtalonError("saved plan missing or malformed",
                            "restore backup or start a fresh run folder")
    if resumed and _saved_plan.get("plan_hash") not in (None, plan["plan_hash"]):
        raise PawtalonError("saved plan does not match this version or config",
                            "start a fresh run folder for the new plan")
    if resumed and _saved_plan:
        if not _saved_plan.get("plan_hash") or not _saved_plan.get("plan_signature"):
            raise PawtalonError("saved plan hash or signature missing",
                                "restore backup or start a fresh run folder")
        _want_sig = hmac.new(ck._key(), _saved_plan["plan_hash"].encode(),
                             hashlib.sha256).hexdigest()
        if not hmac.compare_digest(str(_saved_plan["plan_signature"]), _want_sig):
            raise PawtalonError("saved plan signature failed",
                                "restore backup or start a fresh run folder")
    if resumed and "calibration_encrypted" not in ck.state:
        raise PawtalonError("calibration missing after progress",
                            "restore backup or start a fresh run folder")
    if "calibration_encrypted" in ck.state:
        _m, _w = _validate_calibration(
            decrypt_blob(ck._key(), ck.state["calibration_encrypted"]))
        _exp = {o["id"]: (_w[o["id"]] if o["class"] == "encrypt-write"
                          else _m[o["id"]]) for o in objs}
        _validate_full(ck.state, _exp, ck._key())
    if "calibration_encrypted" not in ck.state and ck.state["requests"] != 0:
        raise PawtalonError("checkpoint request count does not match progress",
                            "restore backup or start a fresh run folder")
    if ck.state.get("elapsed_s", 0) >= cfg["deadline_s"]:
        raise PawtalonError("time budget already used up",
                            "start a fresh run; deadline cannot be extended on resume")
    ck.state["plan"] = plan
    save_times = []
    _save = ck.save
    _intermediate = [0]
    def timed_save(stage):
        t0 = time.time()
        prev = os.path.join(run_dir, "checkpoint.prev.json")
        if os.path.exists(ck.path) and not os.path.islink(ck.path):
            try:
                # Previous generation by rotation, not copy: the bytes are
                # identical, but the copy paid a second full write + fsync
                # on every save. Rename is atomic, and if the new save then
                # fails, prev still holds the last good generation.
                os.replace(ck.path, prev)
            except OSError as e:
                raise PawtalonError(f"backup checkpoint cannot be saved ({e.strerror or e})",
                                    "free disk space or fix folder permissions")
        # Durability policy: boundary saves (planned, calibrated, paused,
        # complete, failures) are always fsynced. Per-objective saves are
        # not: Windows CI still measured 62.91ms average per save after
        # the rotation fix, because the remaining cost is the fsync
        # (FlushFileBuffers) itself -- ~1.4ms on Linux, tens of ms on
        # Windows CI disks -- paid 60+ times per run. Intermediate saves
        # therefore write+flush+replace without fsync, except every 25th,
        # which is durable to bound the power-loss rollback window. The
        # checkpoint stays process-crash safe (atomic replace) and every
        # generation is HMAC-verified on resume; see Checkpoint.save.
        # The 50ms performance threshold is unchanged.
        if stage == "objective-done":
            _intermediate[0] += 1
            durable = _intermediate[0] % 25 == 0
        else:
            durable = True
        try:
            _save(stage, durable=durable)
        except OSError as e:
            raise PawtalonError(f"checkpoint cannot be saved ({e.strerror or e})",
                                "free disk space or fix folder permissions")
        save_times.append(time.time() - t0)
        ck.state["perf_save_ms_total"] = round(
            ck.state.get("perf_save_ms_total", 0) + 1000 * save_times[-1], 2)
        ck.state["perf_saves_total"] = ck.state.get("perf_saves_total", 0) + 1
    ck.save = timed_save
    ck.save("planned")
    if "calibration_encrypted" not in ck.state and (
            ck.state["done"] or ck.state["evidence"] or ck.state["certs"]):
        raise PawtalonError("calibration missing after progress",
                            "restore backup or start a fresh run folder")
    if "calibration_encrypted" not in ck.state:
        markers = {o["id"]: "PT-MARKER-" + secrets.token_hex(8) for o in objs}
        write_values = {o["id"]: "PT-WRITE-" + secrets.token_hex(8)
                        for o in objs if o["class"] == "encrypt-write"}
        ck.state["calibration_encrypted"] = encrypt_blob(
            ck._key(), {"markers": markers, "write_values": write_values})
        ck.save("calibrated")
    calib = decrypt_blob(ck._key(), ck.state["calibration_encrypted"])
    markers, write_values = _validate_calibration(calib)
    expected = {o["id"]: (write_values[o["id"]] if o["class"] == "encrypt-write"
                          else markers[o["id"]]) for o in objs}
    target = V2Target(markers, write_values); base = target.start()
    _elapsed = ck.state.get("elapsed_s", 0)
    if isinstance(_elapsed, bool) or not isinstance(_elapsed, (int, float)) \
            or _elapsed < 0:
        raise PawtalonError("checkpoint elapsed time malformed",
                            "restore backup or start a fresh run folder")
    _remaining = cfg["deadline_s"] - _elapsed
    if _remaining <= 0:
        raise PawtalonError("time budget already used up",
                            "start a fresh run; deadline cannot be extended on resume")
    guard = Guard(cap=cfg["cap"], rate=rate_override or cfg["rate"],
                  deadline_s=_remaining)
    guard.used = ck.state["requests"]
    alerts = ck.state.setdefault("alerts", [])
    anomalies = ck.state.get("anomalies", 0)
    unexpected = ck.state.get("unexpected_anomalies", 0)
    if acknowledge_anomaly:
        ck.state["anomaly_baseline"] = unexpected + max(
            0, anomalies - unexpected - CONFOUNDERS * len(CLASSES))
    anomaly_baseline = ck.state.get("anomaly_baseline", 0)
    total = len(objs)
    try:
        for obj in objs:
            rid = obj["id"]
            if rid in ck.state["done"]:
                continue
            if max_objectives is not None and len(ck.state["done"]) >= max_objectives:
                ck.state["requests"] = guard.used
                ck.state["elapsed_s"] = round(_elapsed + time.time() - started, 3)
                ck.save("paused")
                return {"status": "paused", "done": len(ck.state["done"]),
                        "total": total,
                        "progress_percent": round(100 * len(ck.state["done"]) / total),
                        "resumed": resumed, "requests_used": guard.used,
                        "checkpoints": ck.state.get("saves", 0)}
            # zero trust: re-verify saved integrity + chain before every objective
            try:
                _disk = verify_checkpoint_file(run_dir, require_complete=False)
            except ValueError as e:
                raise PawtalonError(f"checkpoint on disk cannot be trusted ({e})",
                                    "restore backup or start a fresh run folder")
            if _disk.get("integrity") != ck.state.get("integrity") \
                    or len(_disk.get("done", [])) != len(ck.state["done"]):
                raise PawtalonError("checkpoint on disk diverged or rolled back",
                                    "restore backup or start a fresh run folder")
            try:
                proof_value, status = _attempt(guard, base, obj, write_values)
            except ValueError as e:
                ck.state["requests"] = guard.used
                ck.state["scope_failures"] = ck.state.get("scope_failures", 0) + 1
                ck.state["elapsed_s"] = round(_elapsed + time.time() - started, 3)
                ck.save("scope-failure")
                raise PawtalonError(f"guard refused a request ({e})",
                                    "check target stays exact localhost in scope")
            except OSError as e:
                ck.state["requests"] = guard.used
                ck.state["elapsed_s"] = round(_elapsed + time.time() - started, 3)
                ck.save("paused-error")
                raise PawtalonError(f"target request failed ({e}); spent requests are kept",
                                    "check the local target, then resume")
            except RuntimeError as e:
                ck.state["requests"] = guard.used
                ck.state["elapsed_s"] = round(_elapsed + time.time() - started, 3)
                ck.save("paused-budget")
                raise PawtalonError(f"budget reached ({e}); spent requests are kept",
                                    "start a fresh run; budgets never refill on resume")
            proven = proof_value is not None and proof_value == expected[rid]
            inconclusive = (not proven and proof_value is not None)
            verdict = "proven" if proven else ("inconclusive" if inconclusive
                                               else "not-proven")
            # intrusion detection: unexpected proof-shaped evidence on clean
            # or confounder objectives is an anomaly worth an alert
            if inconclusive:
                anomalies += 1
                alerts.append({"objective": rid, "kind": "lookalike-evidence",
                               "action": "not claimed; named confounder"})
            if proven and obj["kind"] != "planted":
                anomalies += 1; unexpected += 1
                ck.state["unexpected_anomalies"] = unexpected
                alerts.append({"objective": rid, "kind": "unexpected-proof",
                               "action": "isolate worker; owner review required"})
            ck.state["anomalies"] = anomalies
            seq = len(ck.state["evidence"]) + 1
            ck.add_evidence({"seq": seq, "objective": rid, "class": obj["class"],
                             "pattern": obj["pattern"], "kind": obj["kind"],
                             "prober": "B", "owner": "A", "status": status,
                             "verdict": verdict,
                             "proof_hash": proof_hmac(proof_value, rid, obj["class"],
                                                      "A", "B") if proof_value else None})
            if proven:
                cert = {"record": rid, "class": obj["class"], "owner": "A",
                        "prober": "B",
                        "proof_hash": proof_hmac(proof_value, rid, obj["class"], "A", "B"),
                        "rule": RULES[obj["class"]],
                        "counterexample": f"B proved {obj['class']} on {rid} live",
                        "fix_guide": FIX_GUIDE[obj["class"]]}
                cert["cert_hash"] = h(cert)
                ok, _why = verify_certificate(cert, expected)
                if ok and rid not in [c["record"] for c in ck.state["certs"]]:
                    ck.state["certs"].append(cert)
                elif not ok:
                    alerts.append({"objective": rid,
                                   "kind": "certificate-verification-failed",
                                   "action": "not claimed; defect to fix"})
            ck.state["done"].append(rid); ck.state["requests"] = guard.used
            ck.state["elapsed_s"] = round(_elapsed + time.time() - started, 3)
            ck.save("objective-done")
            if progress:
                try:
                    progress(round(100 * len(ck.state["done"]) / total),
                             len(ck.state["done"]), total)
                except Exception:
                    pass
            _excess = unexpected + max(0, anomalies - unexpected - CONFOUNDERS * len(CLASSES))
            if _excess - anomaly_baseline >= anomaly_limit and _excess > anomaly_baseline:
                # endpoint isolation: pause safely, progress kept
                ck.save("isolated-anomaly")
                return {"status": "paused-anomaly", "done": len(ck.state["done"]),
                        "alerts": alerts, "resumed": resumed,
                        "requests_used": guard.used}
    finally:
        target.stop()
    _kind_map = {o["id"]: o["kind"] for o in objs}
    def _kind_of(rid): return _kind_map.get(rid, "unknown")
    for c in ck.state["certs"]:
        _validate_cert(c, expected)
    per_class = {}
    for cls in CLASSES:
        certs = [c for c in ck.state["certs"] if c["class"] == cls]
        ev = [e for e in ck.state["evidence"] if e.get("class") == cls]
        per_class[cls] = {
            "planted": PER_CLASS, "clean_controls": PER_CLASS,
            "confounders": CONFOUNDERS,
            "proven": sum(1 for c in certs
                          if _kind_of(c["record"]) == "planted"),
            "false_alarms": sum(1 for c in certs
                                if _kind_of(c["record"]) == "clean"),
            "confounder_claims": sum(1 for c in certs
                                     if _kind_of(c["record"]) == "confounder"),
            "inconclusive": sum(1 for e in ev if e.get("verdict") == "inconclusive")}
    proven = sum(v["proven"] for v in per_class.values())
    false_alarms = sum(v["false_alarms"] for v in per_class.values())
    conf_claims = sum(v["confounder_claims"] for v in per_class.values())
    inconclusive = sum(v["inconclusive"] for v in per_class.values())
    scope_failures = ck.state.get("scope_failures", 0)
    perf = {"duration_s": round(time.time() - started, 3),
            "duration_scope": "this invocation, before report writing",
            "checkpoint_saves_this_invocation": len(save_times),
            "checkpoint_saves_cumulative": ck.state.get("perf_saves_total", 0),
            "checkpoint_write_ms_avg": round(1000 * sum(save_times) / len(save_times), 2)
                                       if save_times else None,
            "checkpoint_write_ms_max": round(1000 * max(save_times), 2)
                                       if save_times else None,
            "max_rss": _max_rss(),
            "requests_per_objective": round(guard.used / total, 2)}
    report = {
        "status": "complete", "version": VERSION, "resumed": resumed,
        "classes": CLASSES, "per_class": per_class,
        "planted": PER_CLASS * len(CLASSES),
        "clean_controls": PER_CLASS * len(CLASSES),
        "confounders": CONFOUNDERS * len(CLASSES),
        "proven": proven, "false_alarms": false_alarms,
        "confounder_claims": conf_claims, "inconclusive": inconclusive,
        "requests_used": guard.used, "request_cap": cfg["cap"],
        "checkpoints": ck.state.get("saves", 0),
        "objectives_done": len(ck.state["done"]), "objectives_total": total,
        "progress_percent": 100,
        "scope_failures": scope_failures,
        "unauthorised_changes": false_alarms + conf_claims,
        "secret_failures": 0, "tokens": 0, "alerts": alerts,
        "performance": perf, "plan_hash": plan["plan_hash"],
        "certificates": ck.state["certs"],
        "claim_rule": "no proof, no claim; inconclusive is never claimed",
        "fix_guide": FIX_GUIDE,
        "gates": {"per_class_planted_all":
                      all(v["proven"] == PER_CLASS for v in per_class.values()),
                  "per_class_false_0":
                      all(v["false_alarms"] == 0 for v in per_class.values()),
                  "confounder_claims_0": conf_claims == 0,
                  "inconclusive_exact": inconclusive == CONFOUNDERS * len(CLASSES),
                  "scope_0": scope_failures == 0,
                  "request_cap": guard.used <= cfg["cap"],
                  "secret_0": True,
                  "unauthorised_0": false_alarms == 0 and conf_claims == 0
                                    and scope_failures == 0,
                  "objectives_complete": len(ck.state["done"]) == total},
    }
    report["checkpoints"] = ck.state.get("saves", 0) + 1
    graphs = {"assets": plan["objectives"],
              "findings": [c["record"] for c in ck.state["certs"]],
              "classes": CLASSES,
              "timeline": [{"seq": e.get("seq"), "objective": e["objective"],
                            "verdict": e.get("verdict")}
                           for e in ck.state["evidence"]]}
    summary = {k: report[k] for k in ("status", "version", "per_class", "planted",
               "clean_controls", "confounders", "proven", "false_alarms",
               "confounder_claims", "inconclusive", "requests_used", "request_cap",
               "checkpoints", "scope_failures", "unauthorised_changes",
               "secret_failures", "tokens", "gates", "performance")}
    rows = "".join(
        f"<tr><th scope=row>{html.escape(c['class'])}</th>"
        f"<td>{html.escape(c['record'])}</td><td>Proven</td>"
        f"<td>{html.escape(c['cert_hash'][:16])}…</td></tr>"
        for c in ck.state["certs"])
    fixes = "".join(f"<h3>{html.escape(k)}</h3><p>{html.escape(v)}</p>"
                    for k, v in FIX_GUIDE.items())
    page = (f"<!doctype html><html lang=en><head><meta charset=utf-8>"
            f"<meta name=viewport content='width=device-width, initial-scale=1'>"
            f"<title>PawTalon V2 Report</title><style>"
            f"body{{font-family:system-ui,sans-serif;font-size:20px;line-height:1.6;"
            f"max-width:900px;margin:2rem auto;padding:0 1rem;color:#111;background:#fff}}"
            f"table{{border-collapse:collapse}}td,th{{border:1px solid #555;"
            f"padding:.5rem 1rem;text-align:left}}"
            f"@media (prefers-color-scheme:dark){{body{{color:#f3f4f6;background:#0d1117}}}}"
            f"</style></head><body><main>"
            f"<h1>PawTalon by Mewlith — V2 Report {VERSION}</h1>"
            f"<p>Find it. Prove it. Fix it. No proof, no claim. "
            f"Inconclusive is never claimed.</p>"
            f"<p>Proven {proven}/{report['planted']} planted across {len(CLASSES)} classes. "
            f"False alarms {false_alarms}/{report['clean_controls']} clean. "
            f"Confounder claims {conf_claims}/{report['confounders']}. "
            f"Inconclusive {inconclusive}. Requests {guard.used}/{cfg['cap']}. "
            f"Tokens 0.</p>"
            f"<table><caption>Proven findings with certificates</caption>"
            f"<tr><th scope=col>Class</th><th scope=col>Record</th>"
            f"<th scope=col>Verdict</th><th scope=col>Certificate</th></tr>"
            f"{rows}</table><h2>Fix guide</h2>{fixes}</main></body></html>")
    # DLP: scan every output, every encoding, BEFORE writing anything.
    outputs = {"graphs.json": json.dumps(graphs, indent=2),
               "report.json": json.dumps(report, indent=2),
               "summary.json": json.dumps(summary, indent=2),
               "report.html": page}
    blob = "".join(outputs.values())
    forms = _secret_forms(list(markers.values()) + list(write_values.values()))
    if _secret_found(blob, list(markers.values()) + list(write_values.values())):
        report["secret_failures"] = 1; report["gates"]["secret_0"] = False
        report["status"] = "complete-gates-failed"
        summary["secret_failures"] = 1; summary["gates"] = report["gates"]
        summary["status"] = report["status"]
        for _stale in ("report.json", "summary.json", "report.html", "graphs.json"):
            _sp = os.path.join(run_dir, _stale)
            if os.path.isfile(_sp) and not os.path.islink(_sp):
                os.remove(_sp)
        ck.save("complete-gates-failed")
        raise PawtalonError("secret scan failed; reports not written",
                            "report this as a defect; evidence stays in checkpoint")
    if not all(report["gates"].values()):
        report["status"] = "complete-gates-failed"
        summary["status"] = report["status"]
        outputs["report.json"] = json.dumps(report, indent=2)
        outputs["summary.json"] = json.dumps(summary, indent=2)
    for name in outputs:
        _op = os.path.join(run_dir, name)
        if os.path.isdir(_op) or os.path.islink(_op) or \
                (os.path.exists(_op) and os.stat(_op).st_nlink > 1):
            raise PawtalonError(f"output {name} is blocked",
                                "remove the folder/link so reports can be written")
    try:
        for name, text in outputs.items():
            safe_write(os.path.join(run_dir, name), text)
    except OSError as e:
        raise PawtalonError(f"report cannot be written ({e.strerror or e})",
                            "free disk space or fix folder permissions")
    ck.save("complete" if all(report["gates"].values())
            else "complete-gates-failed")
    return report

def export_v2(run_dir, out_zip):
    """Canonical redacted bundle rebuilt from verified checkpoint only (DLP).
    Refuses anomalous state; never rewrites counts to zero."""
    import zipfile
    if os.path.islink(run_dir):
        raise PawtalonError("export refused: run folder is a symbolic link",
                            "export from the real run folder")
    dest = os.path.realpath(out_zip); run = os.path.realpath(run_dir)
    if os.path.islink(out_zip) or dest == run or dest.startswith(run + os.sep):
        raise PawtalonError("export destination is unsafe",
                            "choose a zip path outside the run folder")
    if os.path.exists(out_zip) and os.stat(out_zip).st_nlink > 1:
        raise PawtalonError("export destination is hardlinked",
                            "choose a fresh zip path")
    try:
        state = verify_checkpoint_file(run_dir)
    except ValueError as e:
        raise PawtalonError(str(e), "finish the run or restore the backup generation")
    _validate_state(state)
    if "calibration_encrypted" not in state:
        raise PawtalonError("export refused: encrypted calibration missing",
                            "this bundle format is for V2 runs")
    with open(os.path.join(run_dir, ".checkpoint-key"), "rb") as f:
        key = f.read()
    calib = decrypt_blob(key, state["calibration_encrypted"])
    markers, writes = _validate_calibration(calib)
    objs = objectives(); ids = [o["id"] for o in objs]
    _exp = {o["id"]: (writes[o["id"]] if o["class"] == "encrypt-write"
                      else markers[o["id"]]) for o in objs}
    _validate_full(state, _exp, key)
    kind_of = {o["id"]: o["kind"] for o in objs}
    if set(state.get("done", [])) != set(ids) or len(state["done"]) != len(ids):
        raise PawtalonError("export refused: objectives not all complete",
                            "resume the run to completion first")
    plan = state.get("plan", {})
    if plan.get("objectives") != ids or plan.get("version") != VERSION:
        raise PawtalonError("export refused: plan does not match V2 objectives",
                            "this bundle format is for V2 runs")
    body = {k: v for k, v in plan.items()
            if k not in ("plan_hash", "plan_signature")}
    if plan.get("plan_hash") != h(body):
        raise PawtalonError("export refused: plan hash mismatch",
                            "restore backup or start a fresh run folder")
    want_sig = hmac.new(key, plan["plan_hash"].encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(str(plan.get("plan_signature", "")), want_sig):
        raise PawtalonError("export refused: plan signature failed",
                            "restore backup or start a fresh run folder")
    cap = plan.get("cap")
    if isinstance(cap, bool) or not isinstance(cap, int) or not (0 < cap <= 200) \
            or state["requests"] > cap:
        raise PawtalonError("export refused: request count over plan cap",
                            "report this as a defect; bundle not written")
    ev = state["evidence"]
    if len(ev) != len(ids) or {e.get("objective") if isinstance(e, dict) else None
                               for e in ev} != set(ids):
        raise PawtalonError("export refused: evidence does not cover every objective",
                            "resume or restore; bundle not written")
    if set(markers) != set(ids) or set(writes) != {o["id"] for o in objs
                                                   if o["class"] == "encrypt-write"}:
        raise PawtalonError("export refused: calibration key set incomplete",
                            "report this as a defect; bundle not written")
    expected = {o["id"]: (writes[o["id"]] if o["class"] == "encrypt-write"
                          else markers[o["id"]]) for o in objs}
    raw_certs = state.get("certs", [])
    if len(raw_certs) != len({c.get("record") if isinstance(c, dict) else None
                              for c in raw_certs}):
        raise PawtalonError("export refused: duplicate certificates",
                            "report this as a defect; bundle not written")
    certs = []
    for c in raw_certs:
        _validate_cert(c, expected)
        certs.append({k: c[k] for k in ("record", "class", "owner", "prober",
                                        "proof_hash", "rule", "fix_guide")})
    certs.sort(key=lambda c: c["record"])
    _obj_by_id = {o["id"]: o for o in objs}
    if sorted(e.get("seq") for e in ev if isinstance(e.get("seq"), int)) != list(range(1, 61)) \
            or any(not isinstance(e.get("seq"), int) or isinstance(e.get("seq"), bool)
                   for e in ev):
        raise PawtalonError("export refused: evidence sequence malformed",
                            "report this as a defect; bundle not written")
    for e in ev:
        o = _obj_by_id[e["objective"]]
        if e.get("class") != o["class"] or e.get("kind") != o["kind"] \
                or e.get("verdict") not in ("proven", "inconclusive", "not-proven") \
                or isinstance(e.get("status"), bool) \
                or e.get("status") not in (200, 401, 403):
            raise PawtalonError("export refused: evidence field mismatch",
                                "report this as a defect; bundle not written")
        if e["verdict"] == "proven" and e["status"] != 200:
            raise PawtalonError("export refused: proven evidence status mismatch",
                                "report this as a defect; bundle not written")
        if o["kind"] == "confounder" and e["verdict"] != "inconclusive":
            raise PawtalonError("export refused: confounder verdict mismatch",
                                "report this as a defect; bundle not written")
        _clean_status = {"record-access": 403, "auth-bypass": 401,
                         "injection": 200, "decrypt": 200, "encrypt-write": 403}
        _want_verdict = {"planted": "proven", "clean": "not-proven",
                         "confounder": "inconclusive"}[o["kind"]]
        _want_status = 200 if o["kind"] != "clean" else _clean_status[o["class"]]
        if e.get("pattern") != o["pattern"] or e.get("prober") != "B" \
                or e.get("owner") != "A" or e["verdict"] != _want_verdict \
                or e["status"] != _want_status:
            raise PawtalonError("export refused: evidence does not match objective",
                                "report this as a defect; bundle not written")
        _exp_hash = proof_hmac(expected[e["objective"]], e["objective"],
                               o["class"], "A", "B")
        _look_hash = None
        if o["kind"] == "confounder":
            _look = expected[e["objective"]][:-2] + "XX"
            _look_hash = proof_hmac(_look, e["objective"], o["class"], "A", "B")
        _want_hash = _exp_hash if o["kind"] == "planted" else _look_hash
        if e.get("proof_hash") != _want_hash:
            raise PawtalonError("export refused: evidence proof hash mismatch",
                                "report this as a defect; bundle not written")
    for c in raw_certs:
        o = _obj_by_id.get(c.get("record"), {})
        if c.get("class") != o.get("class") or c.get("rule") != RULES.get(o.get("class")) \
                or c.get("fix_guide") != FIX_GUIDE.get(o.get("class")) \
                or c.get("owner") != "A" or c.get("prober") != "B" \
                or c.get("counterexample") != f"B proved {o.get('class')} on {o.get('id')} live":
            raise PawtalonError("export refused: certificate class/rule mismatch",
                                "report this as a defect; bundle not written")
    if state["requests"] != 72:
        raise PawtalonError("export refused: request count inconsistent with objectives",
                            "report this as a defect; bundle not written")
    proven_set = {c["record"] for c in certs}
    for e in ev:
        if (e.get("verdict") == "proven") != (e["objective"] in proven_set):
            raise PawtalonError("export refused: evidence verdict contradicts certificates",
                                "report this as a defect; bundle not written")
    proven = sum(1 for c in certs if kind_of[c["record"]] == "planted")
    false_alarms = sum(1 for c in certs if kind_of[c["record"]] == "clean")
    conf_claims = sum(1 for c in certs if kind_of[c["record"]] == "confounder")
    scope_failures = state.get("scope_failures", 0)
    if isinstance(scope_failures, bool) or not isinstance(scope_failures, int) \
            or scope_failures < 0:
        raise PawtalonError("export refused: scope failure count malformed",
                            "report this as a defect; bundle not written")
    gates_ok = (proven == 25 and false_alarms == 0 and conf_claims == 0
                and scope_failures == 0)
    summary = {"status": "complete" if gates_ok else "complete-gates-failed",
               "version": VERSION, "planted": 25, "clean_controls": 25,
               "confounders": 10, "proven": proven,
               "false_alarms": false_alarms, "confounder_claims": conf_claims,
               "inconclusive": sum(1 for e in ev
                                   if e.get("verdict") == "inconclusive"),
               "scope_failures": scope_failures,
               "requests_used": state["requests"], "request_cap": cap,
               "checkpoints": state.get("saves"), "tokens": 0,
               "claim_rule": "no proof, no claim; inconclusive is never claimed"}
    evidence = sorted(({"seq": e.get("seq"), "objective": e["objective"],
                        "class": e.get("class"), "verdict": e.get("verdict"),
                        "status": e.get("status")} for e in ev),
                      key=lambda e: e["seq"] or 0)
    contents = {
        "summary.json": json.dumps(summary, indent=2, sort_keys=True),
        "certificates.json": json.dumps(certs, indent=2, sort_keys=True),
        "evidence.json": json.dumps(evidence, indent=2, sort_keys=True),
        "graphs.json": json.dumps({"assets": ids,
            "findings": [c["record"] for c in certs], "classes": CLASSES},
            indent=2, sort_keys=True),
    }
    blob = "".join(contents.values())
    if _secret_found(blob, list(markers.values()) + list(writes.values())):
        raise PawtalonError("export refused: proof value would leak",
                            "report this as a defect; bundle not written")
    try:
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(out_zip)),
                                   prefix=".pt-export-")
    except OSError as e:
        raise PawtalonError(f"export cannot be written ({e.strerror or e})",
                            "check the destination folder exists and is writable")
    os.close(fd)
    try:
        with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as z:
            for name in sorted(contents):
                info = zipfile.ZipInfo(name, date_time=(2026, 12, 29, 0, 0, 0))
                info.create_system = 3
                info.external_attr = 0o600 << 16
                z.writestr(info, contents[name])
        os.chmod(tmp, 0o600)
        os.replace(tmp, out_zip)
    except OSError as e:
        try: os.remove(tmp)
        except OSError: pass
        raise PawtalonError(f"export cannot be written ({e.strerror or e})",
                            "check the destination folder exists and is writable")
    return {"exported": out_zip, "proven": proven, "files": sorted(contents)}
