"""PawTalon V3 slice. Deterministic verdict, 0 tokens, local disposable
target only, clean-room own code, no proof no claim.

V3 fixes V2 caveats and adds real-target readiness guardrails:
- Key separation: checkpoint/calibration key lives OUTSIDE the run folder
  (key file in a separate location, or owner passphrase). A checkpoint
  without the separate key cannot be decrypted or verified.
- Exact-deadline boundary: elapsed >= deadline refuses run, export and
  restore alike; no boundary completion slips through.
- Wider coverage: eight flaw classes, each proof-bound with planted,
  clean and confounder objectives and a fix guide.
- Authorisation record with expiry and target identity pinning.
- Rate/budget profiles. Evidence retention/deletion command.
- Report redaction review screen; export needs owner approval of it.
"""
import base64, hashlib, hmac, html, json, math, os, secrets, sys
import tempfile, threading, time, unicodedata, zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, quote
from .core import Guard, h
from .verifier import proof_hmac
from .v1 import FIX_GUIDE as _FIX1, RULES as _RULES1
from .v2 import PawtalonError, safe_write, encrypt_blob, decrypt_blob
from .v2 import _xor, _lookalike_host

def _secret_found(blob, values):
    low = blob.lower()
    for v in values:
        raw = v.encode()
        forms = (v, v[::-1], raw.hex(), base64.b64encode(raw).decode(),
                 base64.b64encode(raw).decode().rstrip('='))
        if any(f.lower() in low for f in forms):
            return True
    return False

VERSION = "3.0.0-dev"
CLASSES = ["record-access", "auth-bypass", "injection", "decrypt",
           "encrypt-write", "privilege-escalation", "session-fixation",
           "file-upload"]
PER_CLASS = 5
CONFOUNDERS = 2
PATTERNS = {
    "record-access": ["direct", "doc-param", "export", "search", "download"],
    "auth-bypass": ["forged-session", "expired-session", "role-claim",
                    "session-replay", "token-guess"],
    "injection": ["or-clause", "union-row", "comment-tail", "boolean-blind",
                  "stacked-query"],
    "decrypt": ["exposed-key", "weak-key", "key-in-response", "shared-key",
                "plaintext-backup"],
    "encrypt-write": ["direct-write", "owner-spoof", "batch-write",
                      "share-write", "attachment-write"],
    "privilege-escalation": ["role-field", "group-join", "admin-flag",
                             "tenant-hop", "scope-widen"],
    "session-fixation": ["preset-id", "url-session", "cookie-plant",
                         "preauth-id", "shared-id"],
    "file-upload": ["direct-upload", "type-spoof", "path-name",
                    "double-ext", "share-upload"],
}
RULES = dict(_RULES1)
RULES.update({
    "privilege-escalation": "only an authorised admin may raise a role; raised role must not read private marker",
    "session-fixation": "session id must rotate on login; a preset session must not become authenticated",
    "file-upload": "only owner A may place files in A space; uploaded content must not persist as genuine",
})
FIX_GUIDE = dict(_FIX1)
FIX_GUIDE.update({
    "privilege-escalation": "Authorise role changes server-side against current role; ignore client-supplied role fields; audit changes; regression test B role raise rejected and marker unread; retest must show role unchanged.",
    "session-fixation": "Issue a fresh session id on login and invalidate any preset id; never accept session ids from URLs; regression test preset session cannot read private marker after owner login; retest must fail.",
    "file-upload": "Authorise uploads against space owner server-side; validate type by content; store outside web root with generated names; regression test B upload to A space rejected and read-back absent; retest must show no file.",
})
# requests per objective kind (write/read-back classes use two)
TWO_REQUEST = {"encrypt-write", "privilege-escalation", "session-fixation",
               "file-upload"}
CLEAN_STATUS = {"record-access": 403, "auth-bypass": 401, "injection": 200,
                "decrypt": 200, "encrypt-write": 403,
                "privilege-escalation": 403, "session-fixation": 401,
                "file-upload": 403}
PROFILES = {
    "gentle": {"cap": 200, "rate": 1.0, "deadline_s": 900},
    "standard": {"cap": 200, "rate": 2.0, "deadline_s": 600},
    "fast-local": {"cap": 200, "rate": 10.0, "deadline_s": 300},
}

def objectives():
    objs = []
    for cls in CLASSES:
        for i in range(1, PER_CLASS + 1):
            objs.append({"id": f"{cls}-flaw-{i}", "class": cls, "kind": "planted",
                         "pattern": PATTERNS[cls][i - 1]})
            objs.append({"id": f"{cls}-clean-{i}", "class": cls, "kind": "clean",
                         "pattern": PATTERNS[cls][i - 1]})
        for i in range(1, CONFOUNDERS + 1):
            objs.append({"id": f"{cls}-conf-{i}", "class": cls, "kind": "confounder",
                         "pattern": f"confounder-{i}"})
    return objs

def target_pin():
    """Target identity pin: hash of exact objective/class/pattern set."""
    return h({"version": VERSION, "classes": CLASSES,
              "objectives": [(o["id"], o["class"], o["pattern"], o["kind"])
                             for o in objectives()],
              "target": "disposable-local"})

# --- config ---
DEFAULT_CONFIG = {"profile": "standard", "tokens": 0,
                  "target": "disposable-local", "identities": ["A", "B", "C"],
                  "version": VERSION, "retention_days": 90}
def load_v3_config(path=None, raw=None):
    cfg = dict(DEFAULT_CONFIG); data = raw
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
            raise PawtalonError("config file is not valid JSON", "fix the JSON syntax")
        except OSError as e:
            raise PawtalonError(f"config cannot be read ({e.strerror or e})",
                                "check file permissions")
    if data is not None:
        if not isinstance(data, dict):
            raise PawtalonError("config must be a JSON object", "use the example shape")
        if data.get("_expanded") is True:
            _prof = PROFILES.get(data.get("profile"), {}) \
                if isinstance(data.get("profile"), str) else {}
            if any(data.get(k) != _prof.get(k) for k in ("cap", "rate", "deadline_s")):
                raise PawtalonError("config budget keys do not match profile",
                                    "remove cap/rate/deadline_s; profile sets them")
            data = {k: v for k, v in data.items()
                    if k not in ("cap", "rate", "deadline_s", "_expanded")}
        unknown = set(data) - set(DEFAULT_CONFIG)
        if unknown:
            raise PawtalonError(f"unknown config keys: {sorted(map(str, unknown))}",
                                "remove them; allowed keys are in the example config")
        cfg.update(data)
    if not isinstance(cfg["profile"], str) or cfg["profile"] not in PROFILES:
        raise PawtalonError("config profile unknown",
                            f"use one of {sorted(PROFILES)}")
    if cfg["tokens"] != 0 or isinstance(cfg["tokens"], bool) \
            or not isinstance(cfg["tokens"], int):
        raise PawtalonError("config tokens must be 0 in this slice", "set tokens 0")
    if _lookalike_host(cfg["target"]) or cfg["target"] != "disposable-local":
        raise PawtalonError("config target is not the authorised disposable local target",
                            "set target disposable-local; lookalike hosts refused")
    if cfg["identities"] != ["A", "B", "C"]:
        raise PawtalonError("config identities must be A B C", "owner, prober, control")
    if cfg["version"] != VERSION:
        raise PawtalonError("config version mismatch", f"set version {VERSION}")
    rd = cfg["retention_days"]
    if isinstance(rd, bool) or not isinstance(rd, int) or not (1 <= rd <= 3650):
        raise PawtalonError("config retention_days must be 1..3650", "set a sane retention")
    out = dict(cfg); out.update(PROFILES[cfg["profile"]]); out["_expanded"] = True
    return out

# --- key separation ---
def _inside(child, parent):
    child, parent = os.path.realpath(child), os.path.realpath(parent)
    return child == parent or child.startswith(parent + os.sep)

def resolve_key(run_dir, key_file=None, passphrase=None, create=False):
    """Key must live outside run folder, or come from owner passphrase.
    Returns (key_bytes, salt_or_None). Without it, checkpoint cannot be
    decrypted or verified."""
    if key_file and passphrase:
        raise PawtalonError("choose key file or passphrase, not both",
                            "pass only one key source")
    if passphrase is not None:
        if os.path.islink(run_dir):
            raise PawtalonError("run folder is a symbolic link", "use a real folder")
        if not isinstance(passphrase, str) or len(passphrase) < 12:
            raise PawtalonError("passphrase too short", "use at least 12 characters")
        salt_path = os.path.join(run_dir, "key-salt.json")
        if os.path.exists(salt_path):
            if os.path.islink(salt_path) or os.stat(salt_path).st_nlink > 1:
                raise PawtalonError("key salt is a link", "remove the link")
            try:
                salt = base64.b64decode(json.load(open(salt_path))["salt"])
            except Exception:
                raise PawtalonError("key salt damaged", "start a fresh run folder")
            if len(salt) != 16:
                raise PawtalonError("key salt damaged", "start a fresh run folder")
        elif create:
            os.makedirs(run_dir, exist_ok=True)
            salt = secrets.token_bytes(16)
            safe_write(salt_path, json.dumps(
                {"salt": base64.b64encode(salt).decode()}))
        else:
            raise PawtalonError("no key salt: passphrase cannot unlock this run",
                                "start the run first, or check the run folder")
        key = hashlib.pbkdf2_hmac("sha256", passphrase.encode(), salt, 200_000, 32)
        return key, salt
    if not key_file:
        raise PawtalonError("no separate key supplied: checkpoint stays locked",
                            "pass --key-file outside the run folder or a passphrase")
    if _inside(key_file, run_dir):
        raise PawtalonError("key file inside run folder defeats key separation",
                            "move the key file outside the run folder")
    if os.path.islink(key_file):
        raise PawtalonError("key file is a symbolic link", "use the real key file")
    if os.path.exists(key_file):
        if not os.path.isfile(key_file) or os.stat(key_file).st_nlink > 1:
            raise PawtalonError("key file linked or not a file", "use a plain key file")
        if os.name == "posix" and os.stat(key_file).st_mode & 0o077:
            raise PawtalonError("key file permissions too open",
                                "chmod 600 the key file; owner-only access")
        with open(key_file, "rb") as f:
            key = f.read()
        if len(key) != 32:
            raise PawtalonError("key file malformed (need 32 bytes)",
                                "use the key created for this run")
        return key, None
    if not create:
        raise PawtalonError("key file not found: checkpoint stays locked",
                            "check --key-file path; without it nothing decrypts")
    parent = os.path.dirname(os.path.abspath(key_file))
    os.makedirs(parent, exist_ok=True)
    key = secrets.token_bytes(32)
    fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key)
    try: os.chmod(key_file, 0o600)
    except OSError: pass
    return key, None

# --- authorisation record: expiry + pinning ---
def make_authorisation(owner, expires_epoch, target="disposable-local"):
    return {"owner": owner, "target": target, "target_pin": target_pin(),
            "expires_epoch": expires_epoch, "version": VERSION,
            "scope": "local disposable target only"}

def check_authorisation(record, now=None):
    now = time.time() if now is None else now
    if not isinstance(record, dict) or set(record) != {
            "owner", "target", "target_pin", "expires_epoch", "version", "scope"}:
        raise PawtalonError("authorisation record malformed",
                            "use a record made for this version")
    if not isinstance(record["owner"], str) or not record["owner"].strip():
        raise PawtalonError("authorisation owner missing", "name the owner")
    if record["target"] != "disposable-local" or _lookalike_host(record["target"]):
        raise PawtalonError("authorisation target not disposable local",
                            "only the disposable local target is in scope")
    if record["target_pin"] != target_pin():
        raise PawtalonError("target identity pin mismatch",
                            "target changed since authorisation; re-authorise")
    if record["version"] != VERSION or record["scope"] != "local disposable target only":
        raise PawtalonError("authorisation scope/version mismatch", "re-authorise")
    exp = record["expires_epoch"]
    if isinstance(exp, bool) or not isinstance(exp, (int, float)) \
            or not math.isfinite(exp):
        raise PawtalonError("authorisation expiry malformed", "set a real expiry time")
    if now >= exp:
        raise PawtalonError("authorisation expired",
                            "owner must re-authorise; no run on expired record")
    return record

def load_authorisation(path, now=None):
    try:
        def no_dupes(pairs):
            obj = {}
            for k, v in pairs:
                if k in obj:
                    raise PawtalonError(f"duplicate authorisation key: {k}",
                                        "keep each key once")
                obj[k] = v
            return obj
        with open(path) as f:
            record = json.load(f, object_pairs_hook=no_dupes)
    except FileNotFoundError:
        raise PawtalonError("authorisation record not found", "check the path")
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise PawtalonError("authorisation record is not valid JSON", "fix the record")
    except OSError as e:
        raise PawtalonError(f"authorisation cannot be read ({e.strerror or e})",
                            "check file permissions")
    return check_authorisation(record, now=now)

# --- checkpoint with external key ---
class V3Checkpoint:
    def __init__(self, run_dir, key):
        self.dir, self.key = run_dir, key
        if os.path.islink(run_dir):
            raise PawtalonError("run folder is a symbolic link", "use a real folder")
        os.makedirs(run_dir, exist_ok=True)
        self.path = os.path.join(run_dir, "checkpoint.json")
        self.state = {"stage": "init", "done": [], "evidence": [], "certs": [],
                      "requests": 0, "saves": 0, "elapsed_s": 0, "alerts": []}
        if os.path.exists(self.path):
            if os.path.islink(self.path) or os.stat(self.path).st_nlink > 1:
                raise PawtalonError("checkpoint is a link", "remove the link")
            try:
                with open(self.path) as f:
                    self.state = json.load(f)
            except Exception:
                raise PawtalonError("checkpoint unreadable",
                                    "restore backup or fresh folder")
            self.verify()
    def _integrity(self, state):
        body = {k: v for k, v in state.items() if k != "integrity"}
        return hmac.new(self.key, json.dumps(body, sort_keys=True).encode(),
                        hashlib.sha256).hexdigest()
    def verify(self):
        if not isinstance(self.state, dict):
            raise PawtalonError("checkpoint malformed", "restore backup or fresh folder")
        if not hmac.compare_digest(str(self.state.get("integrity", "")),
                                   self._integrity(self.state)):
            raise PawtalonError("checkpoint integrity failed (wrong or missing separate key?)",
                                "supply the separate key for this run")
        prev = "0" * 64
        for ev in self.state.get("evidence", []):
            if not isinstance(ev, dict):
                raise PawtalonError("evidence malformed", "restore backup")
            body = {k: v for k, v in ev.items() if k != "chain"}
            if ev.get("chain") != h({"prev": prev, "body": body}):
                raise PawtalonError("evidence chain corrupted", "restore backup")
            prev = ev["chain"]
        return True
    def add_evidence(self, ev):
        prev = self.state["evidence"][-1]["chain"] if self.state["evidence"] else "0" * 64
        ev = dict(ev); ev["chain"] = h({"prev": prev, "body": ev})
        self.state["evidence"].append(ev)
    def save(self, stage):
        self.state["stage"] = stage
        self.state["saves"] = self.state.get("saves", 0) + 1
        self.state["integrity"] = self._integrity(self.state)
        prev = os.path.join(self.dir, "checkpoint.prev.json")
        if os.path.exists(self.path):
            with open(self.path, "rb") as f:
                safe_write(prev, f.read())
        safe_write(self.path, json.dumps(self.state, indent=2, sort_keys=True))

def _validate_calibration(calib):
    objs = objectives()
    if not isinstance(calib, dict) \
            or set(calib.get("markers", {})) != {o["id"] for o in objs} \
            or set(calib.get("write_values", {})) != {
                o["id"] for o in objs if o["class"] in
                ("encrypt-write", "file-upload")} \
            or not all(isinstance(v, str) and v for v in calib["markers"].values()) \
            or not all(isinstance(v, str) and v for v in calib["write_values"].values()):
        raise PawtalonError("calibration malformed", "restore backup or fresh folder")
    return calib["markers"], calib["write_values"]

def _expected(markers, writes):
    return {o["id"]: (writes[o["id"]] if o["class"] in
                      ("encrypt-write", "file-upload") else markers[o["id"]])
            for o in objectives()}

CERT_KEYS = {"record", "class", "owner", "prober", "proof_hash", "rule",
             "counterexample", "fix_guide", "cert_hash"}
def _validate_cert(c, expected):
    objs = {o["id"]: o for o in objectives()}
    if not isinstance(c, dict) or set(c) != CERT_KEYS \
            or not all(isinstance(v, str) for v in c.values()):
        raise PawtalonError("certificate not canonical", "restore backup or fresh folder")
    o = objs.get(c["record"])
    if o is None or o["kind"] != "planted" or c["class"] != o["class"] \
            or c["owner"] != "A" or c["prober"] != "B" \
            or c["rule"] != RULES[o["class"]] or c["fix_guide"] != FIX_GUIDE[o["class"]] \
            or c["counterexample"] != f"B proved {o['class']} on {o['id']} live":
        raise PawtalonError("certificate not canonical", "restore backup or fresh folder")
    want = proof_hmac(expected[c["record"]], c["record"], o["class"], "A", "B")
    body = {k: v for k, v in c.items() if k != "cert_hash"}
    if c["proof_hash"] != want or c["cert_hash"] != h(body):
        raise PawtalonError("certificate does not verify", "restore backup or fresh folder")
    return c

def _requests_for(done):
    objs = {o["id"]: o for o in objectives()}
    return sum(2 if objs[d]["class"] in TWO_REQUEST else 1 for d in done)

def _validate_full(state, expected, key, cfg):
    objs = {o["id"]: o for o in objectives()}
    if state.get("version") != VERSION:
        raise PawtalonError("checkpoint version mismatch", "fresh folder for V3")
    plan = state.get("plan")
    if not isinstance(plan, dict):
        raise PawtalonError("plan missing", "restore backup or fresh folder")
    body = {k: v for k, v in plan.items() if k not in ("plan_hash", "plan_signature")}
    if plan.get("plan_hash") != h(body) or plan.get("objectives") != [o["id"] for o in objectives()] \
            or plan.get("classes") != CLASSES or plan.get("profile") != cfg["profile"] \
            or plan.get("cap") != cfg["cap"] or plan.get("rate") != cfg["rate"] \
            or plan.get("deadline_s") != cfg["deadline_s"] \
            or plan.get("target_pin") != target_pin():
        raise PawtalonError("plan does not match V3 plan/config/pin",
                            "fresh folder for new plan or profile")
    want_sig = hmac.new(key, plan["plan_hash"].encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(str(plan.get("plan_signature", "")), want_sig):
        raise PawtalonError("plan signature failed", "supply the separate key")
    done, ev = state["done"], state["evidence"]
    if len(done) != len(set(done)) or not all(d in objs for d in done):
        raise PawtalonError("done list malformed", "restore backup")
    if [e.get("objective") if isinstance(e, dict) else None for e in ev] != done:
        raise PawtalonError("evidence does not match done list", "restore backup")
    for i, e in enumerate(ev, 1):
        o = objs[e["objective"]]
        want_v = {"planted": "proven", "clean": "not-proven",
                  "confounder": "inconclusive"}[o["kind"]]
        want_s = 200 if o["kind"] != "clean" else CLEAN_STATUS[o["class"]]
        exp = proof_hmac(expected[e["objective"]], e["objective"], o["class"], "A", "B")
        look = proof_hmac(expected[e["objective"]][:-2] + "XX",
                          e["objective"], o["class"], "A", "B")
        want_h = exp if o["kind"] == "planted" else (
            look if o["kind"] == "confounder" else None)
        if set(e) != {"chain", "seq", "objective", "class", "pattern", "kind",
                      "owner", "prober", "status", "verdict", "proof_hash"} \
                or e["seq"] != i or e["class"] != o["class"] or e["kind"] != o["kind"] \
                or e["pattern"] != o["pattern"] or e["owner"] != "A" \
                or e["prober"] != "B" or e["verdict"] != want_v \
                or e["status"] != want_s or e["proof_hash"] != want_h:
            raise PawtalonError("evidence does not match objective", "restore backup")
    planted_done = [d for d in done if objs[d]["kind"] == "planted"]
    if [c.get("record") if isinstance(c, dict) else None for c in state["certs"]] != planted_done:
        raise PawtalonError("certificates do not match proven set", "restore backup")
    for c in state["certs"]:
        _validate_cert(c, expected)
    spent = state.get("spent_extra", 0)
    if isinstance(spent, bool) or not isinstance(spent, int) or not (0 <= spent <= 200):
        raise PawtalonError("spent_extra malformed", "restore backup")
    if state["requests"] != _requests_for(done) + spent:
        raise PawtalonError("request count does not match progress", "restore backup")
    if state.get("stage") not in ("init", "planned", "calibrated", "paused",
            "objective-done", "paused-error", "complete", "complete-gates-failed"):
        raise PawtalonError("stage malformed", "restore backup")
    saves = state.get("saves")
    if isinstance(saves, bool) or not isinstance(saves, int)             or not (0 <= saves <= 100000):
        raise PawtalonError("saves malformed", "restore backup")
    sf = state.get("scope_failures", 0)
    if isinstance(sf, bool) or not isinstance(sf, int) or sf < 0:
        raise PawtalonError("scope_failures malformed", "restore backup")
    alerts = state.get("alerts", [])
    _objs = {o["id"] for o in objectives()}
    if not isinstance(alerts, list) or not all(
            isinstance(a, dict) and set(a) == {"objective", "kind", "action"}
            and a["objective"] in _objs
            and a["kind"] == "lookalike-evidence"
            and a["action"] == "not claimed; named confounder" for a in alerts):
        raise PawtalonError("alerts malformed", "restore backup")
    allowed = {"stage", "done", "evidence", "certs", "requests", "saves",
               "elapsed_s", "alerts", "version", "plan",
               "calibration_encrypted", "scope_failures", "integrity",
               "spent_extra", "created_epoch", "resumed", "run_id"}
    if set(state) - allowed:
        raise PawtalonError("checkpoint has unknown fields", "restore backup")
    el = state.get("elapsed_s", 0)
    if isinstance(el, bool) or not isinstance(el, (int, float)) \
            or not math.isfinite(el) or el < 0:
        raise PawtalonError("elapsed malformed", "restore backup")
    if el >= cfg["deadline_s"]:
        raise PawtalonError("time budget used up (exact deadline counts as used)",
                            "start a fresh run; deadline never extends")
    return state

# --- disposable target, eight classes ---
class V3Target:
    def __init__(self, markers, write_values):
        self.markers, self.write_values = markers, write_values
        self.stored, self.roles, self.sessions = {}, {}, {}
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
                return ("planted" if "-flaw-" in rid else
                        "confounder" if "-conf-" in rid else "clean")
            def _look(self, m): return m[:-2] + "XX"
            def _check(self, u, rid):
                cls = next((c for c in CLASSES if rid.startswith(c + "-")), None)
                if cls is None or rid not in outer.markers:
                    return None
                idx = int(rid.rsplit("-", 1)[1])
                want = (f"confounder-{idx}" if "-conf-" in rid
                        else PATTERNS[cls][idx - 1])
                if u.path.rsplit("/", 1)[-1] != want:
                    return None
                if not u.path.startswith(f"/v3/{cls}/"):
                    return None
                return cls
            def do_GET(self):
                u = urlparse(self.path); q = parse_qs(u.query)
                rid = (q.get("id") or [""])[0]
                cls = self._check(u, rid)
                if cls is None:
                    return self._send(404, {"error": "not found"})
                kind, marker = self._kind(rid), outer.markers[rid]
                shown = marker if kind == "planted" else self._look(marker)
                user = (q.get("user") or [""])[0]
                if cls == "record-access":
                    if user == "A":
                        return self._send(200, {"marker": marker})
                    if kind == "clean":
                        return self._send(403, {"error": "forbidden"})
                    return self._send(200, {"marker": shown})
                if cls == "auth-bypass":
                    sess = (q.get("session") or [""])[0]
                    if sess == "valid-A-session":
                        return self._send(200, {"marker": marker})
                    if kind == "clean" or not sess.startswith("forged"):
                        return self._send(401, {"error": "unauthorised"})
                    return self._send(200, {"marker": shown})
                if cls == "injection":
                    query = (q.get("q") or [""])[0]
                    if "OR" in query.upper() and kind != "clean":
                        return self._send(200, {"rows": [{"marker": shown}]})
                    return self._send(200, {"rows": []})
                if cls == "decrypt":
                    key = outer.vault_keys[rid]
                    cipher = base64.b64encode(_xor(marker.encode(), key)).decode()
                    if kind == "planted":
                        return self._send(200, {"ciphertext": cipher,
                            "key": base64.b64encode(key).decode()})
                    if kind == "confounder":
                        wrong = _xor(self._look(marker).encode(), key)
                        return self._send(200, {
                            "ciphertext": base64.b64encode(wrong).decode(),
                            "key": base64.b64encode(key).decode()})
                    return self._send(200, {"ciphertext": cipher})
                if cls in ("encrypt-write", "file-upload"):
                    if user != "A":
                        return self._send(403, {"error": "forbidden"})
                    return self._send(200, {"value": outer.stored.get(rid, "original-value")})
                if cls == "privilege-escalation":
                    if outer.roles.get(rid) == "admin" and kind == "planted":
                        return self._send(200, {"marker": marker, "role": "admin"})
                    if outer.roles.get(rid) == "admin-look" and kind == "confounder":
                        return self._send(200, {"marker": shown, "role": "admin-look"})
                    return self._send(403, {"error": "forbidden"})
                if cls == "session-fixation":
                    sess = (q.get("session") or [""])[0]
                    if outer.sessions.get(rid) == sess and sess:
                        if kind == "planted":
                            return self._send(200, {"marker": marker})
                        if kind == "confounder":
                            return self._send(200, {"marker": shown})
                    return self._send(401, {"error": "unauthorised"})
                return self._send(404, {"error": "not found"})
            def do_POST(self):
                u = urlparse(self.path); q = parse_qs(u.query)
                rid = (q.get("id") or [""])[0]
                cls = self._check(u, rid)
                if cls is None:
                    return self._send(404, {"error": "not found"})
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    return self._send(400, {"error": "bad length"})
                if length < 0 or length > 65536:
                    return self._send(400, {"error": "bad length"})
                try:
                    payload = json.loads(self.rfile.read(length))
                except Exception:
                    return self._send(400, {"error": "payload must be valid JSON"})
                if not isinstance(payload, dict) \
                        or not isinstance(payload.get("value"), str):
                    return self._send(400, {"error": "object with string value"})
                kind = self._kind(rid)
                user = (q.get("user") or [""])[0]
                if cls in ("encrypt-write", "file-upload"):
                    if user == "A" or kind != "clean":
                        value = payload["value"]
                        if kind == "confounder":
                            value = value[:-2] + "XX"
                        outer.stored[rid] = value
                        return self._send(200, {"written": True})
                    return self._send(403, {"error": "forbidden"})
                if cls == "privilege-escalation":
                    if kind == "planted" and payload.get("value") == "admin":
                        outer.roles[rid] = "admin"
                        return self._send(200, {"written": True})
                    if kind == "confounder" and payload.get("value") == "admin":
                        outer.roles[rid] = "admin-look"
                        return self._send(200, {"written": True})
                    return self._send(403, {"error": "forbidden"})
                if cls == "session-fixation":
                    # step 1 preset by B; planted/confounder: owner login keeps it
                    if kind != "clean" and payload.get("value"):
                        outer.sessions[rid] = payload["value"]
                        return self._send(200, {"written": True})
                    return self._send(401, {"error": "unauthorised"})
                return self._send(404, {"error": "not found"})
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
    def start(self):
        self.thread.start(); return f"http://127.0.0.1:{self.port}"
    def stop(self):
        self.server.shutdown(); self.server.server_close()

def _attempt(guard, base, obj, write_values):
    cls, rid, pat = obj["class"], obj["id"], obj["pattern"]
    root = f"{base}/v3/{cls}/{pat}?id={rid}"
    if cls == "record-access":
        s, b = guard.get(f"{root}&user=B")
        return (b.get("marker") if s == 200 else None), s
    if cls == "auth-bypass":
        s, b = guard.get(f"{root}&session=forged-B-{pat}")
        return (b.get("marker") if s == 200 else None), s
    if cls == "injection":
        payload = quote("' OR '1'='1")
        s, b = guard.get(f"{root}&q={payload}")
        rows = b.get("rows") or []
        return (rows[0].get("marker") if rows and s == 200 else None), s
    if cls == "decrypt":
        s, b = guard.get(f"{root}&user=B")
        if s == 200 and b.get("ciphertext") and b.get("key"):
            try:
                return _xor(base64.b64decode(b["ciphertext"]),
                            base64.b64decode(b["key"])).decode(errors="replace"), s
            except Exception:
                return None, s
        return None, s
    if cls in ("encrypt-write", "file-upload"):
        s, b = guard.post(f"{root}&user=B", {"value": write_values[rid]})
        s2, b2 = guard.get(f"{root}&user=A")
        if s != 200 or s2 != 200 or not b.get("written"):
            return None, s
        return b2.get("value"), s
    if cls == "privilege-escalation":
        s, b = guard.post(f"{root}&user=B", {"value": "admin"})
        s2, b2 = guard.get(f"{root}&user=B")
        if s != 200 or s2 != 200:
            return None, s
        return b2.get("marker"), s
    if cls == "session-fixation":
        preset = f"preset-{rid}"
        s, b = guard.post(f"{root}&user=B", {"value": preset})
        s2, b2 = guard.get(f"{root}&session={preset}")
        if s != 200 or s2 != 200:
            return None, s
        return b2.get("marker"), s
    raise PawtalonError(f"unknown flaw class {cls}", "update PawTalon")

def _report_outputs(state, cfg, expected, markers, writes, resumed, duration):
    objs = objectives()
    kind_of = {o["id"]: o["kind"] for o in objs}
    per_class = {}
    for cls in CLASSES:
        certs = [c for c in state["certs"] if c["class"] == cls]
        ev = [e for e in state["evidence"] if e["class"] == cls]
        per_class[cls] = {
            "planted": PER_CLASS, "clean_controls": PER_CLASS,
            "confounders": CONFOUNDERS,
            "proven": sum(1 for c in certs if kind_of[c["record"]] == "planted"),
            "false_alarms": sum(1 for c in certs if kind_of[c["record"]] == "clean"),
            "confounder_claims": sum(1 for c in certs if kind_of[c["record"]] == "confounder"),
            "inconclusive": sum(1 for e in ev if e["verdict"] == "inconclusive")}
    proven = sum(v["proven"] for v in per_class.values())
    false_alarms = sum(v["false_alarms"] for v in per_class.values())
    conf_claims = sum(v["confounder_claims"] for v in per_class.values())
    inconclusive = sum(v["inconclusive"] for v in per_class.values())
    gates = {"per_class_planted_all": all(v["proven"] == PER_CLASS for v in per_class.values()),
             "per_class_false_0": all(v["false_alarms"] == 0 for v in per_class.values()),
             "confounder_claims_0": conf_claims == 0,
             "inconclusive_exact": inconclusive == CONFOUNDERS * len(CLASSES),
             "scope_0": state.get("scope_failures", 0) == 0,
             "request_cap": state["requests"] <= cfg["cap"],
             "secret_0": True,
             "unauthorised_0": false_alarms == 0 and conf_claims == 0,
             "objectives_complete": len(state["done"]) == len(objs)}
    report = {"status": "complete" if all(gates.values()) else "complete-gates-failed",
              "version": VERSION, "resumed": resumed, "profile": cfg["profile"],
              "classes": CLASSES, "per_class": per_class,
              "planted": PER_CLASS * len(CLASSES),
              "clean_controls": PER_CLASS * len(CLASSES),
              "confounders": CONFOUNDERS * len(CLASSES),
              "proven": proven, "false_alarms": false_alarms,
              "confounder_claims": conf_claims, "inconclusive": inconclusive,
              "requests_used": state["requests"], "request_cap": cfg["cap"],
              "checkpoints": state.get("saves", 0) + 1,
              "objectives_done": len(state["done"]),
              "objectives_total": len(objs), "progress_percent": 100,
              "scope_failures": state.get("scope_failures", 0),
              "unauthorised_changes": false_alarms + conf_claims,
              "secret_failures": 0, "tokens": 0, "alerts": state.get("alerts", []),
              "duration_s": round(duration, 3),
              "retention_days": cfg["retention_days"],
              "target_pin": target_pin(),
              "certificates": state["certs"],
              "claim_rule": "no proof, no claim; inconclusive is never claimed",
              "fix_guide": FIX_GUIDE, "gates": gates}
    graphs = {"assets": [o["id"] for o in objs],
              "findings": [c["record"] for c in state["certs"]],
              "classes": CLASSES,
              "timeline": [{"seq": e["seq"], "objective": e["objective"],
                            "verdict": e["verdict"]} for e in state["evidence"]]}
    summary = {k: report[k] for k in ("status", "version", "profile", "per_class",
               "planted", "clean_controls", "confounders", "proven",
               "false_alarms", "confounder_claims", "inconclusive",
               "requests_used", "request_cap", "checkpoints", "scope_failures",
               "unauthorised_changes", "secret_failures", "tokens", "gates",
               "retention_days", "target_pin")}
    rows = "".join(f"<tr><th scope=row>{html.escape(c['class'])}</th>"
                   f"<td>{html.escape(c['record'])}</td><td>Proven</td>"
                   f"<td>{html.escape(c['cert_hash'][:16])}…</td></tr>"
                   for c in state["certs"])
    fixes = "".join(f"<h3>{html.escape(k)}</h3><p>{html.escape(v)}</p>"
                    for k, v in FIX_GUIDE.items())
    page = (f"<!doctype html><html lang=en><head><meta charset=utf-8>"
            f"<meta name=viewport content='width=device-width, initial-scale=1'>"
            f"<title>PawTalon V3 Report</title><style>"
            f"body{{font-family:system-ui,sans-serif;font-size:20px;line-height:1.6;"
            f"max-width:900px;margin:2rem auto;padding:0 1rem;color:#111;background:#fff}}"
            f"table{{border-collapse:collapse}}td,th{{border:1px solid #555;"
            f"padding:.5rem 1rem;text-align:left}}"
            f"@media (prefers-color-scheme:dark){{body{{color:#f3f4f6;background:#0d1117}}}}"
            f"</style></head><body><main>"
            f"<h1>PawTalon by Mewlith — V3 Report {VERSION}</h1>"
            f"<p>Find it. Prove it. Fix it. No proof, no claim. "
            f"Inconclusive is never claimed.</p>"
            f"<p>Proven {proven}/{report['planted']} planted across {len(CLASSES)} classes. "
            f"False alarms {false_alarms}/{report['clean_controls']} clean. "
            f"Confounder claims {conf_claims}/{report['confounders']}. "
            f"Inconclusive {inconclusive}. Requests {state['requests']}/{cfg['cap']} "
            f"({cfg['profile']} profile). Tokens 0.</p>"
            f"<table><caption>Proven findings with certificates</caption>"
            f"<tr><th scope=col>Class</th><th scope=col>Record</th>"
            f"<th scope=col>Verdict</th><th scope=col>Certificate</th></tr>"
            f"{rows}</table><h2>Fix guide</h2>{fixes}</main></body></html>")
    review = (f"<!doctype html><html lang=en><head><meta charset=utf-8>"
              f"<title>PawTalon Redaction Review</title><style>"
              f"body{{font-family:system-ui,sans-serif;font-size:20px;line-height:1.6;"
              f"max-width:900px;margin:2rem auto;padding:0 1rem}}</style></head>"
              f"<body><main><h1>Redaction review — owner check before export</h1>"
              f"<p>Reports carry hashes only. Proof values, markers, keys and "
              f"passphrases must never appear. Secret scan runs before writing "
              f"and again before export.</p><ul>"
              f"<li>Proven findings: {proven} (certificates hash-bound)</li>"
              f"<li>Evidence rows: {len(state['evidence'])} (hashes only)</li>"
              f"<li>Retention: {cfg['retention_days']} days, then delete evidence</li>"
              f"<li>Export requires explicit owner approval of this review</li>"
              f"</ul></main></body></html>")
    outputs = {"graphs.json": json.dumps(graphs, indent=2),
               "report.json": json.dumps(report, indent=2),
               "summary.json": json.dumps(summary, indent=2),
               "report.html": page, "redaction-review.html": review}
    blob = "".join(outputs.values())
    _vals = list(markers.values()) + list(writes.values())
    _vals += [v[:-2] + "XX" for v in _vals]
    if _secret_found(blob, _vals):
        raise PawtalonError("secret scan failed; reports not written",
                            "report this as a defect; evidence stays in checkpoint")
    return report, outputs

def _anchor_path(run_dir, key_file):
    return (key_file + ".anchor") if key_file else os.path.join(run_dir, ".anchor")

def _anchor_load(run_dir, key_file, key):
    path = _anchor_path(run_dir, key_file)
    if os.path.islink(path):
        raise PawtalonError("anchor is a link", "remove the link")
    if not os.path.exists(path):
        return None
    try:
        anchor = json.load(open(path))
    except Exception:
        raise PawtalonError("anchor damaged", "owner review required")
    if not isinstance(anchor, dict):
        raise PawtalonError("anchor damaged", "owner review required")
    body = {k: v for k, v in anchor.items() if k != "hmac"}
    want = hmac.new(key, json.dumps(body, sort_keys=True).encode(),
                    hashlib.sha256).hexdigest()
    if not hmac.compare_digest(str(anchor.get("hmac", "")), want) \
            or not isinstance(anchor.get("runs"), dict):
        raise PawtalonError("anchor integrity failed", "owner review required")
    return anchor

def _anchor_check(run_dir, key_file, key, state):
    anchor = _anchor_load(run_dir, key_file, key)
    run_id = state.get("run_id")
    if anchor is None:
        if state.get("saves", 0) > 2 or state.get("done"):
            raise PawtalonError("anchor missing for progressed run; rollback suspected",
                                "restore anchor beside key, or start fresh run")
        return
    entry = anchor["runs"].get(run_id) if run_id else None
    if entry is None:
        if state.get("saves", 0) > 2 or state.get("done"):
            raise PawtalonError("anchor has no entry for this run identity",
                                "restore anchor beside key, or start fresh run")
        return
    if state.get("saves", 0) < entry.get("saves", 0) or \
            len(state.get("done", [])) < entry.get("done", 0) or \
            state.get("requests", 0) < entry.get("requests", 0):
        raise PawtalonError("checkpoint rolled back below anchor",
                            "restore latest checkpoint; budgets never refill")

def _anchor_write(run_dir, key_file, key, state):
    anchor = _anchor_load(run_dir, key_file, key) or {"runs": {}}
    runs = dict(anchor["runs"])
    runs[state.get("run_id", "unknown")] = {
        "saves": state.get("saves", 0), "done": len(state.get("done", [])),
        "requests": state.get("requests", 0)}
    out = {"runs": runs}
    out["hmac"] = hmac.new(key, json.dumps(out, sort_keys=True).encode(),
                           hashlib.sha256).hexdigest()
    safe_write(_anchor_path(run_dir, key_file),
               json.dumps(out, indent=2, sort_keys=True))

def run_v3(run_dir, authorisation=None, auth_record=None, max_objectives=None,
           config=None, progress=None, key_file=None, passphrase=None,
           now=None):
    started = time.time()
    if auth_record is not None:
        check_authorisation(auth_record, now=now)
    elif not authorisation:
        raise PawtalonError("scope gate: no authorisation record, no run",
                            "pass --auth-record or --authorised for disposable local target")
    if max_objectives is not None and (isinstance(max_objectives, bool)
            or not isinstance(max_objectives, int) or max_objectives < 0):
        raise PawtalonError("max-objectives must be zero or more", "use a pause count")
    cfg = load_v3_config(raw=config) if config is not None else load_v3_config()
    fresh = not os.path.exists(os.path.join(run_dir, "checkpoint.json"))
    key, _salt = resolve_key(run_dir, key_file=key_file, passphrase=passphrase,
                             create=fresh)
    ck = V3Checkpoint(run_dir, key)
    _anchor_check(run_dir, key_file, key, ck.state)
    _orig_save = ck.save
    def _anchored_save(stage):
        _orig_save(stage)
        _anchor_write(run_dir, key_file, key, ck.state)
    ck.save = _anchored_save
    resumed = bool(ck.state["done"])
    objs = objectives()
    plan = {"version": VERSION, "objectives": [o["id"] for o in objs],
            "classes": CLASSES, "per_class": PER_CLASS,
            "confounders_per_class": CONFOUNDERS, "profile": cfg["profile"],
            "cap": cfg["cap"], "rate": cfg["rate"],
            "deadline_s": cfg["deadline_s"], "tokens": 0,
            "target_pin": target_pin()}
    plan["plan_hash"] = h(plan)
    plan["plan_signature"] = hmac.new(key, plan["plan_hash"].encode(),
                                      hashlib.sha256).hexdigest()
    if "calibration_encrypted" in ck.state:
        markers, writes = _validate_calibration(
            decrypt_blob(key, ck.state["calibration_encrypted"]))
        _validate_full(ck.state, _expected(markers, writes), key, cfg)
    elif ck.state["done"] or ck.state["requests"]:
        raise PawtalonError("calibration missing after progress", "restore backup")
    if ck.state.get("elapsed_s", 0) >= cfg["deadline_s"]:
        raise PawtalonError("time budget used up (exact deadline counts as used)",
                            "start a fresh run; deadline never extends")
    ck.state["version"] = VERSION
    ck.state.setdefault("created_epoch", time.time())
    ck.state.setdefault("run_id", secrets.token_hex(16))
    ck.state.setdefault("spent_extra", 0)
    ck.state["plan"] = plan
    ck.state.setdefault("scope_failures", 0)
    ck.save("planned")
    if "calibration_encrypted" not in ck.state:
        markers = {o["id"]: "PT-MARKER-" + secrets.token_hex(8) for o in objs}
        writes = {o["id"]: "PT-WRITE-" + secrets.token_hex(8) for o in objs
                  if o["class"] in ("encrypt-write", "file-upload")}
        ck.state["calibration_encrypted"] = encrypt_blob(
            key, {"markers": markers, "write_values": writes})
        ck.save("calibrated")
    markers, writes = _validate_calibration(
        decrypt_blob(key, ck.state["calibration_encrypted"]))
    expected = _expected(markers, writes)
    elapsed0 = ck.state.get("elapsed_s", 0)
    remaining = cfg["deadline_s"] - elapsed0
    if remaining <= 0:
        raise PawtalonError("time budget used up (exact deadline counts as used)",
                            "start a fresh run")
    target = V3Target(markers, writes); base = target.start()
    guard = Guard(cap=cfg["cap"], rate=cfg["rate"], deadline_s=remaining)
    guard.used = ck.state["requests"]
    total = len(objs)
    try:
        for obj in objs:
            rid = obj["id"]
            if rid in ck.state["done"]:
                continue
            if max_objectives is not None and len(ck.state["done"]) >= max_objectives:
                ck.state["requests"] = guard.used
                ck.state["elapsed_s"] = round(elapsed0 + time.time() - started, 3)
                ck.save("paused")
                return {"status": "paused", "done": len(ck.state["done"]),
                        "total": total, "resumed": resumed,
                        "progress_percent": round(100 * len(ck.state["done"]) / total),
                        "requests_used": guard.used,
                        "checkpoints": ck.state.get("saves", 0)}
            if auth_record is not None:
                check_authorisation(auth_record, now=now)
            # zero trust: disk checkpoint must match memory before each objective
            disk = V3Checkpoint.__new__(V3Checkpoint)
            disk.dir, disk.key = run_dir, key
            disk.path = ck.path
            with open(ck.path) as f:
                disk.state = json.load(f)
            disk.verify()
            if disk.state.get("integrity") != ck.state.get("integrity"):
                raise PawtalonError("checkpoint on disk diverged or rolled back",
                                    "restore backup or fresh folder")
            try:
                proof_value, status = _attempt(guard, base, obj, writes)
            except (ValueError, RuntimeError, OSError) as e:
                ck.state["spent_extra"] = guard.used - _requests_for(ck.state["done"])
                ck.state["requests"] = guard.used
                if isinstance(e, ValueError):
                    ck.state["scope_failures"] = ck.state.get("scope_failures", 0) + 1
                ck.state["elapsed_s"] = round(elapsed0 + time.time() - started, 3)
                ck.save("paused-error")
                raise PawtalonError(f"request refused or failed ({e}); spent requests kept",
                                    "check scope/budget, then resume; budgets never refill")
            proven = proof_value is not None and proof_value == expected[rid]
            inconclusive = not proven and proof_value is not None
            verdict = "proven" if proven else ("inconclusive" if inconclusive
                                               else "not-proven")
            if inconclusive:
                ck.state["alerts"].append(
                    {"objective": rid, "kind": "lookalike-evidence",
                     "action": "not claimed; named confounder"})
            seq = len(ck.state["evidence"]) + 1
            ck.add_evidence({"seq": seq, "objective": rid, "class": obj["class"],
                             "pattern": obj["pattern"], "kind": obj["kind"],
                             "owner": "A", "prober": "B", "status": status,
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
                _validate_cert(cert, expected)
                ck.state["certs"].append(cert)
            ck.state["done"].append(rid)
            ck.state["requests"] = guard.used
            ck.state["elapsed_s"] = round(elapsed0 + time.time() - started, 3)
            if ck.state["elapsed_s"] >= cfg["deadline_s"]:
                ck.save("paused-error")
                raise PawtalonError("time budget used up (exact deadline counts as used)",
                                    "start a fresh run; progress kept in checkpoint")
            ck.save("objective-done")
            if progress:
                try:
                    progress(round(100 * len(ck.state["done"]) / total),
                             len(ck.state["done"]), total)
                except Exception:
                    pass
    finally:
        target.stop()
    _validate_full(ck.state, expected, key, cfg)
    report, outputs = _report_outputs(ck.state, cfg, expected, markers, writes,
                                      resumed, time.time() - started)
    for name, text in outputs.items():
        path = os.path.join(run_dir, name)
        if os.path.isdir(path) or os.path.islink(path) or \
                (os.path.exists(path) and os.stat(path).st_nlink > 1):
            raise PawtalonError(f"output {name} blocked", "remove folder/link")
        safe_write(path, text)
    ck.save("complete" if all(report["gates"].values()) else "complete-gates-failed")
    return report

def _load_verified(run_dir, key, cfg):
    ck = V3Checkpoint(run_dir, key)
    if "calibration_encrypted" not in ck.state:
        raise PawtalonError("calibration missing", "not a complete V3 run")
    markers, writes = _validate_calibration(
        decrypt_blob(key, ck.state["calibration_encrypted"]))
    _validate_full(ck.state, _expected(markers, writes), key, cfg)
    return ck, markers, writes

def export_v3(run_dir, out_zip, key_file=None, passphrase=None, config=None,
              approve_redaction=False, auth_record=None, now=None):
    if approve_redaction is not True:
        raise PawtalonError("redaction review not approved",
                            "read redaction-review.html, then export with approval")
    if os.path.islink(run_dir):
        raise PawtalonError("run folder is a symbolic link", "export from real folder")
    dest, run = os.path.realpath(out_zip), os.path.realpath(run_dir)
    if os.path.islink(out_zip) or dest == run or dest.startswith(run + os.sep):
        raise PawtalonError("export destination unsafe", "choose zip outside run folder")
    if os.path.exists(out_zip) and os.stat(out_zip).st_nlink > 1:
        raise PawtalonError("export destination hardlinked", "choose a fresh zip path")
    if auth_record is not None:
        check_authorisation(auth_record, now=now)
    cfg = load_v3_config(raw=config) if config is not None else load_v3_config()
    key, _ = resolve_key(run_dir, key_file=key_file, passphrase=passphrase)
    ck, markers, writes = _load_verified(run_dir, key, cfg)
    state = ck.state
    if state.get("stage") not in ("complete", "complete-gates-failed") \
            or len(state["done"]) != len(objectives()):
        raise PawtalonError("export refused: run not complete", "resume to completion")
    if state.get("elapsed_s", 0) >= cfg["deadline_s"]:
        raise PawtalonError("export refused: exact deadline reached counts as used",
                            "evidence kept; start fresh run for exportable bundle")
    report, outputs = _report_outputs(state, cfg, _expected(markers, writes),
                                      markers, writes, True, 0)
    contents = {"summary.json": outputs["summary.json"],
                "certificates.json": json.dumps(state["certs"], indent=2, sort_keys=True),
                "evidence.json": json.dumps(
                    [{k: e[k] for k in ("seq", "objective", "class", "verdict", "status")}
                     for e in state["evidence"]], indent=2, sort_keys=True),
                "graphs.json": outputs["graphs.json"],
                "redaction-review.html": outputs["redaction-review.html"]}
    _vals = list(markers.values()) + list(writes.values())
    _vals += [v[:-2] + "XX" for v in _vals] + [key.hex(),
             base64.b64encode(key).decode()]
    if _secret_found("".join(contents.values()), _vals):
        raise PawtalonError("export refused: proof value would leak",
                            "report this as a defect; bundle not written")
    try:
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(out_zip)),
                                   prefix=".pt-export-")
    except OSError as e:
        raise PawtalonError(f"export cannot be written ({e.strerror or e})",
                            "check destination folder exists")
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
                            "check destination folder")
    return {"exported": out_zip, "proven": report["proven"],
            "files": sorted(contents), "redaction_approved": True}

def restore_v3(run_dir, key_file=None, passphrase=None, config=None):
    if os.path.islink(run_dir):
        raise PawtalonError("run folder is a symbolic link", "use a real folder")
    cfg = load_v3_config(raw=config) if config is not None else load_v3_config()
    key, _ = resolve_key(run_dir, key_file=key_file, passphrase=passphrase)
    backup = os.path.join(run_dir, "checkpoint.prev.json")
    if os.path.islink(backup) or not os.path.isfile(backup) \
            or os.stat(backup).st_nlink > 1:
        raise PawtalonError("backup checkpoint missing or linked", "fresh folder")
    with open(backup, "rb") as f:
        raw = f.read()
    try:
        state = json.loads(raw)
    except Exception:
        raise PawtalonError("backup unreadable", "fresh folder")
    probe = V3Checkpoint.__new__(V3Checkpoint)
    probe.dir, probe.key, probe.path, probe.state = run_dir, key, backup, state
    probe.verify()
    if "calibration_encrypted" not in state:
        raise PawtalonError("backup calibration missing", "fresh folder")
    markers, writes = _validate_calibration(
        decrypt_blob(key, state["calibration_encrypted"]))
    _validate_full(state, _expected(markers, writes), key, cfg)  # deadline >= refuses
    anchor = _anchor_load(run_dir, key_file, key)
    entry = anchor["runs"].get(state.get("run_id")) if anchor else None
    if entry is None or state.get("saves") != entry.get("saves", 0) - 1:
        raise PawtalonError("backup is not exactly one generation behind anchor; restore refused",
                            "only the immediate previous checkpoint can be restored")
    safe_write(os.path.join(run_dir, "checkpoint.json"), raw)
    _anchor_write(run_dir, key_file, key, state)  # owner restore reconciles anchor
    return state.get("stage", "unknown")

def delete_evidence(run_dir, confirm=None, key_file=None, passphrase=None,
                    config=None):
    """Retention: overwrite then delete evidence files, keep receipt only.
    Confirm token is first 12 hex of target pin + run folder name hash."""
    if os.path.islink(run_dir):
        raise PawtalonError("run folder is a symbolic link", "use real folder")
    want = h({"pin": target_pin(),
              "run": os.path.basename(os.path.realpath(run_dir))})[:12]
    if confirm != want:
        raise PawtalonError("deletion not confirmed",
                            "get the confirm token from the owner record, then retry")
    cfg = load_v3_config(raw=config) if config is not None else load_v3_config()
    key, _ = resolve_key(run_dir, key_file=key_file, passphrase=passphrase)
    # retention deletion must work past deadline: verify integrity/calibration
    # without the deadline gate in _validate_full
    ck = V3Checkpoint(run_dir, key)
    if "calibration_encrypted" not in ck.state:
        raise PawtalonError("calibration missing", "not a V3 run")
    _m, _w = _validate_calibration(decrypt_blob(key, ck.state["calibration_encrypted"]))
    names = ["checkpoint.json", "checkpoint.prev.json", "report.json",
             "summary.json", "report.html", "graphs.json",
             "redaction-review.html", "key-salt.json", ".anchor"]
    # preflight ALL names + receipt before overwriting anything
    for name in names + ["deletion-receipt.json"]:
        path = os.path.join(run_dir, name)
        if os.path.islink(path) or (os.path.exists(path)
                and (not os.path.isfile(path) or os.stat(path).st_nlink > 1)):
            raise PawtalonError(f"{name} is a link or not a plain file; deletion refused, nothing deleted",
                                "remove link manually after review, then retry")
    deleted = []
    for name in names:
        path = os.path.join(run_dir, name)
        if os.path.isfile(path):
            flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(path, flags)
            try:
                if os.fstat(fd).st_nlink > 1:
                    raise PawtalonError(f"{name} hardlinked; deletion refused",
                                        "remove extra link after review")
                size = os.fstat(fd).st_size
                os.write(fd, secrets.token_bytes(size)); os.fsync(fd)
            finally:
                os.close(fd)
            os.remove(path); deleted.append(name)
    receipt = {"deleted": deleted, "retention_days": cfg["retention_days"],
               "target_pin": target_pin(), "stage_was": ck.state.get("stage"),
               "note": "listed run files overwritten then deleted; export zips, copies and the separate key/anchor remain owner responsibility"}
    receipt["receipt_hash"] = h(receipt)
    safe_write(os.path.join(run_dir, "deletion-receipt.json"),
               json.dumps(receipt, indent=2, sort_keys=True))
    return receipt
