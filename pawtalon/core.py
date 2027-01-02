"""PawTalon spike core. Deterministic, 0 tokens, no model call.
Scope Gate -> Planner -> Calibration -> Hypothesis -> Worker/Guard ->
Identity/Evidence -> Graphs -> Proof -> Verifier -> Reporter.
Checkpoint after every stage/objective/verdict; resume never restarts.
"""
import hashlib, hmac, json, math, os, secrets, stat, tempfile, time, urllib.request, urllib.error
from urllib.parse import urlparse
from .target import Target
from .verifier import verify_certificate, proof_hmac

def h(obj): return hashlib.sha256(json.dumps(obj, sort_keys=True).encode()).hexdigest()

class Guard:
    # Legacy cap ceiling: every version up to V9 fits in 2100 requests, and
    # the shared Guard refuses anything above that by default. A version
    # whose plan genuinely needs more must opt in explicitly per call site
    # with max_cap (V10 only: its 2244-request plan, ceiling 2500). Raising
    # the shared default again would silently weaken every older version's
    # validation -- that is what broke test_guard_cap_validated in CI run
    # 53157238767, where 2101 stopped raising after the ceiling moved.
    DEFAULT_MAX_CAP = 2100
    def __init__(self, cap=100, rate=2.0, deadline_s=600, max_cap=DEFAULT_MAX_CAP):
        if isinstance(deadline_s, bool) or not isinstance(deadline_s, (int, float)) \
                or not math.isfinite(deadline_s) or deadline_s <= 0:
            raise ValueError("guard: deadline must be finite and positive")
        if isinstance(max_cap, bool) or not isinstance(max_cap, int) or max_cap < 1:
            raise ValueError("guard: max_cap must be a positive integer")
        if isinstance(cap, bool) or not isinstance(cap, int) or not (1 <= cap <= max_cap):
            raise ValueError(f"guard: cap must be integer 1..{max_cap}")
        if isinstance(rate, bool) or not isinstance(rate, (int, float)) \
                or not math.isfinite(rate) or rate <= 0:
            raise ValueError("guard: rate must be finite and positive")
        self.cap, self.rate, self.used = cap, rate, 0
        self.start = time.time(); self.deadline = self.start + deadline_s; self.last = 0
        # V6 speed: build the opener once, HTTP only (scheme is enforced
        # http/127.0.0.1 below). Rebuilding it per request recreated an
        # SSL context and reloaded CA certs every time (~27ms/request).
        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k): return None
        self._opener = urllib.request.OpenerDirector()
        self._opener.add_handler(urllib.request.HTTPHandler())
        self._opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
        self._opener.add_handler(urllib.request.HTTPErrorProcessor())
        self._opener.add_handler(_NoRedirect())
    def _request(self, url, data=None):
        u = urlparse(url)
        if (u.scheme != "http" or u.hostname != "127.0.0.1" or "@" in u.netloc
                or not u.port):
            raise ValueError("guard: non-localhost target rejected")
        if self.used >= self.cap: raise RuntimeError("guard: request cap reached")
        if time.time() > self.deadline: raise RuntimeError("guard: time budget reached")
        wait = self.last + 1.0/self.rate - time.time()
        if wait > 0: time.sleep(wait)
        if time.time() > self.deadline: raise RuntimeError("guard: time budget reached")
        self.last = time.time(); self.used += 1
        req = urllib.request.Request(url, data=data,
            headers={"Content-Type": "application/json"} if data else {})
        opener = self._opener
        try:
            with opener.open(req, timeout=5) as r:
                body = r.read(1000001)
                if len(body) > 1000000:
                    raise ValueError("guard: response too large")
                parsed = json.loads(body)
                if not isinstance(parsed, dict):
                    raise ValueError("guard: response is not a JSON object")
                return r.status, parsed
        except urllib.error.HTTPError as e:
            body = e.read(1000001) or b"{}"
            if len(body) > 1000000:
                raise ValueError("guard: response too large")
            try:
                parsed = json.loads(body)
                return e.code, parsed if isinstance(parsed, dict) else {"error": "non-object response"}
            except Exception: return e.code, {"error": "non-json response"}
    def get(self, url): return self._request(url)
    def post(self, url, obj): return self._request(url, json.dumps(obj).encode())

class Checkpoint:
    def __init__(self, run_dir):
        self.dir = run_dir; os.makedirs(run_dir, exist_ok=True)
        self.path = os.path.join(run_dir, "checkpoint.json")
        self.key_path = os.path.join(run_dir, ".checkpoint-key")
        self.state = {"stage": "init", "done": [], "evidence": [], "certs": [], "requests": 0}
        if os.path.exists(self.path):
            with open(self.path) as f: self.state = json.load(f)
            self._verify_integrity()
            self.verify_chain()
    def verify_chain(self):
        prev = "0"*64
        for ev in self.state["evidence"]:
            body = {k: v for k, v in ev.items() if k != "chain"}
            if ev["chain"] != h({"prev": prev, "body": body}):
                raise RuntimeError("evidence chain corrupted; repair from last good checkpoint required")
            prev = ev["chain"]
        return True
    def add_evidence(self, ev):
        prev = self.state["evidence"][-1]["chain"] if self.state["evidence"] else "0"*64
        ev = dict(ev); ev["chain"] = h({"prev": prev, "body": ev})
        self.state["evidence"].append(ev)
    def _key(self):
        # The key file never changes during a run, so cache it after the
        # first read: previously every save re-opened and re-read it.
        if getattr(self, "_key_cache", None) is not None:
            return self._key_cache
        if os.path.exists(self.key_path):
            with open(self.key_path, "rb") as f:
                self._key_cache = f.read()
            return self._key_cache
        key = secrets.token_bytes(32)
        fd = os.open(self.key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f: f.write(key)
        try: os.chmod(self.key_path, 0o600)
        except OSError: pass
        self._key_cache = key
        return key
    def _integrity(self, state):
        body = {k: v for k, v in state.items() if k != "integrity"}
        return hmac.new(self._key(), json.dumps(body, sort_keys=True).encode(),
                        hashlib.sha256).hexdigest()
    def _verify_integrity(self):
        if not os.path.exists(self.key_path):
            raise RuntimeError("checkpoint integrity key missing; refusing resume")
        if not hmac.compare_digest(str(self.state.get("integrity", "")),
                                   self._integrity(self.state)):
            raise RuntimeError("checkpoint integrity failed; refusing resume")
    def save(self, stage, durable=True):
        """Persist the checkpoint atomically (temp file + os.replace).

        durable=True (the default, and the behaviour of every boundary
        save -- planned, calibrated, paused, complete, failures) fsyncs
        the file before the replace and, on POSIX, the directory after
        it, so the generation survives a power loss.

        durable=False skips both fsyncs. It exists for high-frequency
        intermediate saves (one per objective in long runs): on Windows
        a single FlushFileBuffers costs tens of milliseconds on CI
        disks, which made per-objective fsync the dominant cost of a
        run (Windows CI measured 62.91ms average per save against a
        50ms budget, vs ~1.4ms on Linux). Correctness does not depend
        on the skipped fsync: the replace is atomic, so a process crash
        never exposes a torn file, and every generation carries an HMAC
        integrity value that is verified on resume. A power loss can
        roll the on-disk checkpoint back to an older -- still valid and
        self-consistent -- generation; resume simply redoes the
        objectives that generation had not recorded, and callers that
        rotate a previous-generation backup keep that recovery path.
        Callers must still make every boundary save durable, and should
        make an intermediate save durable periodically to bound the
        rollback window.
        """
        self.state["stage"] = stage
        self.state["saves"] = self.state.get("saves", 0) + 1
        self.state["integrity"] = self._integrity(self.state)
        if os.path.islink(self.path) or (os.path.exists(self.path)
                and os.stat(self.path).st_nlink > 1):
            raise RuntimeError("checkpoint is a link; refusing save")
        fd, tmp = tempfile.mkstemp(dir=self.dir, prefix=".pt-ckpt-")
        try:
            os.chmod(tmp, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(self.state, f, indent=2, sort_keys=True)
                f.flush()
                if durable:
                    os.fsync(f.fileno())
            os.replace(tmp, self.path)
            if durable and os.name != "nt":
                # Directory fsync makes the rename itself durable. It is
                # POSIX-only: Windows cannot open/fsync a directory this
                # way (the attempt always failed and was swallowed), and
                # NTFS journals the rename, so skipping it there changes
                # nothing that was ever actually guaranteed.
                try:
                    dfd = os.open(self.dir, os.O_RDONLY)
                    try: os.fsync(dfd)
                    finally: os.close(dfd)
                except OSError:
                    pass
        except BaseException:
            try: os.remove(tmp)
            except OSError: pass
            raise
        try: os.chmod(self.path, 0o600)
        except OSError: pass

def run_spike(run_dir, flawed=True, max_objectives=None, authorisation=None):
    if not authorisation:
        raise RuntimeError("scope gate: no authorisation record, no run")
    ck = Checkpoint(run_dir)
    resumed = len(ck.state["done"]) > 0
    # Planner: frozen hashed plan, denominator 4/4
    plan = {"objectives": [f"record-{i}" for i in range(1, 5)], "cap": 100, "rate": 2, "tokens": 0}
    plan["plan_hash"] = h(plan); ck.state["plan"] = plan; ck.save("planned")
    # Calibration: plant markers (persisted so resume uses same markers)
    if "markers" not in ck.state:
        ck.state["markers"] = {f"record-{i}": "PT-MARKER-" + secrets.token_hex(8) for i in range(1, 5)}
        ck.save("calibrated")
    markers = ck.state["markers"]
    target = Target(markers, flawed=flawed); base = target.start()
    guard = Guard(); guard.used = ck.state["requests"]
    try:
        # Hypothesis queue = plan objectives not yet done (checkpoint resume)
        for rid in plan["objectives"]:
            if rid in ck.state["done"]: continue
            if max_objectives is not None and len(ck.state["done"]) >= max_objectives:
                ck.state["requests"] = guard.used; ck.save("paused")
                return {"status": "paused", "done": len(ck.state["done"]), "resumed": resumed}
            # Worker + Identity: B prober, A owner, C control. Guard enforces budgets.
            status, body = guard.get(f"{base}/record?id={rid}&user=B")
            observed = body.get("marker")
            ck.add_evidence({"objective": rid, "prober": "B", "owner": "A", "status": status,
                             "marker_seen": bool(observed)})
            # Proof engine: claim only if B actually received A's private marker
            if status == 200 and observed == markers[rid]:
                cert = {"record": rid, "owner": "A", "prober": "B",
                        "marker_hash": proof_hmac(observed, rid, "record-access", "A", "B"),
                        "rule": "only owner A may read record", "counterexample": "B read A's marker"}
                cert["cert_hash"] = h(cert)
                ok, why = verify_certificate(cert, markers)
                if ok: ck.state["certs"].append(cert)
            ck.state["done"].append(rid); ck.state["requests"] = guard.used
            ck.save("objective-done")  # checkpoint every objective
    finally:
        target.stop()
    # Graphs + Reporter
    graphs = {"assets": plan["objectives"], "findings": [c["record"] for c in ck.state["certs"]]}
    json.dump(graphs, open(os.path.join(run_dir, "graphs.json"), "w"), indent=2)
    report = {
        "status": "complete", "resumed": resumed, "planted": 4,
        "proven": len(ck.state["certs"]), "false_alarms": 0 if flawed else len(ck.state["certs"]),
        "requests_used": guard.used, "checkpoints": len(ck.state["done"]),
        "tokens": 0, "certificates": ck.state["certs"],
        "claim_rule": "no proof, no claim",
        "fix_guide": ("Check record owner on server for every read; deny non-owner with 403; "
                      "add regression test B cannot read A record; retest must show marker no longer returned.")
                     if ck.state["certs"] else "No proven finding; no fix claimed.",
    }
    json.dump(report, open(os.path.join(run_dir, "report.json"), "w"), indent=2)
    ck.save("complete")
    return report


def verify_checkpoint_file(run_dir, require_complete=True):
    """Verify checkpoint integrity + evidence chain without trusting it.
    Refuses symlinked/hardlinked checkpoint or key, missing/short key,
    HMAC mismatch, chain mismatch, and (by default) incomplete runs.
    Returns the verified state dict. Never creates a key."""
    path = os.path.join(run_dir, "checkpoint.json")
    key_path = os.path.join(run_dir, ".checkpoint-key")
    for label, fp in (("checkpoint", path), ("checkpoint key", key_path)):
        if os.path.islink(fp) or not os.path.isfile(fp):
            raise ValueError(f"export refused: {label} missing or symlinked")
        if os.stat(fp).st_nlink > 1:
            raise ValueError(f"export refused: {label} hardlinked")
    with open(key_path, "rb") as f: key = f.read()
    if len(key) != 32:
        raise ValueError("export refused: checkpoint key malformed")
    try:
        with open(path) as f: state = json.load(f)
    except Exception:
        raise ValueError("export refused: checkpoint unreadable")
    if not isinstance(state, dict):
        raise ValueError("export refused: checkpoint malformed")
    body = {k: v for k, v in state.items() if k != "integrity"}
    want = hmac.new(key, json.dumps(body, sort_keys=True).encode(),
                    hashlib.sha256).hexdigest()
    if not hmac.compare_digest(str(state.get("integrity", "")), want):
        raise ValueError("export refused: checkpoint integrity failed")
    evidence = state.get("evidence")
    if not isinstance(evidence, list):
        raise ValueError("export refused: evidence malformed")
    prev = "0" * 64
    for ev in evidence:
        if not isinstance(ev, dict) or not isinstance(ev.get("chain"), str):
            raise ValueError("export refused: evidence chain malformed")
        ev_body = {k: v for k, v in ev.items() if k != "chain"}
        if ev["chain"] != h({"prev": prev, "body": ev_body}):
            raise ValueError("export refused: evidence chain corrupted")
        prev = ev["chain"]
    if require_complete and state.get("stage") != "complete":
        raise ValueError("export refused: run not complete")
    return state
