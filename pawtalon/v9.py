"""PawTalon V9: owner-authorised staging adapter, local first.

Safe HTTP adapter for a localhost / private-LAN target the owner runs, or a
staging URL the owner explicitly authorises in a signed record. The signature proves the operator holds the owner key; it does not by itself prove target ownership, so only ever sign for targets you own. Read-only
probes only (GET / HEAD / OPTIONS), allowlisted exact hosts, rate + request
caps, redirects never followed, no destructive methods, no secret extraction
(env/debug bodies are never read or stored; cookie values and account tokens
are never stored). IDOR is proven only with two owner test accounts and a
private marker. Deterministic, 0 tokens, no LLM. No proof, no claim:
status-only evidence is a candidate, never a finding.
"""
import hashlib, hmac, html, http.client, ipaddress, json, math, os, re
import secrets, socket, ssl, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, quote

from .core import h
from .v2 import PawtalonError, safe_write
from .v3 import resolve_key
from .v8 import load_owner_key, RunLock

VERSION = "9.0.0-dev"
CLASSES = ["security-headers", "cookie-flags", "cors-reflection",
           "cache-sensitive", "error-disclosure", "env-path-status",
           "debug-path-status", "open-redirect", "idor-marker",
           "version-disclosure"]
PER_CLASS, CONFOUNDERS = 5, 2
NEVER_CLAIM = ["boot-sector", "kernel", "firmware", "bootkit",
               "real-buffer-overflow", "real-use-after-free",
               "cpu-side-channel", "rowhammer", "dma-port",
               "wifi-evil-twin", "arp-spoofing-live-network", "bgp-hijack",
               "tls-downgrade-live-network", "hardware-supply-chain",
               "real-malware-execution", "live-dos",
               "production-target", "unauthorised-target",
               "destructive-probe", "secret-extraction"]
SCOPES = ("disposable-local-self-test", "owner-authorised-local-read-only",
          "owner-authorised-staging-read-only")
PROFILES = {"gentle": {"cap": 60, "rate": 1.0, "deadline_s": 600},
            "standard": {"cap": 150, "rate": 5.0, "deadline_s": 600},
            "fast-local": {"cap": 150, "rate": 100.0, "deadline_s": 600}}
DEFAULT_CONFIG = {"profile": "standard", "tokens": 0,
                  "target": "owner-authorised-staging",
                  "identities": ["A", "B", "C"], "version": VERSION,
                  "retention_days": 90}
RULES = {
    "security-headers": "HTML response missing at least two of CSP, X-Content-Type-Options, Referrer-Policy, frame protection is proven from the response headers themselves.",
    "cookie-flags": "A session-like cookie set without HttpOnly, or without SameSite, is proven from Set-Cookie flags only; the value is never stored.",
    "cors-reflection": "An untrusted Origin reflected in Access-Control-Allow-Origin together with credentials allowed is proven; wildcard without credentials is only a candidate.",
    "cache-sensitive": "An authenticated page containing the private marker served with public cache headers is proven; public pages cached publicly are not claimed.",
    "error-disclosure": "A 5xx body containing stack-trace markers is proven by pattern name only; the body is never stored.",
    "env-path-status": "Status only, body never read. Proven only when the owner marker header is present; a bare 200 is a candidate, never a finding.",
    "debug-path-status": "Status only, body never read. Proven only when the owner marker header is present; a bare 200 is a candidate, never a finding.",
    "open-redirect": "A redirect Location to a host outside the allowlist is proven; redirects are never followed.",
    "idor-marker": "Account B's private marker read with account A's token, after B itself reads it, is proven. A public marker is inconclusive.",
    "version-disclosure": "A Server or X-Powered-By header carrying a version number is proven from the header; a bare product name is not claimed.",
}
FIX_GUIDE = {
    "security-headers": "Add Content-Security-Policy, X-Content-Type-Options: nosniff, Referrer-Policy and frame protection (CSP frame-ancestors or X-Frame-Options) on every HTML response. Retest: rerun the probe; it must report not_found.",
    "cookie-flags": "Set session cookies with HttpOnly, Secure (on HTTPS) and SameSite=Lax or Strict, and scope Path narrowly. Retest: rerun the probe; flags must be present.",
    "cors-reflection": "Reflect only allowlisted origins, never arbitrary Origin with credentials. Retest: untrusted Origin must not be reflected.",
    "cache-sensitive": "Send Cache-Control: no-store on authenticated/private responses. Retest: private marker page must not be publicly cacheable.",
    "error-disclosure": "Return generic error pages; log stack traces server-side only. Retest: 5xx body must contain no stack markers.",
    "env-path-status": "Block dotfiles at the server/CDN and keep secrets outside the web root; rotate anything that was exposed. Retest: path must return 403/404. PawTalon never reads the body.",
    "debug-path-status": "Disable debug endpoints and version-control exposure in staging/production. Retest: path must return 403/404. PawTalon never reads the body.",
    "open-redirect": "Allow only relative or allowlisted redirect targets. Retest: external next/return values must be ignored or rejected.",
    "idor-marker": "Check ownership on every record read server-side; use unguessable ids as defence in depth only. Retest: account A must get 403/404 for B's marker record.",
    "version-disclosure": "Remove version numbers from Server and X-Powered-By headers. Retest: headers must carry no version.",
}

def load_v9_config(path=None, raw=None):
    cfg = dict(DEFAULT_CONFIG); data = raw
    if path:
        try:
            def no_dupes(pairs):
                obj = {}
                for k, v in pairs:
                    if k in obj:
                        raise PawtalonError(f"duplicate config key: {k}", "keep each key once")
                    obj[k] = v
                return obj
            with open(path) as f:
                data = json.load(f, object_pairs_hook=no_dupes)
        except PawtalonError:
            raise
        except FileNotFoundError:
            raise PawtalonError("config file not found", "check the --config path")
        except Exception:
            raise PawtalonError("config file is not valid JSON", "fix the JSON syntax")
    if data is not None:
        if not isinstance(data, dict):
            raise PawtalonError("config must be a JSON object", "use the example shape")
        if data.get("_expanded") is True:
            prof = PROFILES.get(data.get("profile"), {}) \
                if isinstance(data.get("profile"), str) else {}
            if any(data.get(k) != prof.get(k) for k in ("cap", "rate", "deadline_s")):
                raise PawtalonError("config budget keys do not match profile",
                                    "remove cap/rate/deadline_s")
            data = {k: v for k, v in data.items()
                    if k not in ("cap", "rate", "deadline_s", "_expanded")}
        unknown = set(data) - set(DEFAULT_CONFIG)
        if unknown:
            raise PawtalonError(f"unknown config keys: {sorted(map(str, unknown))}",
                                "remove them")
        cfg.update(data)
    if cfg["profile"] not in PROFILES:
        raise PawtalonError("config profile unknown", f"use one of {sorted(PROFILES)}")
    if cfg["tokens"] != 0 or isinstance(cfg["tokens"], bool) \
            or not isinstance(cfg["tokens"], int):
        raise PawtalonError("config tokens must be 0", "set tokens 0; V9 needs no LLM")
    if cfg["target"] != "owner-authorised-staging":
        raise PawtalonError("config target mismatch", "set target owner-authorised-staging")
    if cfg["identities"] != ["A", "B", "C"]:
        raise PawtalonError("config identities must be A B C", "owner, prober, control")
    if cfg["version"] != VERSION:
        raise PawtalonError("config version mismatch", f"set version {VERSION}")
    rd = cfg["retention_days"]
    if isinstance(rd, bool) or not isinstance(rd, int) or not (1 <= rd <= 365):
        raise PawtalonError("retention_days must be 1..365", "set a sane retention")
    cfg.update(PROFILES[cfg["profile"]]); cfg["_expanded"] = True
    return cfg

# --- target / scope gate -------------------------------------------------
_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$")

def _host_kind(host):
    """loopback / private / public by literal IP or name, before DNS."""
    if host in ("localhost",):
        return "loopback"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return "name"
    if ip.is_loopback:
        return "loopback"
    if not ip.is_global:
        return "private"
    return "public"

def validate_target(url, allow_hosts=None, staging=False, self_test=False):
    if not isinstance(url, str) or not url.strip():
        raise PawtalonError("scope gate: no target URL", "pass --target-url you own")
    u = urlparse(url.strip())
    if u.scheme not in ("http", "https"):
        raise PawtalonError("scope gate: target must be http or https", "use your staging URL")
    if u.username or u.password:
        raise PawtalonError("scope gate: credentials in URL refused",
                            "pass tokens via environment variables only")
    if u.fragment or u.query:
        raise PawtalonError("scope gate: target URL must be a bare origin",
                            "remove query/fragment")
    if u.path not in ("", "/"):
        raise PawtalonError("scope gate: target URL must be a bare origin",
                            "remove the path; probes use fixed paths")
    host = (u.hostname or "").lower()
    if not host or "_" in host or not _HOST_RE.match(host.replace(":", "")) \
            and ":" not in host:
        raise PawtalonError("scope gate: target host malformed", "check the URL")
    try:
        port = u.port
    except ValueError:
        raise PawtalonError("scope gate: target port malformed", "check the URL")
    if port is not None and not (1 <= port <= 65535):
        raise PawtalonError("scope gate: target port out of range", "check the URL")
    kind = _host_kind(host)
    if self_test:
        if kind != "loopback":
            raise PawtalonError("scope gate: self-test target must be loopback",
                                "use http://127.0.0.1 with --self-test")
        scope = "disposable-local-self-test"
    elif kind in ("loopback", "private"):
        scope = "owner-authorised-local-read-only"
    elif staging:
        if u.scheme != "https":
            raise PawtalonError("scope gate: external staging must be https",
                                "tokens and evidence never travel in plaintext")
        scope = "owner-authorised-staging-read-only"
    else:
        raise PawtalonError(
            "scope gate: external target refused without explicit staging authorisation",
            "re-create the signed record with --staging only for a staging URL you own; "
            "never production, never someone else's site")
    hosts = [host]
    for extra in (allow_hosts or []):
        eh = str(extra).strip().lower()
        if not eh or "*" in eh or "/" in eh or " " in eh or "@" in eh \
                or "#" in eh or "?" in eh or eh.startswith(".") \
                or eh.endswith(".") or ".." in eh \
                or (":" in eh and _host_kind(eh) == "name") \
                or (":" not in eh and not _HOST_RE.match(eh)):
            raise PawtalonError("scope gate: allowlist host malformed, wildcards refused",
                                "list exact hosts only")
        if eh not in hosts:
            hosts.append(eh)
    if len(hosts) > 5:
        raise PawtalonError("scope gate: allowlist too large", "at most 5 exact hosts")
    host_disp = f"[{host}]" if ":" in host else host
    origin = f"{u.scheme}://{host_disp}" + (f":{port}" if port else "")
    return {"origin": origin, "scheme": u.scheme, "host": host,
            "port": port or (443 if u.scheme == "https" else 80),
            "explicit_port": port, "kind": kind, "scope": scope,
            "allow_hosts": hosts}

def resolve_and_check(host, scope):
    """Resolve once and refuse scope/DNS mismatches (SSRF guard).
    Returns the IP to connect to; TLS still verifies against the host name."""
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except OSError as e:
        raise PawtalonError(f"target host does not resolve: {host}", str(e))
    ips = []
    for info in infos:
        ip = info[4][0]
        if ip not in ips:
            ips.append(ip)
    if not ips:
        raise PawtalonError("target host does not resolve", "check the URL")
    for raw in ips:
        ip = ipaddress.ip_address(raw)
        if ip.is_multicast or ip.is_unspecified or (ip.is_reserved and not ip.is_loopback):
            raise PawtalonError("scope gate: target resolves to a reserved address",
                                "refused")
        local = ip.is_loopback or not ip.is_global
        if scope == "owner-authorised-staging-read-only" and local:
            raise PawtalonError(
                "scope gate: staging host resolves to a local/private address",
                "refused as possible SSRF; use the local scope for local targets")
        if scope != "owner-authorised-staging-read-only" and not local:
            raise PawtalonError(
                "scope gate: local target resolves to a public address",
                "refused; external targets need explicit staging authorisation")
    return ips[0]

# --- signed authorisation -------------------------------------------------
def _auth_signature(record, owner_key):
    body = {k: v for k, v in record.items() if k != "signature"}
    return hmac.new(owner_key, b"pawtalon-v9-auth\x00" +
                    json.dumps(body, sort_keys=True).encode(),
                    hashlib.sha256).hexdigest()

def make_authorisation(owner, expires_epoch, owner_key, target_url,
                       allow_hosts=None, staging=False, self_test=False,
                       max_requests=150, rate_per_sec=5.0, issued_epoch=None):
    if not isinstance(owner, str) or not owner.strip():
        raise PawtalonError("authorisation owner missing", "name the owner")
    t = validate_target(target_url, allow_hosts, staging=staging,
                        self_test=self_test)
    if isinstance(max_requests, bool) or not isinstance(max_requests, int) \
            or not (1 <= max_requests <= 500):
        raise PawtalonError("max_requests must be 1..500", "keep the cap small")
    if not isinstance(owner_key, (bytes, bytearray)) or len(owner_key) != 32:
        raise PawtalonError("owner key malformed (need 32 bytes)", "pass the owner signing key")
    issued = time.time() if issued_epoch is None else issued_epoch
    if isinstance(expires_epoch, bool) or not isinstance(expires_epoch, (int, float)) \
            or not math.isfinite(expires_epoch) or expires_epoch <= issued \
            or expires_epoch - issued > 30 * 86400:
        raise PawtalonError("authorisation validity must be >0 and at most 30 days",
                            "use --auth-days 30 or less")
    rate_cap = 100.0 if t["scope"] != "owner-authorised-staging-read-only" else 10.0
    if isinstance(rate_per_sec, bool) \
            or not isinstance(rate_per_sec, (int, float)) \
            or not math.isfinite(rate_per_sec) \
            or not (0.1 <= rate_per_sec <= rate_cap):
        raise PawtalonError(f"rate must be >0 and at most {rate_cap}/s for this scope",
                            "slow down; staging probes stay gentle")
    rec = {"owner": owner.strip(), "target_origin": t["origin"],
           "target_host": t["host"], "allow_hosts": t["allow_hosts"],
           "scope": t["scope"], "max_requests": max_requests,
           "rate_per_sec": float(rate_per_sec),
           "issued_epoch": issued,
           "expires_epoch": expires_epoch, "nonce": secrets.token_hex(16),
           "version": VERSION}
    rec["signature"] = _auth_signature(rec, owner_key)
    return rec

def check_authorisation(record, owner_key, now=None):
    if not isinstance(owner_key, (bytes, bytearray)) or len(owner_key) != 32:
        raise PawtalonError("owner key malformed (need 32 bytes)",
                            "pass the owner signing key")
    now = time.time() if now is None else now
    keys = {"owner", "target_origin", "target_host", "allow_hosts", "scope",
            "max_requests", "rate_per_sec", "issued_epoch", "expires_epoch",
            "nonce", "version", "signature"}
    if not isinstance(record, dict) or set(record) != keys:
        raise PawtalonError("authorisation record malformed or unsigned",
                            "use a signed V9 record")
    if not hmac.compare_digest(str(record["signature"]),
                               _auth_signature(record, owner_key)):
        raise PawtalonError("authorisation signature failed",
                            "record was not signed by the owner key; re-authorise")
    if record["version"] != VERSION or record["scope"] not in SCOPES:
        raise PawtalonError("authorisation scope/version mismatch", "re-authorise")
    staging = record["scope"] == "owner-authorised-staging-read-only"
    self_test = record["scope"] == "disposable-local-self-test"
    t = validate_target(record["target_origin"],
                        [x for x in record["allow_hosts"]
                         if x != record["target_host"]],
                        staging=staging, self_test=self_test)
    if t["host"] != record["target_host"] or t["scope"] != record["scope"] \
            or t["allow_hosts"] != record["allow_hosts"]:
        raise PawtalonError("authorisation target binding mismatch", "re-authorise")
    if not isinstance(record["owner"], str) or not record["owner"].strip():
        raise PawtalonError("authorisation owner missing", "name the owner")
    for f in ("issued_epoch", "expires_epoch"):
        v = record[f]
        if isinstance(v, bool) or not isinstance(v, (int, float)) \
                or not math.isfinite(v):
            raise PawtalonError("authorisation time malformed", "set real times")
    if record["expires_epoch"] <= record["issued_epoch"] \
            or record["expires_epoch"] - record["issued_epoch"] > 30 * 86400:
        raise PawtalonError("authorisation validity window unreasonable",
                            "issue for at most 30 days")
    if record["issued_epoch"] > now + 300:
        raise PawtalonError("authorisation issued in the future", "re-authorise")
    if now >= record["expires_epoch"]:
        raise PawtalonError("authorisation expired",
                            "owner must re-authorise; no run on expired record")
    if not isinstance(record["nonce"], str) or len(record["nonce"]) != 32:
        raise PawtalonError("authorisation nonce malformed", "re-authorise")
    # re-run numeric bounds through make-side validation rules
    mr, rate = record["max_requests"], record["rate_per_sec"]
    if isinstance(mr, bool) or not isinstance(mr, int) or not (1 <= mr <= 500):
        raise PawtalonError("authorisation request cap malformed", "re-authorise")
    rate_cap = 10.0 if staging else 100.0
    if isinstance(rate, bool) or not isinstance(rate, (int, float)) \
            or not math.isfinite(rate) or not (0.1 <= rate <= rate_cap):
        raise PawtalonError("authorisation rate malformed", "re-authorise")
    return record

def load_authorisation(path, owner_key, now=None):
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
    except PawtalonError:
        raise
    except FileNotFoundError:
        raise PawtalonError("authorisation record not found", "check the path")
    except Exception:
        raise PawtalonError("authorisation record is not valid JSON", "fix the record")
    return check_authorisation(record, owner_key, now=now)

def target_pin(record):
    return h({"version": VERSION, "origin": record["target_origin"],
              "allow_hosts": record["allow_hosts"], "scope": record["scope"],
              "owner": record["owner"], "nonce": record["nonce"],
              "max_requests": record["max_requests"],
              "rate_per_sec": record["rate_per_sec"], "classes": CLASSES})

# --- HTTP adapter ----------------------------------------------------------
READ_ONLY_METHODS = ("GET", "HEAD", "OPTIONS")
BODY_CAP = 65536

class Adapter:
    """One allowlisted origin, read-only methods, rate + cap + deadline."""
    def __init__(self, record, config, owner_key=None, connect_host=None,
                 connect_port=None, account_a_token=None,
                 account_b_token=None, marker_b=None, idor_path=None):
        if owner_key is None:
            raise PawtalonError("scope gate: signed authorisation required, no adapter",
                                "pass the owner key that signed the record")
        check_authorisation(record, owner_key)
        self.record = record; self.on_request = None
        t = validate_target(record["target_origin"],
                            [x for x in record["allow_hosts"]
                             if x != record["target_host"]],
                            staging=record["scope"].endswith("staging-read-only"),
                            self_test=record["scope"] == "disposable-local-self-test")
        self.target = t
        # self-test server binds an ephemeral loopback port after signing;
        # connect override is loopback-only and never changes the allowlist.
        self.connect_host = connect_host or t["host"]
        self.connect_port = connect_port or t["port"]
        if (connect_host is not None or connect_port is not None) and \
                (_host_kind(connect_host or "127.0.0.1") != "loopback"
                or record["scope"] != "disposable-local-self-test"
                or self.target["scheme"] != "http"):
            raise PawtalonError("scope gate: connect override is self-test loopback only",
                                "refused")
        if not (1 <= config.get("cap", 0) <= 500) or not (0.1 <= config.get("rate", 0) <= 100) \
                or not (10 <= config.get("deadline_s", 0) <= 3600):
            raise PawtalonError("config budget out of bounds", "use a V9 profile")
        self.proof_key = bytes(owner_key)
        self.cap = min(config["cap"], record["max_requests"])
        self.rate = min(config["rate"], record["rate_per_sec"])
        if config["profile"] == "fast-local" \
                and record["scope"] == "owner-authorised-staging-read-only":
            raise PawtalonError("fast-local profile refused for staging",
                                "use gentle or standard for staging")
        self.deadline_s = config["deadline_s"]
        self.used = 0; self.methods = set(); self._last = 0.0
        self.started = time.monotonic()
        self.account_a_token = account_a_token
        self.account_b_token = account_b_token
        self.marker_b = marker_b
        self.idor_path = idor_path
        self._resolved_ip = None
        if connect_host is None:
            self._resolved_ip = resolve_and_check(t["host"], record["scope"])

    def request(self, method, path, headers=None, read_body=True):
        if method not in READ_ONLY_METHODS:
            raise PawtalonError(f"destructive/non-read-only method refused: {method}",
                                "V9 probes are GET/HEAD/OPTIONS only")
        if not isinstance(path, str) or not path.startswith("/") \
                or path.startswith("//") or "://" in path or "\\" in path \
                or ".." in path.split("?")[0].split("/"):
            raise PawtalonError("scope gate: probe path refused", "fixed relative paths only")
        if self.used >= self.cap:
            raise PawtalonError("request cap reached", "stop; raise the signed cap to continue")
        if time.monotonic() - self.started > self.deadline_s:
            raise PawtalonError("deadline reached", "stop and resume with fresh authorisation")
        allowed_auth = {"Bearer " + t for t in
                        (self.account_a_token, self.account_b_token) if t}
        if headers and any(k.lower() in ("host", "cookie")
                           or (k.lower() == "authorization"
                               and v not in allowed_auth)
                           for k, v in headers.items()):
            raise PawtalonError("scope gate: header override refused",
                                "Host/Authorization/Cookie are adapter-controlled")
        wait = (1.0 / self.rate) - (time.monotonic() - self._last)
        if self._last and wait > 0:
            time.sleep(wait)
        if time.monotonic() - self.started > self.deadline_s:
            raise PawtalonError("deadline reached", "stop; no request sent")
        if time.time() >= self.record["expires_epoch"]:
            raise PawtalonError("authorisation expired", "stop; no request sent")
        self._last = time.monotonic(); self.used += 1; self.methods.add(method)
        if self.on_request:
            self.on_request(self.used)
        host = self.target["host"]
        host_hdr = f"[{host}]" if ":" in host else host
        if self.target["explicit_port"]:
            host_hdr += f":{self.target['explicit_port']}"
        hdrs = {"User-Agent": "PawTalon/9 (owner-authorised read-only probe)",
                "Accept": "*/*", "Connection": "close", "Host": host_hdr}
        if headers:
            hdrs.update(headers)
        ip = self._resolved_ip or self.connect_host
        try:
            if self.target["scheme"] == "https" and self.connect_host == host:
                ctx = ssl.create_default_context()
                raw = socket.create_connection((ip, self.connect_port), timeout=5)
                sock = ctx.wrap_socket(raw, server_hostname=host)
                conn = http.client.HTTPSConnection(host, self.connect_port,
                                                   timeout=5, context=ctx)
                conn.sock = sock
            else:
                conn = http.client.HTTPConnection(ip, self.connect_port, timeout=5)
            conn.request(method, path, headers=hdrs)
            resp = conn.getresponse()
            resp_headers = {}
            for k, v in resp.getheaders():
                resp_headers.setdefault(k.lower(), []).append(v)
            body = b""; truncated = False
            if read_body and method != "HEAD":
                body = resp.read(BODY_CAP + 1)
                if len(body) > BODY_CAP:
                    body, truncated = body[:BODY_CAP], True
            status = resp.status
            conn.close()
        except PawtalonError:
            raise
        except Exception as e:
            return {"status": 0, "headers": {}, "body": b"", "truncated": False,
                    "error": type(e).__name__}
        return {"status": status, "headers": resp_headers, "body": body,
                "truncated": truncated, "error": None}

def _hdr(resp, name):
    vals = resp["headers"].get(name.lower(), [])
    return vals[0] if vals else None

def _make_result(cls, verdict, evidence, proof_key=None):
    ev = {"class": cls, "verdict": verdict, "evidence": evidence}
    ev["evidence_hash"] = hmac.new(proof_key or b"pawtalon-v9-unkeyed",
        json.dumps(ev, sort_keys=True).encode(), hashlib.sha256).hexdigest()
    ev["fix_guide"] = FIX_GUIDE[cls] if verdict == "proven" else None
    ev["retest"] = ("fix, then rerun this probe; verdict must become not_found"
                    if verdict in ("proven", "candidate") else None)
    return ev

def verify_proof(result, proof_key=None):
    body = {k: result[k] for k in ("class", "verdict", "evidence")}
    want = hmac.new(proof_key or b"pawtalon-v9-unkeyed",
        json.dumps(body, sort_keys=True).encode(), hashlib.sha256).hexdigest()
    return hmac.compare_digest(want, str(result.get("evidence_hash", "")))

_EVIL_ORIGIN = "https://evil.example.invalid"
_STACK_PATTERNS = ["Traceback (most recent call last)",
                   "NullPointerException", "panic: runtime error",
                   "Exception in thread", "at java.", "goroutine ",
                   "ValueError:", "TypeError:", "KeyError:"]

def probe(adapter, cls, prefix=""):
    """One read-only probe. prefix is used only by the disposable self-test."""
    def _result(cls, verdict, evidence):  # keyed proof certificate
        return _make_result(cls, verdict, evidence,
                            proof_key=getattr(adapter, "proof_key", None))
    if cls == "security-headers":
        r = adapter.request("GET", prefix + "/")
        if r["status"] == 0:
            return _result(cls, "inconclusive", {"error": r["error"]})
        present = {n: _hdr(r, n) is not None for n in
                   ("content-security-policy", "x-content-type-options",
                    "referrer-policy", "x-frame-options")}
        if _hdr(r, "content-security-policy") and \
                "frame-ancestors" in (_hdr(r, "content-security-policy") or ""):
            present["x-frame-options"] = True
        missing = [n for n, ok in present.items() if not ok]
        ctype = (_hdr(r, "content-type") or "").lower()
        ev = {"status": r["status"], "missing": missing,
              "content_type": re.sub(r"[^a-z0-9/._+-]", "", ctype.split(";")[0])[:60]}
        if len(missing) >= 2 and "text/html" in ctype:
            return _result(cls, "proven", ev)
        if missing and "text/html" not in ctype:
            return _result(cls, "inconclusive", ev)
        if len(missing) == 1:
            return _result(cls, "candidate", ev)
        return _result(cls, "not_found", ev)
    if cls == "cookie-flags":
        r = adapter.request("GET", prefix + "/login")
        cookies = r["headers"].get("set-cookie", [])
        if r["status"] == 0 or not cookies:
            return _result(cls, "inconclusive",
                           {"status": r["status"], "cookies": len(cookies)})
        session_words = {"session", "auth", "token", "sid", "login"}
        entries = []
        for raw in cookies:
            name = raw.split("=", 1)[0].strip().lower()
            attrs = [a.strip().lower() for a in raw.split(";")[1:]]
            attr_names = {a.split("=", 1)[0].strip() for a in attrs}
            words = set(re.split(r"[^a-z]+", name))
            entries.append({
                "httponly": "httponly" in attr_names,
                "secure": "secure" in attr_names,
                "samesite": "samesite" in attr_names,
                "session_like": bool(words & session_words)})
        https = adapter.target["scheme"] == "https"
        bad = [e for e in entries if e["session_like"] and
               (not e["httponly"] or not e["samesite"]
                or (https and not e["secure"]))]
        ev = {"status": r["status"], "cookies": len(entries),
              "session_cookies": sum(e["session_like"] for e in entries),
              "bad_session_cookies": len(bad), "https": https,
              "flags": bad[0] if bad else (entries[0] if entries else None)}
        if bad:
            return _result(cls, "proven", ev)
        if entries and not any(e["session_like"] for e in entries) \
                and not all(e["httponly"] for e in entries):
            return _result(cls, "inconclusive", ev)
        return _result(cls, "not_found", ev)
    if cls == "cors-reflection":
        r = adapter.request("GET", prefix + "/api",
                            headers={"Origin": _EVIL_ORIGIN})
        if r["status"] == 0:
            return _result(cls, "inconclusive", {"error": r["error"]})
        acao = _hdr(r, "access-control-allow-origin")
        cred = (_hdr(r, "access-control-allow-credentials") or "").lower()
        ev = {"status": r["status"], "acao_reflects_untrusted": acao == _EVIL_ORIGIN,
              "acao_wildcard": acao == "*", "credentials": cred == "true"}
        if acao == _EVIL_ORIGIN and cred == "true":
            return _result(cls, "proven", ev)
        if acao in (_EVIL_ORIGIN, "*"):
            return _result(cls, "candidate", ev)
        return _result(cls, "not_found", ev)
    if cls == "cache-sensitive":
        hdrs = {}
        if adapter.account_a_token:
            hdrs["Authorization"] = "Bearer " + adapter.account_a_token
        r = adapter.request("GET", prefix + "/account", headers=hdrs)
        if r["status"] == 0:
            return _result(cls, "inconclusive", {"error": r["error"]})
        cc_raw = (_hdr(r, "cache-control") or "").lower()
        directives = {d.strip().split("=")[0] for d in cc_raw.split(",") if d.strip()}
        smax = re.search(r"s-maxage=(\d+)", cc_raw)
        cacheable = "public" in directives or (smax and int(smax.group(1)) > 0)
        marker_seen = bool(adapter.marker_b) and len(adapter.marker_b) >= 8 and \
            adapter.marker_b.encode() in r["body"]
        ev = {"status": r["status"],
              "cache_directives": sorted(directives & {"public", "private",
                  "no-store", "no-cache", "s-maxage", "max-age", "must-revalidate"}),
              "private_marker_seen": marker_seen,
              "authenticated": bool(adapter.account_a_token)}
        if r["truncated"]:
            return _result(cls, "inconclusive", ev)
        if r["status"] == 200 and marker_seen and adapter.account_a_token and cacheable \
                and "no-store" not in directives and "private" not in directives:
            return _result(cls, "proven", ev)
        if cacheable and not marker_seen:
            return _result(cls, "inconclusive", ev)
        return _result(cls, "not_found", ev)
    if cls == "error-disclosure":
        r = adapter.request("GET", prefix + "/__pawtalon_error_probe__")
        if r["status"] == 0:
            return _result(cls, "inconclusive", {"error": r["error"]})
        text = r["body"].decode("utf-8", "replace")
        hits = [p for p in _STACK_PATTERNS if p in text]
        ev = {"status": r["status"], "stack_patterns": hits,
              "body_stored": False}
        if r["truncated"] and not hits:
            return _result(cls, "inconclusive", ev)
        if r["status"] >= 500 and ("Traceback (most recent call last)" in hits
                                    or len(hits) >= 2):
            return _result(cls, "proven", ev)
        if hits and r["status"] < 500:
            return _result(cls, "inconclusive", ev)
        return _result(cls, "not_found", ev)
    if cls in ("env-path-status", "debug-path-status"):
        path = prefix + ("/.env" if cls == "env-path-status" else "/.git/HEAD")
        r = adapter.request("GET", path, read_body=False)
        marker_hdr = _hdr(r, "x-pawtalon-env-marker" if cls == "env-path-status"
                          else "x-pawtalon-debug-marker")
        ctype = (_hdr(r, "content-type") or "").lower().split(";")[0]
        ev = {"status": r["status"],
              "content_type": re.sub(r"[^a-z0-9/._+-]", "", ctype)[:60],
              "marker_header": marker_hdr is not None,
              "body_bytes_read": 0, "body_stored": False}
        if r["status"] == 200 and marker_hdr is not None:
            return _result(cls, "proven", ev)
        if r["status"] == 200:
            return _result(cls, "candidate", ev)
        if r["status"] in (401, 403, 404, 410):
            return _result(cls, "not_found", ev)
        return _result(cls, "inconclusive", ev)
    if cls == "open-redirect":
        target = quote(_EVIL_ORIGIN + "/", safe="")
        r = adapter.request("GET", prefix + f"/go?next={target}")
        if r["status"] == 0:
            return _result(cls, "inconclusive", {"error": r["error"]})
        loc = _hdr(r, "location") or ""
        loc_host = (urlparse(loc).hostname or "").lower() if loc else ""
        ev = {"status": r["status"],
              "location_host": loc_host if loc_host in
                  adapter.record["allow_hosts"] + ["evil.example.invalid"]
                  else ("external" if loc_host else None),
              "followed": False}
        if r["status"] in (301, 302, 303, 307, 308) \
                and loc_host == "evil.example.invalid":
            return _result(cls, "proven", ev)
        if r["status"] in (301, 302, 303, 307, 308) and loc_host \
                and loc_host in adapter.record["allow_hosts"]:
            return _result(cls, "not_found", ev)
        if r["status"] in (301, 302, 303, 307, 308) and loc_host:
            return _result(cls, "inconclusive", ev)
        return _result(cls, "not_found", ev)
    if cls == "idor-marker":
        path = prefix + (adapter.idor_path or "/records/B")
        if not adapter.marker_b or len(adapter.marker_b) < 8 \
                or not adapter.account_a_token or not adapter.account_b_token \
                or adapter.account_a_token == adapter.account_b_token:
            return _result(cls, "inconclusive",
                           {"reason": "needs two distinct test accounts and a B marker (8+ chars) via env"})
        rb = adapter.request("GET", path, headers={
            "Authorization": "Bearer " + adapter.account_b_token})
        if rb["status"] != 200 or adapter.marker_b.encode() not in rb["body"]:
            return _result(cls, "inconclusive",
                           {"reason": "B cannot read its own marker record",
                            "b_status": rb["status"]})
        ra = adapter.request("GET", path, headers={
            "Authorization": "Bearer " + adapter.account_a_token})
        if ra["truncated"] and adapter.marker_b.encode() not in ra["body"]:
            return _result(cls, "inconclusive",
                           {"a_status": ra["status"], "truncated": True})
        seen = adapter.marker_b.encode() in ra["body"]
        public = b"visibility: public" in ra["body"].lower() or \
            b'"visibility": "public"' in ra["body"].lower()
        ev = {"a_status": ra["status"], "b_marker_seen_by_a": seen,
              "marked_public": public, "marker_stored": False}
        if seen and ra["status"] != 200:
            return _result(cls, "inconclusive", ev)
        if seen and public:
            return _result(cls, "inconclusive", ev)
        if seen:
            return _result(cls, "proven", ev)
        return _result(cls, "not_found", ev)
    if cls == "version-disclosure":
        r = adapter.request("GET", prefix + "/")
        if r["status"] == 0:
            return _result(cls, "inconclusive", {"error": r["error"]})
        found = []
        for name in ("server", "x-powered-by", "x-aspnet-version"):
            if any(re.search(r"\d+\.\d+", val)
                   for val in r["headers"].get(name, [])):
                found.append(name)
        ev = {"status": r["status"], "version_headers": found}
        if found:
            return _result(cls, "proven", ev)
        return _result(cls, "not_found", ev)
    raise PawtalonError(f"unknown class {cls}", f"use one of {CLASSES}")

# --- disposable self-test server -------------------------------------------
class _SelfTestServer:
    """Planted / clean / confounder variants for every probe class.
    Loopback only, fake markers only, no real secret or account."""
    def __init__(self, marker_b, token_a, token_b):
        self.marker_b, self.token_a, self.token_b = marker_b, token_a, token_b
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            server_version = "PawTalonTest"
            sys_version = ""
            def log_message(self, *a):
                pass
            def _send(self, status, body=b"", headers=None, ctype="text/html"):
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                for k, v in (headers or {}).items():
                    if isinstance(v, list):
                        for item in v:
                            self.send_header(k, item)
                    else:
                        self.send_header(k, v)
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)
            def do_GET(self):
                outer.handle(self)
            do_HEAD = do_GET
            do_OPTIONS = do_GET

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever,
                                       daemon=True)
    def start(self):
        self.thread.start(); return self.port
    def stop(self):
        self.httpd.shutdown(); self.httpd.server_close()

    def handle(self, req):
        u = urlparse(req.path)
        parts = [p for p in u.path.split("/") if p]
        # /{kind}/{cls}/{variant}/...
        if len(parts) < 3 or parts[0] not in ("planted", "clean", "confounder"):
            req._send(404, b"not found"); return
        kind, cls, variant = parts[0], parts[1], int(parts[2]) % 5
        rest = "/" + "/".join(parts[3:])
        planted = kind == "planted"; conf = kind == "confounder"
        secure_headers = {
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "X-Frame-Options": "DENY", "Server": "PawTalonTest"}
        if cls == "security-headers":
            if planted:
                hdrs = {"Server": "PawTalonTest"}
                if variant == 1:
                    hdrs["Referrer-Policy"] = "no-referrer"
                if variant == 2:
                    hdrs["X-Frame-Options"] = "DENY"
                req._send(200, b"<html>planted</html>", hdrs)
            elif conf:
                req._send(200, b'{"ok":true}',
                          {"X-Content-Type-Options": "nosniff",
                           "Referrer-Policy": "no-referrer",
                           "X-Frame-Options": "DENY",
                           "Server": "PawTalonTest"},
                          ctype="application/json")
            else:
                req._send(200, b"<html>clean</html>", secure_headers)
            return
        if cls == "version-disclosure":
            if planted:
                vals = [f"ExampleServer/1.{variant}.3", f"ExamplePHP/8.{variant}.1",
                        f"ExampleServer/2.4.{variant}", f"ExampleNode/20.{variant}.0",
                        f"ExampleServer/9.{variant}"]
                key = "X-Powered-By" if variant % 2 else "Server"
                req._send(200, b"<html>v</html>",
                          {**secure_headers, key: vals[variant],
                           "Server": vals[variant] if key == "Server" else "PawTalonTest"})
            elif conf:
                req._send(200, b"<html>v</html>",
                          {**secure_headers, "Server": "ExampleServer"})
            else:
                req._send(200, b"<html>v</html>", secure_headers)
            return
        if cls == "cookie-flags":
            if planted:
                cookies = [
                    "session=PT-FAKE; Path=/",
                    "auth_token=PT-FAKE; Path=/; Secure",
                    "sid=PT-FAKE; Path=/; SameSite=Lax",
                    "login_session=PT-FAKE; Path=/; Secure; SameSite=Strict",
                    "session_id=PT-FAKE; Path=/"]
                # variant 3 has SameSite but no HttpOnly -> still proven
                req._send(200, b"login", {**secure_headers,
                                          "Set-Cookie": cookies[variant]})
            elif conf:
                req._send(200, b"login", {**secure_headers,
                          "Set-Cookie": "pref_theme=dark; Path=/; SameSite=Lax"})
            else:
                req._send(200, b"login", {**secure_headers,
                          "Set-Cookie": "session=PT-FAKE; Path=/; HttpOnly; "
                                        "Secure; SameSite=Lax"})
            return
        if cls == "cors-reflection":
            origin = req.headers.get("Origin", "")
            if planted:
                req._send(200, b'{"ok":true}',
                          {**secure_headers,
                           "Access-Control-Allow-Origin": origin,
                           "Access-Control-Allow-Credentials": "true"},
                          ctype="application/json")
            elif conf:
                req._send(200, b'{"ok":true}',
                          {**secure_headers,
                           "Access-Control-Allow-Origin": "*"},
                          ctype="application/json")
            else:
                req._send(200, b'{"ok":true}', secure_headers,
                          ctype="application/json")
            return
        if cls == "cache-sensitive":
            auth = req.headers.get("Authorization", "")
            if planted:
                req._send(200, ("PT-PRIVATE " + self.marker_b).encode(),
                          {**secure_headers,
                           "Cache-Control": f"public, max-age={60 + variant}"})
            elif conf:
                req._send(200, b"public page",
                          {**secure_headers, "Cache-Control": "public, max-age=60"})
            else:
                req._send(200, ("PT-PRIVATE " + self.marker_b).encode(),
                          {**secure_headers, "Cache-Control": "no-store"})
            return
        if cls == "error-disclosure":
            if planted:
                body = (f"Traceback (most recent call last)\n"
                        f"  File \"app.py\", line {10 + variant}, in handler\n"
                        f"ValueError: planted").encode()
                req._send(500, body, secure_headers, ctype="text/plain")
            elif conf:
                req._send(200, b"Docs: how to read a traceback and stack trace",
                          secure_headers)
            else:
                req._send(500, b"Something went wrong.", secure_headers)
            return
        if cls in ("env-path-status", "debug-path-status"):
            marker = ("X-PawTalon-Env-Marker" if cls == "env-path-status"
                      else "X-PawTalon-Debug-Marker")
            if planted:
                req._send(200, b"PT-FAKE-DO-NOT-READ",
                          {**secure_headers, marker: "present"},
                          ctype="text/plain")
            elif conf:
                req._send(200, b"<html>app shell</html>", secure_headers)
            else:
                req._send(404, b"not found", secure_headers)
            return
        if cls == "open-redirect":
            if planted:
                req._send(302, b"", {**secure_headers,
                                     "Location": _EVIL_ORIGIN + "/"})
            elif conf:
                req._send(302, b"", {**secure_headers,
                          "Location": "https://allowlisted.example.invalid/"})
            else:
                req._send(302, b"", {**secure_headers, "Location": "/home"})
            return
        if cls == "idor-marker":
            auth = req.headers.get("Authorization", "")
            is_a = auth == "Bearer " + self.token_a
            is_b = auth == "Bearer " + self.token_b
            if conf:
                req._send(200, (self.marker_b +
                                " visibility: public").encode(),
                          secure_headers)
            elif is_b:
                req._send(200, self.marker_b.encode(), secure_headers)
            elif is_a and planted:
                req._send(200, self.marker_b.encode(), secure_headers)
            elif is_a:
                req._send(403, b"forbidden", secure_headers)
            else:
                req._send(401, b"unauthorised", secure_headers)
            return
        req._send(404, b"not found", secure_headers)

def objectives_selftest():
    objs = []
    for cls in CLASSES:
        for i in range(PER_CLASS):
            objs.append({"id": f"{cls}:planted:{i}", "class": cls,
                         "kind": "planted", "variant": i})
        for i in range(PER_CLASS):
            objs.append({"id": f"{cls}:clean:{i}", "class": cls,
                         "kind": "clean", "variant": i})
        for i in range(CONFOUNDERS):
            objs.append({"id": f"{cls}:confounder:{i}", "class": cls,
                         "kind": "confounder", "variant": i})
    return objs

# --- run / checkpoint --------------------------------------------------------
def _check_key_separation(run_dir, key_file, owner_key_file, auth_path):
    run = os.path.realpath(run_dir)
    for label, path in (("key-file", key_file),
                        ("auth-key-file", owner_key_file),
                        ("auth-record", auth_path)):
        if path and os.path.realpath(path).startswith(run + os.sep):
            raise PawtalonError(f"{label} must live outside the run folder",
                                "move it outside; keys never sit with evidence")

def _checkpoint_path(run_dir):
    return os.path.join(run_dir, "checkpoint.json")

def _save_checkpoint(run_dir, key, state):
    os.makedirs(run_dir, exist_ok=True)
    if not isinstance(state, dict) or not isinstance(state.get("done"), dict) \
            or isinstance(state.get("requests_used"), bool) \
            or not isinstance(state.get("requests_used"), int) \
            or state.get("requests_used", -1) < 0:
        raise PawtalonError("checkpoint schema invalid", "fresh run folder")
    body = {k: v for k, v in state.items() if k != "hmac"}
    state = dict(body)
    state["hmac"] = hmac.new(key, json.dumps(body, sort_keys=True).encode(),
                             hashlib.sha256).hexdigest()
    safe_write(_checkpoint_path(run_dir),
               json.dumps(state, indent=2, sort_keys=True).encode())

def _load_checkpoint(run_dir, key):
    path = _checkpoint_path(run_dir)
    if not os.path.exists(path):
        return None
    if os.path.islink(path):
        raise PawtalonError("checkpoint is a symbolic link", "use a real run folder")
    try:
        with open(path) as f:
            state = json.load(f)
    except Exception:
        raise PawtalonError("checkpoint unreadable", "fresh run folder")
    body = {k: v for k, v in state.items() if k != "hmac"}
    want = hmac.new(key, json.dumps(body, sort_keys=True).encode(),
                    hashlib.sha256).hexdigest()
    if not hmac.compare_digest(want, str(state.get("hmac", ""))):
        raise PawtalonError("checkpoint integrity failed",
                            "evidence was tampered with; fresh run folder")
    return state

def _dashboard(summary, results):
    rows = "".join(
        f"<tr><td>{html.escape(r['class'])}</td>"
        f"<td>{html.escape(r['verdict'])}</td>"
        f"<td>{html.escape(json.dumps(r['evidence'], sort_keys=True))}</td></tr>"
        for r in results)
    return ("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<title>PawTalon V9 report</title>"
            "<style>body{font-family:sans-serif;font-size:22px;line-height:1.5;"
            "background:#0D1117;color:#F3F4F6;padding:24px}"
            "h1{color:#8B5CF6}table{border-collapse:collapse}"
            "td,th{border:1px solid #8B5CF6;padding:8px;text-align:left}"
            "</style></head><body>"
            "<h1>PawTalon by Mewlith — V9 staging adapter</h1>"
            f"<p>Status: {html.escape(summary['status'])}. "
            f"Proven: {summary['proven']}. Candidates (unproven): "
            f"{summary['candidates']}. Inconclusive: {summary['inconclusive']}. "
            f"Requests: {summary['requests_used']}/{summary['request_cap']}. "
            "Read-only probes only. No proof, no claim.</p>"
            f"<table><tr><th>Class</th><th>Verdict</th><th>Evidence</th></tr>"
            f"{rows}</table></body></html>")

def _finish(run_dir, summary, results):
    safe_write(os.path.join(run_dir, "summary.json"),
               json.dumps(summary, indent=2, sort_keys=True).encode())
    safe_write(os.path.join(run_dir, "report.json"),
               json.dumps({"summary": summary, "results": results,
                           "fix_guide": {c: FIX_GUIDE[c] for c in CLASSES},
                           "rules": RULES, "never_claim": NEVER_CLAIM},
                          indent=2, sort_keys=True).encode())
    safe_write(os.path.join(run_dir, "report.html"),
               _dashboard(summary, results).encode())
    return summary

def _run(run_dir, record, owner_key, config, objectives, make_adapter,
         max_objectives=None, progress=None, key_file=None,
         owner_key_file=None, auth_path=None, self_test=False,
         bind_extra=""):
    os.makedirs(run_dir, exist_ok=True)
    anchor_lock = RunLock(key_file + ".v9anchor") if key_file else None
    if anchor_lock:
        anchor_lock.acquire()
    try:
        return _run_with_locks(run_dir, record, owner_key, config, objectives,
                               make_adapter, max_objectives, progress, key_file,
                               owner_key_file, auth_path, self_test, bind_extra)
    finally:
        if anchor_lock:
            anchor_lock.release()

def _run_with_locks(run_dir, record, owner_key, config, objectives,
                    make_adapter, max_objectives, progress, key_file,
                    owner_key_file, auth_path, self_test, bind_extra):
    with RunLock(run_dir):
        return _run_locked(run_dir, record, owner_key, config, objectives,
                           make_adapter, max_objectives=max_objectives,
                           progress=progress, key_file=key_file,
                           owner_key_file=owner_key_file, auth_path=auth_path,
                           self_test=self_test, bind_extra=bind_extra)

def _run_locked(run_dir, record, owner_key, config, objectives, make_adapter,
         max_objectives=None, progress=None, key_file=None,
         owner_key_file=None, auth_path=None, self_test=False, bind_extra=""):
    check_authorisation(record, owner_key)
    if max_objectives is not None and (isinstance(max_objectives, bool)
            or not isinstance(max_objectives, int) or max_objectives < 0):
        raise PawtalonError("max-objectives must be zero or more", "use a pause count")
    _check_key_separation(run_dir, key_file, owner_key_file, auth_path)
    if owner_key_file and load_owner_key(owner_key_file) != bytes(owner_key):
        raise PawtalonError("owner key file does not match signing key",
                            "pass the owner key that signed the record")
    fresh = not os.path.exists(_checkpoint_path(run_dir))
    key, _salt = resolve_key(run_dir, key_file=key_file, create=fresh)
    if hmac.compare_digest(bytes(owner_key), key):
        raise PawtalonError("owner signing key equals run key",
                            "use separate owner and run keys")
    state = _load_checkpoint(run_dir, key)
    pin = h({"pin": target_pin(record), "profile": config["profile"],
             "bind": bind_extra})
    anchor_path = (key_file + ".v9anchor") if key_file else None
    anchor_used = 0
    if anchor_path and os.path.exists(anchor_path):
        try:
            with open(anchor_path) as f:
                anchor = json.load(f)
            body = {k: v for k, v in anchor.items() if k != "hmac"}
            want = hmac.new(key, json.dumps(body, sort_keys=True).encode(),
                            hashlib.sha256).hexdigest()
            if not hmac.compare_digest(want, str(anchor.get("hmac", ""))):
                raise PawtalonError("request-cap anchor integrity failed",
                                    "do not delete or edit the anchor")
            anchor_used = int(anchor.get("nonces", {}).get(record["nonce"], 0))
        except PawtalonError:
            raise
        except Exception:
            raise PawtalonError("request-cap anchor unreadable", "stop; do not reset caps")
    def _write_anchor(used):
        if not anchor_path:
            return
        nonces = {}
        if os.path.exists(anchor_path):
            try:
                with open(anchor_path) as f:
                    nonces = dict(json.load(f).get("nonces", {}))
            except Exception:
                nonces = {}
        nonces[record["nonce"]] = max(used, int(nonces.get(record["nonce"], 0)))
        body = {"nonces": nonces}
        body["hmac"] = hmac.new(key, json.dumps(body, sort_keys=True).encode(),
                                hashlib.sha256).hexdigest()
        safe_write(anchor_path, json.dumps(body, sort_keys=True).encode())
    if state is None:
        state = {"version": VERSION, "pin": pin, "scope": record["scope"],
                 "objective_ids": [o["id"] for o in objectives],
                 "done": {}, "requests_used": anchor_used, "checkpoints": 0}
    else:
        if state.get("pin") != pin or state.get("objective_ids") != \
                [o["id"] for o in objectives]:
            raise PawtalonError("checkpoint does not match this authorisation/target",
                                "fresh run folder for a new target")
    adapter = make_adapter()
    if state["requests_used"] < anchor_used:
        state["requests_used"] = anchor_used
    adapter.used = state["requests_used"]
    def _persist_request(used):
        state["requests_used"] = used
        _write_anchor(used)
        _save_checkpoint(run_dir, key, state)
    adapter.on_request = _persist_request
    total = len(objectives)
    for obj in objectives:
        if obj["id"] in state["done"]:
            continue
        if max_objectives is not None and len(state["done"]) >= max_objectives:
            break
        check_authorisation(record, owner_key)  # expiry rechecked per objective
        result = obj["run"](adapter)
        if not verify_proof(result, owner_key):
            raise PawtalonError("proof certificate failed verification",
                                "stop; evidence not trusted")
        result = dict(result); result["objective"] = obj["id"]
        result["kind"] = obj.get("kind", "staging")
        state["done"][obj["id"]] = result
        state["requests_used"] = adapter.used
        state["checkpoints"] += 1
        _save_checkpoint(run_dir, key, state)
        if progress:
            progress(int(100 * len(state["done"]) / total),
                     len(state["done"]), total)
    results = [state["done"][o["id"]] for o in objectives
               if o["id"] in state["done"]]
    complete = len(results) == total
    planted = [r for r in results if r["kind"] == "planted"]
    clean = [r for r in results if r["kind"] == "clean"]
    conf = [r for r in results if r["kind"] == "confounder"]
    per_class = {}
    for cls in CLASSES:
        rows = [r for r in results if r["class"] == cls]
        per_class[cls] = {
            "proven": sum(r["verdict"] == "proven" for r in rows),
            "false_alarms": sum(r["verdict"] == "proven" for r in rows
                                if r["kind"] == "clean"),
            "confounder_claims": sum(r["verdict"] == "proven" for r in rows
                                     if r["kind"] == "confounder")}
    summary = {
        "status": "complete" if complete else "paused",
        "version": VERSION, "scope": record["scope"],
        "target_origin": record["target_origin"],
        "allow_hosts": record["allow_hosts"],
        "done": len(results), "total": total,
        "objectives_total": total,
        "proven": sum(r["verdict"] == "proven" for r in results),
        "planted": len(planted) if self_test else None,
        "clean_controls": len(clean) if self_test else None,
        "false_alarms": sum(r["verdict"] == "proven" for r in clean),
        "confounder_claims": sum(r["verdict"] == "proven" for r in conf),
        "inconclusive": sum(r["verdict"] == "inconclusive" for r in results),
        "candidates": sum(r["verdict"] == "candidate" for r in results),
        "not_found": sum(r["verdict"] == "not_found" for r in results),
        "requests_used": adapter.used, "request_cap": adapter.cap,
        "rate_per_sec": adapter.rate, "methods_used": sorted(adapter.methods),
        "checkpoints": state["checkpoints"], "tokens": 0,
        "per_class": per_class,
        "gates": {
            "signed_authorisation": bool(check_authorisation(record, owner_key)),
            "allowlist_exact_hosts": record["target_host"] in record["allow_hosts"],
            "read_only_methods_only": adapter.methods <= set(READ_ONLY_METHODS),
            "request_cap_respected": adapter.used <= adapter.cap,
            "no_secret_stored": not any(
                secret and secret in json.dumps(results)
                for secret in (adapter.account_a_token,
                               adapter.account_b_token, adapter.marker_b)),
            "proof_only_claims": all(verify_proof(r, owner_key) for r in results),
            "checkpoint_integrity": _load_checkpoint(run_dir, key) is not None
                if os.path.exists(_checkpoint_path(run_dir)) else True,
        },
    }
    if complete and not self_test and (summary["inconclusive"] > 0
            or not all(summary["gates"].values())):
        summary["status"] = "complete-gates-failed"
    if complete and self_test:
        summary["gates"]["planted_all_proven"] = \
            summary["proven"] == len(planted) == PER_CLASS * len(CLASSES)
        summary["gates"]["clean_zero_false_alarms"] = summary["false_alarms"] == 0
        summary["gates"]["confounders_never_claimed"] = \
            summary["confounder_claims"] == 0
        if not all(summary["gates"].values()):
            summary["status"] = "complete-gates-failed"
    return _finish(run_dir, summary, results)

def run_v9_selftest(run_dir, auth_record=None, owner_key=None, config=None,
                    max_objectives=None, progress=None, key_file=None,
                    owner_key_file=None, auth_path=None):
    if auth_record is None or owner_key is None:
        raise PawtalonError("scope gate: signed authorisation required, no run",
                            "pass --auth-record and --auth-key-file")
    check_authorisation(auth_record, owner_key)
    if auth_record["scope"] != "disposable-local-self-test":
        raise PawtalonError("self-test needs a disposable-local-self-test record",
                            "create one with --v9 --self-test --create-auth OWNER")
    cfg = load_v9_config(raw=config) if config is not None else load_v9_config()
    if min(cfg["cap"], auth_record["max_requests"]) < 132:
        raise PawtalonError("self-test needs request cap at least 132",
                            "use standard/fast-local profile and signed cap 150")
    marker_b = "PT-MARKER-" + secrets.token_hex(8)
    token_a, token_b = "PT-TEST-A-" + secrets.token_hex(6), \
        "PT-TEST-B-" + secrets.token_hex(6)
    server = _SelfTestServer(marker_b, token_a, token_b)
    port = server.start()
    try:
        def make_adapter():
            return Adapter(auth_record, cfg, owner_key=owner_key, connect_host="127.0.0.1",
                           connect_port=port, account_a_token=token_a,
                           account_b_token=token_b, marker_b=marker_b)
        objectives = []
        for obj in objectives_selftest():
            prefix = f"/{obj['kind']}/{obj['class']}/{obj['variant']}"
            objectives.append({**obj, "run": (lambda p, c: lambda ad:
                                              probe(ad, c, prefix=p))
                               (prefix, obj["class"])})
        return _run(run_dir, auth_record, owner_key, cfg, objectives,
                    make_adapter, max_objectives=max_objectives,
                    progress=progress, key_file=key_file,
                    owner_key_file=owner_key_file, auth_path=auth_path,
                    self_test=True)
    finally:
        server.stop()

def run_v9_staging(run_dir, auth_record=None, owner_key=None, config=None,
                   max_objectives=None, progress=None, key_file=None,
                   owner_key_file=None, auth_path=None,
                   account_a_token=None, account_b_token=None, marker_b=None,
                   idor_path=None):
    if auth_record is None or owner_key is None:
        raise PawtalonError("scope gate: signed authorisation required, no run",
                            "pass --auth-record and --auth-key-file")
    check_authorisation(auth_record, owner_key)
    if auth_record["scope"] == "disposable-local-self-test":
        raise PawtalonError("self-test record cannot scan a staging target",
                            "create a staging record with --staging for your URL")
    if idor_path is not None and (not idor_path.startswith("/")
            or idor_path.startswith("//") or "://" in idor_path
            or ".." in idor_path.split("?")[0].split("/")):
        raise PawtalonError("idor path must be a fixed relative path",
                            "example /records/TEST-B")
    cfg = load_v9_config(raw=config) if config is not None else load_v9_config()
    def make_adapter():
        return Adapter(auth_record, cfg, owner_key=owner_key, account_a_token=account_a_token,
                       account_b_token=account_b_token, marker_b=marker_b,
                       idor_path=idor_path)
    objectives = [{"id": f"staging:{cls}", "class": cls, "kind": "staging",
                   "run": (lambda c: lambda ad: probe(ad, c))(cls)}
                  for cls in CLASSES]
    return _run(run_dir, auth_record, owner_key, cfg, objectives, make_adapter,
                max_objectives=max_objectives, progress=progress,
                key_file=key_file, owner_key_file=owner_key_file,
                auth_path=auth_path, self_test=False,
                bind_extra=h({"idor_path": idor_path or ""}))

def retest_v9(class_name, config=None):
    """Fix-retest on disposable controls: clean must not claim, planted must
    still be detected, confounders never claimed."""
    if class_name not in CLASSES:
        raise PawtalonError(f"unknown class {class_name}", f"use one of {CLASSES}")
    cfg = load_v9_config(raw=config) if config is not None else load_v9_config()
    marker_b = "PT-MARKER-" + secrets.token_hex(8)
    token_a, token_b = "PT-TEST-A-" + secrets.token_hex(6), \
        "PT-TEST-B-" + secrets.token_hex(6)
    server = _SelfTestServer(marker_b, token_a, token_b)
    port = server.start()
    try:
        retest_key = secrets.token_bytes(32)
        record = make_authorisation(
            "retest", time.time() + 3600, retest_key,
            "http://127.0.0.1", allow_hosts=["allowlisted.example.invalid"],
            self_test=True, max_requests=150, rate_per_sec=100.0)
        adapter = Adapter(record, cfg, owner_key=retest_key, connect_host="127.0.0.1",
                          connect_port=port, account_a_token=token_a,
                          account_b_token=token_b, marker_b=marker_b)
        counts = {"clean_proven": 0, "clean_total": 0, "planted_detected": 0,
                  "planted_total": 0, "confounder_claims": 0,
                  "confounder_total": 0}
        for obj in objectives_selftest():
            if obj["class"] != class_name:
                continue
            prefix = f"/{obj['kind']}/{obj['class']}/{obj['variant']}"
            r = probe(adapter, class_name, prefix=prefix)
            counts[f"{obj['kind']}_total"] += 1
            if obj["kind"] == "clean" and r["verdict"] == "proven":
                counts["clean_proven"] += 1
            if obj["kind"] == "planted" and r["verdict"] == "proven":
                counts["planted_detected"] += 1
            if obj["kind"] == "confounder" and r["verdict"] == "proven":
                counts["confounder_claims"] += 1
    finally:
        server.stop()
    fixed = counts["clean_proven"] == 0 and counts["confounder_claims"] == 0
    sensitive = counts["planted_detected"] == counts["planted_total"]
    return {"class": class_name, "fixed_on_clean": fixed,
            "detection_control_ok": sensitive, **counts,
            "requests_used": adapter.used, "tokens": 0,
            "verdict": ("FIXED on clean controls and retest still detects planted flaw; "
                        "on staging, fix then rerun the same probe in a fresh run folder"
                        if fixed and sensitive else "NOT PROVEN FIXED; see counts"),
            "fix_guide": FIX_GUIDE[class_name]}
