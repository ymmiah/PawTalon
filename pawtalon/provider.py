"""Model adviser fallback chain. Adviser only, never verdict.

Chain: local gateway -> online -> offline -> keyless/local -> deterministic.
Checkpoint before/after every call via callback. Combined token cap, no
refill on switch. Payloads are structured summaries only: secrets, markers
and raw target data are rejected before any provider sees them.
"""
import json

CHAIN = ["local-gateway", "online", "offline", "keyless-local", "deterministic"]
ALLOWED_KEYS = {"summary", "proven_count", "classes"}
KNOWN_CLASSES = {"record-access","auth-bypass","injection","decrypt","encrypt-write"}

class ProviderError(Exception):
    def __init__(self, kind, message=""):
        super().__init__(message or kind); self.kind = kind  # credit|rate|auth|timeout|down

def sanitise(payload):
    """Strict allowlist: only fixed summary fields may leave the machine."""
    if not isinstance(payload, dict):
        raise ValueError("payload must be a structured summary object")
    extra = set(payload) - ALLOWED_KEYS
    if extra:
        raise ValueError(f"payload keys refused: {sorted(extra)}")
    summary = payload.get("summary", "")
    if not isinstance(summary, str) or len(summary) > 200:
        raise ValueError("summary must be short text")
    allowed_summaries = {"", "x", "counts", "counts only", "v1 run complete",
                         "trial run complete", "spike run complete", "run complete"}
    if summary not in allowed_summaries:
        raise ValueError("summary must be a fixed summary string")
    pc = payload.get("proven_count", 0)
    if isinstance(pc, bool) or not isinstance(pc, int) or pc < 0 or pc > 30:
        raise ValueError("proven_count must be an integer 0 to 30")
    classes = payload.get("classes", [])
    if (not isinstance(classes, list) or len(classes) != len(set(classes))
            or not all(c in KNOWN_CLASSES for c in classes)):
        raise ValueError("classes must be known class names only")
    return payload

class ProviderChain:
    def __init__(self, transports=None, token_cap=12000, checkpoint=None, tokens_used=0):
        # transports: name -> callable(payload)->{"text":str,"tokens":int}
        self.transports = transports or {}
        self.token_cap = token_cap; self.tokens_used = max(0, int(tokens_used))
        self.checkpoint = checkpoint or (lambda stage, info: None)
        self.switches = []
    def advise(self, payload):
        sanitise(payload)
        for name in CHAIN:
            if name == "deterministic":
                self.checkpoint("before-model-call", {"provider": name})
                result = {"provider": name, "text": "deterministic-only: no model advice",
                          "tokens": 0, "adviser_only": True}
                self.checkpoint("after-model-call", {"provider": name, "tokens": 0})
                return result
            fn = self.transports.get(name)
            if fn is None:
                self.switches.append({"provider": name, "result": "absent"})
                self.checkpoint("model-call-skipped", {"provider": name, "error": "absent"})
                continue
            if self.tokens_used >= self.token_cap:
                self.switches.append({"provider": name, "result": "cap-reached"})
                self.checkpoint("model-call-skipped", {"provider": name, "error": "cap"})
                continue
            self.checkpoint("before-model-call", {"provider": name})
            try:
                out = fn(dict(payload))
            except ProviderError as e:
                self.switches.append({"provider": name, "result": e.kind})
                self.checkpoint("after-model-call", {"provider": name, "error": e.kind})
                continue
            except Exception as e:  # timeouts and transport errors switch too
                kind = "timeout" if isinstance(e, TimeoutError) else "error"
                self.switches.append({"provider": name, "result": kind})
                self.checkpoint("after-model-call", {"provider": name, "error": kind})
                continue
            try:
                if not isinstance(out, dict): raise TypeError("bad output")
                tokens = int(out.get("tokens", 0))
            except Exception:
                self.switches.append({"provider": name, "result": "malformed-output"})
                self.checkpoint("after-model-call", {"provider": name, "error": "malformed-output"})
                continue
            if tokens < 0:
                self.switches.append({"provider": name, "result": "negative-tokens"})
                self.checkpoint("after-model-call", {"provider": name, "error": "negative-tokens"})
                continue
            if self.tokens_used + tokens > self.token_cap:
                self.switches.append({"provider": name, "result": "cap-would-exceed"})
                self.checkpoint("after-model-call", {"provider": name, "error": "cap"})
                continue
            self.tokens_used += tokens  # combined cap, never refills on switch
            self.checkpoint("after-model-call", {"provider": name, "tokens": tokens, "tokens_used": self.tokens_used})
            return {"provider": name, "text": out.get("text", ""), "tokens": tokens,
                    "adviser_only": True}
        raise RuntimeError("unreachable: deterministic step always finishes")
