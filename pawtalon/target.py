"""Disposable local target. Binds 127.0.0.1 only. Planted flaws in flawed mode."""
import json, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

class Target:
    def __init__(self, markers, flawed=True):
        self.markers = markers  # record_id -> marker, owner A
        self.flawed = flawed
        outer = self
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def do_GET(self):
                q = parse_qs(urlparse(self.path).query)
                rid = q.get("id", [""])[0]; user = q.get("user", [""])[0]
                if rid not in outer.markers:
                    return self._send(404, {"error": "not found"})
                if outer.flawed or user == "A":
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
