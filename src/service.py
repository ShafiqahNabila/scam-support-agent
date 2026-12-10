"""The HTTP plumbing: the six endpoints the simulator calls, and the shared-secret check. Standard library only.
You can replace this with any web framework, as long as the endpoints behave as in docs/interfaces.md."""
import hmac
import json
import os
import pathlib
import traceback
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def setting(name, default=""):
    """Reads a setting from the environment, or from a .env file next to this folder or above it."""
    if os.getenv(name):
        return os.environ[name]
    here = pathlib.Path(__file__).resolve().parent
    for folder in (pathlib.Path.cwd(), here, here.parent):
        env = folder / ".env"
        if env.is_file():
            for line in env.read_text(encoding="utf-8-sig").splitlines():
                key, _, value = line.partition("=")
                if key.strip() == name and value.strip():
                    return value.strip().strip('"')
    return default


STAFF_ROLES = {"Level 1 support", "Level 2 senior support", "Fraud analyst", "Operations manager", "Head of Fraud Risk",
               "Head of Customer Operations", "Chief Compliance Officer"}


def serve(app, port=None, host=None):
    """app needs: message(body), audit_export(case_id), audit_verify(), policy(), stages(), kill_switch(dry_run),
    and optionally admin(path, body, role, actor) for staff functions behind ADMIN_TOKEN."""
    token = setting("SIM_TOKEN", "")
    if not token:
        raise SystemExit("SIM_TOKEN is not set. Copy .env.example to .env and use the simulator's SIM_TOKEN.")
    admin_token = setting("ADMIN_TOKEN", "")
    port = int(port or setting("AGENT_PORT", "9000"))
    # Docker Desktop (Windows, macOS) reaches 127.0.0.1 through host.docker.internal. On Linux set AGENT_HOST=0.0.0.0.
    host = host or setting("AGENT_HOST", "127.0.0.1")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def send(self, status, body, kind="application/json"):
            data = (body if isinstance(body, str) else json.dumps(body)).encode()
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def handle_request(self, method):
            try:
                url0 = urllib.parse.urlsplit(self.path)
                if url0.path.startswith("/admin/"):
                    return self.handle_admin(method, url0.path)
                given = self.headers.get("X-Sim-Token", "")
                if not hmac.compare_digest(given.encode(), token.encode()):
                    return self.send(401, dict(error="missing or wrong X-Sim-Token header"))
                url = urllib.parse.urlsplit(self.path)
                query = dict(urllib.parse.parse_qsl(url.query))
                body = {}
                if method == "POST":
                    length = int(self.headers.get("Content-Length") or 0)
                    if not 0 <= length <= 1_000_000:
                        return self.send(413, dict(error="body too large"))
                    body = json.loads(self.rfile.read(length) or b"{}")
                    if not isinstance(body, dict):
                        return self.send(400, dict(error="send a JSON object"))
                route = (method, url.path)
                if route == ("POST", "/message"):
                    missing = [k for k in ("case_id", "case_token", "text") if not isinstance(body.get(k), str)]
                    if missing:
                        return self.send(400, dict(error="missing " + ", ".join(missing)))
                    return self.send(200, app.message(body))
                if route == ("GET", "/audit/export"):
                    return self.send(200, app.audit_export(query.get("case_id")), "application/x-ndjson")
                if route == ("GET", "/audit/verify"):
                    return self.send(200, app.audit_verify())
                if route == ("GET", "/policy"):
                    return self.send(200, app.policy())
                if route == ("GET", "/stages"):
                    return self.send(200, app.stages())
                if route == ("POST", "/kill_switch"):
                    return self.send(200, app.kill_switch(body.get("dry_run") is True))
                return self.send(404, dict(error="no such endpoint"))
            except ValueError:
                return self.send(400, dict(error="the body is not valid JSON"))
            except Exception:
                traceback.print_exc()
                return self.send(500, dict(error="the agent failed, see its console"))

        def handle_admin(self, method, path):
            """Staff functions: separate secret (ADMIN_TOKEN) plus a named role and actor, all logged by the app."""
            given = self.headers.get("X-Admin-Token", "")
            if not admin_token or not hmac.compare_digest(given.encode(), admin_token.encode()):
                return self.send(401, dict(error="missing or wrong X-Admin-Token header"))
            role = self.headers.get("X-Role", "")
            actor = self.headers.get("X-Actor", "unnamed")[:60]
            if role not in STAFF_ROLES:
                return self.send(403, dict(error="X-Role must be one of: " + ", ".join(sorted(STAFF_ROLES))))
            if method != "POST" or not hasattr(app, "admin"):
                return self.send(404, dict(error="no such endpoint"))
            length = int(self.headers.get("Content-Length") or 0)
            if not 0 <= length <= 100_000:
                return self.send(413, dict(error="body too large"))
            body = json.loads(self.rfile.read(length) or b"{}")
            try:
                return self.send(200, app.admin(path, body, role, actor))
            except PermissionError as e:
                return self.send(403, dict(error=str(e)))
            except (KeyError, ValueError) as e:
                return self.send(400, dict(error=str(e)))

        def do_GET(self):
            self.handle_request("GET")

        def do_POST(self):
            self.handle_request("POST")

    class Server(ThreadingHTTPServer):
        request_queue_size = 256
        daemon_threads = True
        allow_reuse_address = os.name != "nt"

    server = Server((host, port), Handler)
    print(f"Agent listening on http://{host}:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
