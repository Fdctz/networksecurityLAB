from http.server import HTTPServer, BaseHTTPRequestHandler
from http.cookies import SimpleCookie
import json
import secrets
import ssl
import threading

CERT_FILE = "/Users/federicocotza/cert.pem"
KEY_FILE = "/Users/federicocotza/key.pem"
CA_FILE = "/Users/federicocotza/Downloads/ca.crt"

sessions = {}


class Handler8443(BaseHTTPRequestHandler):
    def send_json(self, status, payload, set_cookie=None):
        data = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        if set_cookie:
            self.send_header("Set-Cookie", set_cookie)
        self.end_headers()
        self.wfile.write(data)

    def send_code(self, status):
        self.send_response(status)
        self.end_headers()

    def do_GET(self):
        if self.path == "/":
            self.send_code(200)
            return

        if self.path == "/me":
            cookie_header = self.headers.get("Cookie", "")
            cookie = SimpleCookie()
            cookie.load(cookie_header)

            token = None
            if "session" in cookie:
                token = cookie["session"].value

            if token is None or token not in sessions:
                self.send_code(401)
                return

            user = sessions[token]
            self.send_json(200, {"user": user})
            return

        self.send_code(404)

    def do_POST(self):
        if self.path != "/login":
            self.send_code(404)
            return

        content_len = int(self.headers.get("Content-Length", 0))
        raw_body = self.rfile.read(content_len).decode("utf-8")

        try:
            body = json.loads(raw_body)
        except Exception:
            self.send_code(400)
            return

        if not isinstance(body, dict):
            self.send_code(400)
            return

        user = body.get("user")
        password = body.get("password")

        if type(user) is not str or type(password) is not str:
            self.send_code(400)
            return

        if password != "netsec":
            self.send_code(401)
            return

        token = secrets.token_hex(16)
        sessions[token] = user
        cookie_val = f"session={token}; HttpOnly; Secure; Path=/"
        self.send_json(200, {"user": user}, set_cookie=cookie_val)


class Handler8444(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/whoami":
            self.send_response(404)
            self.end_headers()
            return

        peer_cert = self.connection.getpeercert()
        if not peer_cert:
            self.send_response(401)
            self.end_headers()
            return

        # Cerco il Common Name dentro subject del certificato client
        cn = None
        for field in peer_cert.get("subject", ()):
            for attr_name, attr_value in field:
                if attr_name == "commonName":
                    cn = attr_value

        if cn is None:
            self.send_response(401)
            self.end_headers()
            return

        out = cn.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()
        self.wfile.write(out)


def run_server(port, handler_class, require_client_cert=False):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(CERT_FILE, KEY_FILE)

    if require_client_cert:
        context.load_verify_locations(cafile=CA_FILE)
        context.verify_mode = ssl.CERT_REQUIRED

    server = HTTPServer(("0.0.0.0", port), handler_class)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()


if __name__ == "__main__":
    t = threading.Thread(target=run_server, args=(8443, Handler8443, False), daemon=True)
    t.start()
    run_server(8444, Handler8444, True)