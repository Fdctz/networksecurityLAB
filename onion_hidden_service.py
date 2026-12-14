from http.server import HTTPServer, BaseHTTPRequestHandler
import threading

VPN_IP = "0.0.0.0"
last_token = ""
lock = threading.Lock()

class OnionHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/":
            self.send_response(200)
            self.end_headers()

    def do_POST(self):
        global last_token
        if self.path == "/claim":
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length).decode("utf-8")

            with lock:
                last_token = body

            self.send_response(200)
            self.end_headers()

class VpnHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/claim":
            with lock:
                data = last_token.encode("utf-8")

            self.send_response(200)
            self.end_headers()
            self.wfile.write(data)

def run_onion():
    HTTPServer(("127.0.0.1", 8085), OnionHandler).serve_forever()

def run_vpn():
    HTTPServer((VPN_IP, 8090), VpnHandler).serve_forever()

if __name__ == "__main__":
    threading.Thread(target=run_onion, daemon=True).start()
    run_vpn()