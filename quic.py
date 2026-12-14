import asyncio
import hashlib
from http.server import HTTPServer, BaseHTTPRequestHandler
import ssl
import threading

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration

CERT = "cert.pem"
KEY = "key.pem"
PORT = 4433


class TcpServer(BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/":
            self.send_response(200)
            self.send_header("Alt-Svc", f'h3=":{PORT}"')
            self.end_headers()
        elif path == "/proto":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"HTTP/1.1")
        else:
            self.send_response(404)
            self.end_headers()


class H3Server(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.h3 = H3Connection(self._quic)
        self.streams = {}

    def quic_event_received(self, event):
        for ev in self.h3.handle_event(event):
            sid = ev.stream_id
            if isinstance(ev, HeadersReceived):
                headers = dict(ev.headers)
                method = headers.get(b":method", b"").decode()
                path = headers.get(b":path", b"").decode().split("?")[0]
                self.streams[sid] = [method, path, b""]
                if ev.stream_ended:
                    self.respond(sid)
            elif isinstance(ev, DataReceived):
                if sid in self.streams:
                    self.streams[sid][2] += ev.data
                if ev.stream_ended:
                    self.respond(sid)

    def respond(self, sid):
        req = self.streams.pop(sid, None)
        if not req:
            return
        method, path, body = req

        if (method, path) == ("GET", "/"):
            self.h3.send_headers(sid, [(b":status", b"200")], end_stream=True)
        elif (method, path) == ("GET", "/proto"):
            self.h3.send_headers(sid, [(b":status", b"200")])
            self.h3.send_data(sid, b"HTTP/3", end_stream=True)
        elif (method, path) == ("POST", "/hash"):
            digest = hashlib.sha256(body).hexdigest().encode()
            self.h3.send_headers(sid, [(b":status", b"200")])
            self.h3.send_data(sid, digest, end_stream=True)
        else:
            self.h3.send_headers(sid, [(b":status", b"404")], end_stream=True)

        self.transmit()


def start_tcp():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT, KEY)
    httpd = HTTPServer(("0.0.0.0", PORT), TcpServer)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    httpd.serve_forever()


async def start_udp():
    config = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN)
    config.load_cert_chain(CERT, KEY)
    await serve("0.0.0.0", PORT, configuration=config, create_protocol=H3Server)
    await asyncio.Future()


if __name__ == "__main__":
    threading.Thread(target=start_tcp, daemon=True).start()
    asyncio.run(start_udp())