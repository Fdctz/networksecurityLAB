from http.server import HTTPServer, BaseHTTPRequestHandler
import json
from urllib.parse import urlparse, parse_qs

notes = {}
next_id = 1
PORT=8080


class Handler(BaseHTTPRequestHandler):
    
    def _json(self, code, data):
        body = json.dumps(data).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def _empty(self, code):
        self.send_response(code)
        self.end_headers()

    def _handle(self, method):
        global next_id
        parsed = urlparse(self.path)
        path = parsed.path

        #Routing
        if path == "/":
            if method == "GET":
                self._empty(200)
            else:
                self._empty(404)
            return

        #JSON echo
        if path == "/echo":
            if method != "GET":
                self._empty(404)
                return
            msg = parse_qs(parsed.query).get("msg", [""])[0]
            self._json(200, {"msg": msg})
            return

        #/notes
        if path == "/notes":
            if method != "POST":
                self._empty(405)
                return
            ctype = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
            if ctype != "application/json":
                self._empty(415)
                return
            try:
                length = int(self.headers.get("Content-Length", 0))
                data = json.loads(self.rfile.read(length).decode("utf-8"))
            except Exception:
                self._empty(400)
                return
            if not isinstance(data, dict) or not isinstance(data.get("text"), str):
                self._empty(400)
                return
            notes[next_id] = data["text"]
            self._json(201, {"id": next_id})
            next_id += 1
            return

        #/notes/<id>
        if path.startswith("/notes/"):
            raw_id = path.removeprefix("/notes/")
            if "/" in raw_id or not raw_id.isdigit():
                self._empty(404)
                return
            if method not in ("GET", "DELETE"):
                self._empty(405)
                return
            note_id = int(raw_id)
            if note_id not in notes:
                self._empty(404)
                return
            if method == "GET":
                self._json(200, {"id": note_id, "text": notes[note_id]})
            else:
                notes.pop(note_id)
                self._empty(204)
            return

        self._empty(404)

    def do_GET(self): self._handle("GET")
    def do_POST(self): self._handle("POST")
    def do_DELETE(self): self._handle("DELETE")
    def do_PUT(self): self._handle("PUT")


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", PORT), Handler).serve_forever()