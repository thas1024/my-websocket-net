import base64
import http.server
import json
import pathlib
import threading
import time

root = pathlib.Path(__file__).resolve().parent
lock = threading.Lock()
expected = bytes(97 + i % 26 for i in range(262144))

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def reply(self, body, kind):
        self.send_response(200)
        self.send_header("Content-Type", "application/json" if kind == "upload" else "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()
        with lock, (root / "target-requests.jsonl").open("a") as output:
            output.write(json.dumps(dict(at=time.time(), method=self.command, kind=kind,
                                         response_bytes=len(body))) + "\n")

    def do_GET(self):
        if self.path == "/range/262144":
            self.reply(expected, "download")
        elif self.path == "/":
            self.reply(b"<!doctype html><title>Example Domain</title>Example Domain", "plain-http")
        else:
            self.send_error(404)

    def do_POST(self):
        if self.path != "/post":
            self.send_error(404)
            return
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.reply(json.dumps({"data": "data:application/octet-stream;base64," +
                              base64.urlsafe_b64encode(body).decode()}).encode(), "upload")

server = http.server.ThreadingHTTPServer(("127.0.0.1", 28081), Handler)
(root / "target-ready.json").write_text(json.dumps(dict(port=28081, at=time.time())))
server.serve_forever()
