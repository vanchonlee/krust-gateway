"""Answers every request with its method, path and headers as plain text,
and every UDP datagram to the same port number with "echo: " and the datagram.

Query parameters for timeout and retry tests:
  delay=<ms>                 wait before answering
  size=<bytes>               answer with a body of that many bytes
  early=1                    answer a POST without reading its body
  fail=<n>&key=<k>           answer 500 (or status=<code>) to the first n
                             requests that carry key k

A request with "Upgrade: websocket" is upgraded, then every text or binary
message is sent back as received. With tick=<ms> the backend also sends the
text "tick" that often, whether the client says anything or not.
"""
import base64
import hashlib
import struct
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

seen = {}
lock = threading.Lock()


class Echo(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.headers.get("upgrade", "").lower() == "websocket":
            return self.websocket()
        q = {k: v[0] for k, v in parse_qs(urlsplit(self.path).query).items()}
        time.sleep(int(q.get("delay", "0")) / 1000)
        status = 200
        if "fail" in q:
            with lock:
                n = seen[q.get("key", "")] = seen.get(q.get("key", ""), 0) + 1
            if n <= int(q["fail"]):
                status = int(q.get("status", "500"))
        body = f"{self.command} {self.path}\n{self.headers}".encode()
        if "size" in q:
            body = b"x" * int(q["size"])
        self.send_response(status)
        self.send_header("content-type", "text/plain")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if "early=1" in self.path:
            return self.do_GET()
        # The whole body first, as an application that needs it does.
        left = int(self.headers.get("content-length", "0"))
        while left > 0:
            data = self.rfile.read(min(left, 65536))
            if not data:
                return
            left -= len(data)
        self.do_GET()

    def websocket(self):
        key = self.headers["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
        # An upgrade needs HTTP/1.1; BaseHTTPRequestHandler answers 1.0.
        self.protocol_version = "HTTP/1.1"
        self.send_response(101)
        self.send_header("upgrade", "websocket")
        self.send_header("connection", "Upgrade")
        self.send_header("sec-websocket-accept", base64.b64encode(hashlib.sha1(key.encode()).digest()).decode())
        self.end_headers()
        self.close_connection = True
        sending = threading.Lock()
        q = parse_qs(urlsplit(self.path).query)
        if "tick" in q:
            threading.Thread(target=self.tick, args=(int(q["tick"][0]) / 1000, sending), daemon=True).start()
        while True:
            head = self.rfile.read(2)
            if len(head) < 2:
                return
            opcode, length = head[0] & 0x0F, head[1] & 0x7F
            if length == 126:
                length = struct.unpack(">H", self.rfile.read(2))[0]
            elif length == 127:
                length = struct.unpack(">Q", self.rfile.read(8))[0]
            mask = self.rfile.read(4) if head[1] & 0x80 else b"\0\0\0\0"
            data = bytes(b ^ mask[i % 4] for i, b in enumerate(self.rfile.read(length)))
            if opcode == 8:
                return
            with sending:
                self.wfile.write(frame(opcode, data))
                self.wfile.flush()

    def tick(self, every, sending):
        try:
            while True:
                time.sleep(every)
                with sending:
                    self.wfile.write(frame(1, b"tick"))
                    self.wfile.flush()
        except (OSError, ValueError):
            pass  # the client has gone

    def log_message(self, *args):
        pass


def udp_echo(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", port))
    while True:
        data, client = s.recvfrom(65535)
        s.sendto(b"echo: " + data, client)


def frame(opcode, data, mask=b""):
    """One final WebSocket frame; clients must mask, servers must not."""
    n = len(data)
    size = bytes([n]) if n < 126 else struct.pack(">BH", 126, n) if n < 65536 else struct.pack(">BQ", 127, n)
    size = bytes([size[0] | (0x80 if mask else 0)]) + size[1:]
    payload = bytes(b ^ mask[i % 4] for i, b in enumerate(data)) if mask else data
    return bytes([0x80 | opcode]) + size + mask + payload


if __name__ == "__main__":
    threading.Thread(target=udp_echo, args=(int(sys.argv[1]),), daemon=True).start()
    # The default backlog of 5 drops connections when many arrive at once,
    # and the proxy's retry of a dropped SYN takes seconds.
    ThreadingHTTPServer.request_queue_size = 1024
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Echo).serve_forever()
