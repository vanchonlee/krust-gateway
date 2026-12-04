"""Answers every request with its method, path and headers as plain text,
and every UDP datagram to the same port number with "echo: " and the datagram.

Query parameters for timeout and retry tests:
  delay=<ms>                 wait before answering
  fail=<n>&key=<k>           answer 500 (or status=<code>) to the first n
                             requests that carry key k
"""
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
        q = {k: v[0] for k, v in parse_qs(urlsplit(self.path).query).items()}
        time.sleep(int(q.get("delay", "0")) / 1000)
        status = 200
        if "fail" in q:
            with lock:
                n = seen[q.get("key", "")] = seen.get(q.get("key", ""), 0) + 1
            if n <= int(q["fail"]):
                status = int(q.get("status", "500"))
        body = f"{self.command} {self.path}\n{self.headers}".encode()
        self.send_response(status)
        self.send_header("content-type", "text/plain")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def udp_echo(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", port))
    while True:
        data, client = s.recvfrom(65535)
        s.sendto(b"echo: " + data, client)


threading.Thread(target=udp_echo, args=(int(sys.argv[1]),), daemon=True).start()
ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Echo).serve_forever()
