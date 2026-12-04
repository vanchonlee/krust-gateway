"""Opens a WebSocket through the proxy, sends a text and a binary message and
prints "echoed" when both come back unchanged.

Usage: ws_check.py <host:port> <Host header> <path>
"""
import base64
import os
import socket
import struct
import sys

from echo import frame


def read_frame(f):
    head = f.read(2)
    length = head[1] & 0x7F
    if length == 126:
        length = struct.unpack(">H", f.read(2))[0]
    elif length == 127:
        length = struct.unpack(">Q", f.read(8))[0]
    return head[0] & 0x0F, f.read(length)


def main(addr, host, path):
    h, p = addr.rsplit(":", 1)
    s = socket.create_connection((h, int(p)), timeout=5)
    key = base64.b64encode(os.urandom(16)).decode()
    s.sendall(
        f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode()
    )
    f = s.makefile("rb")
    status = f.readline().decode().strip()
    while f.readline() not in (b"\r\n", b""):
        pass
    if " 101 " not in status + " ":
        print(f"no upgrade: {status}")
        return
    for opcode, data in ((1, b"Websocket Support!"), (2, bytes([1, 2, 3, 4, 5, 6, 7]))):
        s.sendall(frame(opcode, data, mask=os.urandom(4)))
        got = read_frame(f)
        if got != (opcode, data):
            print(f"sent {(opcode, data)}, got {got}")
            return
    s.sendall(frame(8, b"", mask=os.urandom(4)))
    print("echoed")


main(*sys.argv[1:])
