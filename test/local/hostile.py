"""Clients that misbehave: what the proxy does about them.

    hostile.py <http port> <https port> <metrics port> <header s> <idle s> <send s> <max connections> <header bytes> <stream idle s>

The six numbers are the limits the proxy was started with
(GW_HEADER_SECONDS, GW_IDLE_SECONDS, GW_SEND_SECONDS, GW_MAX_CONNECTIONS,
GW_HEADER_BYTES, GW_STREAM_IDLE_SECONDS).
Prints a line per check in the format of run.sh and exits 1 if one failed.

Each check is a client a proxy facing the internet meets: one that connects
and says nothing, one that sends its header a byte at a time, one that
never reads the response it asked for, one whose header has no end, one
that starts a request body and stops, one that opens more connections than
the proxy has room for, and their HTTP/2 counterparts.
"""
import base64
import os
import socket
import ssl
import struct
import sys
import threading
import time
import urllib.request

HTTP, HTTPS, METRICS = (int(a) for a in sys.argv[1:4])
HEADER, IDLE, SEND = (float(a) for a in sys.argv[4:7])
MAX = int(sys.argv[7])
HEADER_BYTES = int(sys.argv[8])
STREAM_IDLE = float(sys.argv[9])
HOST = b"api.example.com"
# How late the proxy may be: its timers, and this script's own polling.
SLACK = 2.5

failed = False
lock = threading.Lock()


def check(name, ok, got=""):
    global failed
    with lock:
        if ok:
            print(f"ok    hostile: {name}")
        else:
            failed = True
            print(f"FAIL  hostile: {name}: {got}")


def metric(name, labels=""):
    """The value of a metric line that starts with `name` and has `labels`."""
    text = urllib.request.urlopen(f"http://127.0.0.1:{METRICS}/metrics", timeout=5).read().decode()
    total = 0.0
    for line in text.splitlines():
        if line.startswith(name) and labels in line and not line.startswith("#"):
            total += float(line.rsplit(" ", 1)[1])
    return total


def connect(port=None, rcvbuf=None):
    s = socket.socket()
    if rcvbuf:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
    s.connect(("127.0.0.1", port or HTTP))
    return s


def closed_after(s, limit):
    """Seconds until the proxy closes `s`, None if it has not after `limit`."""
    start = time.time()
    s.settimeout(0.25)
    while time.time() - start < limit:
        try:
            if s.recv(65536) == b"":
                return time.time() - start
        except socket.timeout:
            pass
        except OSError:
            return time.time() - start
    return None


def is_closed(s):
    """Whether the proxy has closed `s`, without waiting."""
    s.setblocking(False)
    try:
        return s.recv(65536) == b""
    except BlockingIOError:
        return False
    except OSError:
        return True


def expect_closed(name, s, after, started=None, sooner=False):
    """The proxy closes `s` about `after` seconds after `started` (now), or
    with `sooner` at the latest then."""
    started = started or time.time()
    took = closed_after(s, started + after + SLACK - time.time())
    took = None if took is None else time.time() - started
    ok = took is not None and (sooner or after - 0.5 <= took) and took <= after + SLACK
    check(name, ok, f"open after {after + SLACK:.1f}s" if took is None else f"closed after {took:.1f}s, want about {after:.0f}s")
    s.close()


def request(s, path=b"/old/a"):
    """One request the proxy answers itself (a redirect), read to the end."""
    s.sendall(b"GET " + path + b" HTTP/1.1\r\nhost: " + HOST + b"\r\n\r\n")
    s.settimeout(5)
    data = b""
    while b"\r\n\r\n" not in data:
        more = s.recv(65536)
        if not more:
            return b""
        data += more
    return data.split(b"\r\n", 1)[0]


# --- HTTP/1.1 ---------------------------------------------------------------


def silent():
    expect_closed("a connection that sends nothing is closed", connect(), HEADER)


def silent_before_handshake():
    expect_closed("a TLS connection that never starts its handshake is closed", connect(HTTPS), HEADER)


def stalled_handshake():
    s = connect(HTTPS)
    started = time.time()
    # The start of a TLS record that announces a 512-byte ClientHello.
    s.sendall(b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03")

    def drip():
        try:
            while True:
                time.sleep(0.3)
                s.sendall(b"\x00")
        except OSError:
            pass

    threading.Thread(target=drip, daemon=True).start()
    expect_closed("a TLS handshake sent a byte at a time does not get more time", s, HEADER, started)


def tls():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx.wrap_socket(connect(HTTPS), server_hostname=HOST.decode())


def silent_after_handshake():
    s = tls()
    expect_closed("a TLS connection that sends nothing after its handshake is closed", s, HEADER)


def dripped_header():
    s = connect()
    started = time.time()
    s.sendall(b"GET /v1 HTTP/1.1\r\nhost: " + HOST + b"\r\nx-a: ")

    def drip():
        try:
            while True:
                time.sleep(0.3)
                s.sendall(b"a")
        except OSError:
            pass

    threading.Thread(target=drip, daemon=True).start()
    expect_closed("a header sent a byte at a time does not get more time", s, HEADER, started)


def status_of(s, head, body=b""):
    """The status line of the answer to a request with a header of `head`
    bytes; b"" if the proxy closes the connection instead."""
    start = b"GET /old/a HTTP/1.1\r\nhost: " + HOST + b"\r\nx-a: "
    try:
        s.sendall(start + b"a" * (head - len(start) - 4) + b"\r\n\r\n" + body)
        s.settimeout(5)
        return s.recv(65536).split(b"\r\n", 1)[0]
    except OSError:
        return b""


def large_header():
    for name, connection in (("HTTP", connect), ("HTTPS", tls)):
        fits = status_of(connection(), HEADER_BYTES)
        over = status_of(connection(), HEADER_BYTES + 1)
        check(f"{name}: a request header up to the limit is served, a longer one answered 431", b" 301" in fits and b" 431" in over, f"at the limit: {fits!r}, a byte over: {over!r}")

    # A body may be any size, also when it arrives together with the header.
    s = connect()
    s.sendall(b"POST /v1 HTTP/1.1\r\nhost: " + HOST + b"\r\ncontent-length: 1000000\r\n\r\n" + b"b" * 1000000)
    s.settimeout(5)
    try:
        status = s.recv(65536).split(b"\r\n", 1)[0]
    except OSError:
        status = b""
    check("a large request body is not taken for a header", b" 200" in status, f"{status!r}")
    s.close()


def endless_header():
    """A header that never ends is cut off by its size, well before the time
    a first request has."""
    for name, connection in (("HTTP", connect), ("HTTPS", tls)):
        before = metric("gw_http_connections_closed_total", 'reason="header"')
        s = connection()
        started = time.time()
        sent = 0
        try:
            s.sendall(b"GET /old/a HTTP/1.1\r\nhost: " + HOST + b"\r\nx-a: ")
            while sent < 4 * (HEADER_BYTES + 65536):
                s.sendall(b"a" * 4096)
                sent += 4096
            took = closed_after(s, 1)
        except OSError:
            took = 0
        time.sleep(0.2)
        counted = metric("gw_http_connections_closed_total", 'reason="header"') - before
        check(f"{name}: a header without end is cut off by its size", took is not None and time.time() - started < HEADER - 0.5 and counted == 1, f"{'closed' if took is not None else 'still open'} after {sent} bytes and {time.time() - started:.1f}s, {counted:.0f} counted")
        s.close()


def idle_keepalive():
    s = connect()
    status = request(s)
    started = time.time()
    if b" 30" not in status:
        return check("an idle keep-alive connection is closed", False, f"no response to start with: {status!r}")
    expect_closed("an idle keep-alive connection is closed", s, IDLE, started)


def busy_keepalive():
    s = connect()
    end = time.time() + IDLE + 2
    n = 0
    while time.time() < end:
        if b" 30" not in request(s):
            return check("a keep-alive connection in use stays open", False, f"closed after {n} requests")
        n += 1
        time.sleep(IDLE / 4)
    check("a keep-alive connection in use stays open", True)
    s.close()


def unread_response():
    before = metric("gw_in_flight ")
    s = connect(rcvbuf=4096)
    s.sendall(b"GET /v1?size=20000000 HTTP/1.1\r\nhost: " + HOST + b"\r\n\r\n")
    time.sleep(1)
    held = metric("gw_in_flight ") - before
    deadline = time.time() + SEND + SLACK
    while time.time() < deadline and metric("gw_in_flight ") > before:
        time.sleep(0.25)
    left = metric("gw_in_flight ") - before
    check("a response the client does not read is given up", held >= 1 and left <= 0, f"in flight: {held:.0f} while stalled, {left:.0f} after {SEND + SLACK:.1f}s")
    s.close()


def more_connections_than_room():
    """Quiet connections make room for new ones; busy ones do not."""
    evicted = metric("gw_http_connections_closed_total", 'reason="evicted"')
    quiet = []
    for _ in range(MAX):
        s = connect()
        if b" 30" not in request(s):
            return check("at the connection limit a quiet connection makes room", False, "could not fill the limit")
        quiet.append(s)
    time.sleep(1.5)  # until they count as settled
    newcomer = connect()
    status = request(newcomer)
    time.sleep(0.3)
    gone = sum(is_closed(s) for s in quiet)
    now = metric("gw_http_connections_closed_total", 'reason="evicted"') - evicted
    check("at the connection limit a quiet connection makes room", b" 30" in status and gone == 1 and now == 1, f"newcomer: {status!r}, {gone} closed, {now:.0f} counted")
    for s in quiet + [newcomer]:
        s.close()
    time.sleep(0.5)

    refused = metric("gw_overload_rejected_total", 'kind="connection"')
    busy = []
    for _ in range(MAX):
        s = connect()
        s.sendall(b"GET /v1?delay=3000 HTTP/1.1\r\nhost: " + HOST + b"\r\n\r\n")
        busy.append(s)
    time.sleep(1.5)
    newcomer = connect()
    try:
        newcomer.sendall(b"GET /old/a HTTP/1.1\r\nhost: " + HOST + b"\r\n\r\n")
        took = closed_after(newcomer, 2)
    except OSError:
        took = 0
    answered = 0
    for s in busy:
        s.settimeout(5)
        try:
            answered += b" 200" in s.recv(65536).split(b"\r\n", 1)[0]
        except OSError:
            pass
    now = metric("gw_overload_rejected_total", 'kind="connection"') - refused
    check("when every connection is busy a new one is refused, and the busy ones finish", took is not None and answered == MAX and now >= 1, f"newcomer {'closed' if took is not None else 'served'}, {answered}/{MAX} answered, {now:.0f} counted")
    for s in busy + [newcomer]:
        s.close()


def handshakes_count():
    """A connection counts from the moment it is accepted, not from the end
    of its TLS handshake."""
    evicted = metric("gw_http_connections_closed_total", 'reason="evicted"')
    stalled = [connect(HTTPS) for _ in range(MAX)]
    time.sleep(1.5)
    newcomer = connect()
    status = request(newcomer)
    time.sleep(0.3)
    gone = sum(is_closed(s) for s in stalled)
    now = metric("gw_http_connections_closed_total", 'reason="evicted"') - evicted
    check("a connection in its TLS handshake counts towards the limit", b" 30" in status and gone == 1 and now == 1, f"newcomer: {status!r}, {gone} closed, {now:.0f} counted")
    for s in stalled + [newcomer]:
        s.close()


def websocket(path):
    """An upgraded connection, or None when the proxy did not upgrade it."""
    s = connect()
    key = base64.b64encode(os.urandom(16))
    s.sendall(b"GET " + path + b" HTTP/1.1\r\nhost: " + HOST + b"\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-key: " + key + b"\r\nsec-websocket-version: 13\r\n\r\n")
    s.settimeout(5)
    head = b""
    while b"\r\n\r\n" not in head:
        more = s.recv(4096)
        if not more:
            return None
        head += more
    return s if b" 101 " in head.split(b"\r\n")[0] + b" " else None


def websocket_idle():
    name = "a WebSocket on which nothing moves is closed"
    s = websocket(b"/ws")
    if s:
        expect_closed(name, s, STREAM_IDLE)
    else:
        check(name, False, "not upgraded")


def websocket_listener():
    # The client says nothing; the backend sends a message twice a second.
    s = websocket(b"/ws?tick=500")
    took = s and closed_after(s, STREAM_IDLE + SLACK)
    check("a WebSocket whose client only listens stays open", s and took is None, f"closed after {took:.1f}s" if s and took else "not upgraded")


# --- HTTP/2, with prior knowledge on the plain port ---------------------------

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
DATA, HEADERS, RST_STREAM, SETTINGS, GOAWAY, CONTINUATION = 0, 1, 3, 4, 7, 9
END_STREAM, END_HEADERS = 1, 4
ENHANCE_YOUR_CALM, REFUSED_STREAM, CANCEL = 11, 7, 8


def frame(kind, flags, stream, payload=b""):
    return struct.pack(">I", len(payload))[1:] + bytes([kind, flags]) + struct.pack(">I", stream) + payload


def get(stream, path, end_headers=True):
    """A GET as a HEADERS frame; HPACK without its table or Huffman."""
    block = b"\x82\x86\x04" + bytes([len(path)]) + path + b"\x01" + bytes([len(HOST)]) + HOST
    return frame(HEADERS, END_STREAM | (END_HEADERS if end_headers else 0), stream, block)


def post(stream, path, length):
    """The header of a POST whose body, `length` bytes of DATA, follows."""
    n = str(length).encode()
    block = b"\x83\x86\x04" + bytes([len(path)]) + path + b"\x01" + bytes([len(HOST)]) + HOST + b"\x0f\x0d" + bytes([len(n)]) + n
    return frame(HEADERS, END_HEADERS, stream, block)


def http2(window=None):
    s = connect()
    settings = struct.pack(">HI", 4, window) if window is not None else b""
    s.sendall(PREFACE + frame(SETTINGS, 0, 0, settings) + frame(SETTINGS, 1, 0))
    return s


def frames(s, seconds, enough=None):
    """What the proxy sends within `seconds`, or until `enough` says so of
    the frames so far: [(kind, stream, error code)], and whether it closed."""
    s.settimeout(0.25)
    buf, out, closed, end = b"", [], False, time.time() + seconds
    while time.time() < end and not closed and not (enough and enough(out)):
        try:
            more = s.recv(65536)
            closed = more == b""
            buf += more
        except socket.timeout:
            pass
        except OSError:
            closed = True
        while len(buf) >= 9 and len(buf) >= 9 + int.from_bytes(buf[:3], "big"):
            n, kind, stream = int.from_bytes(buf[:3], "big"), buf[3], int.from_bytes(buf[5:9], "big") & 0x7FFFFFFF
            payload, buf = buf[9 : 9 + n], buf[9 + n :]
            code = int.from_bytes(payload[4:8], "big") if kind == GOAWAY else int.from_bytes(payload[:4], "big") if kind == RST_STREAM else 0
            out.append((kind, stream, code))
    return out, closed


def flood(name, send):
    """`send(s)` writes until the proxy stops it; it must say why and close."""
    s = http2()
    try:
        send(s)
    except OSError:
        pass
    got, closed = frames(s, 3)
    calm = (GOAWAY, 0, ENHANCE_YOUR_CALM) in got
    check(name, calm and closed, f"GOAWAY to calm down: {calm}, closed: {closed}")
    s.close()


def http2_silent():
    # Pingora's idle timeout for HTTP/2 may end it before the time for a
    # first request is up.
    expect_closed("an HTTP/2 connection that opens no stream is closed", http2(), HEADER, sooner=True)


def http2_no_window():
    before = metric("gw_in_flight ")
    s = http2(window=0)
    s.sendall(get(1, b"/v1?size=5000000"))
    time.sleep(1)
    held = metric("gw_in_flight ") - before
    got, _ = frames(s, SEND + SLACK - 1)
    left = metric("gw_in_flight ") - before
    check("an HTTP/2 stream whose client gives no window is given up", held >= 1 and left <= 0 and (RST_STREAM, 1, CANCEL) in got, f"in flight: {held:.0f} while stalled, {left:.0f} after; reset: {(RST_STREAM, 1, CANCEL) in got}")
    s.close()


def http2_stalled_body():
    # The backend waits for the body, the proxy for the backend: the request
    # is answered 504 and the connection, which did nothing wrong, stays.
    before = metric("gw_in_flight ")
    s = http2()
    s.sendall(post(1, b"/v1", 100000) + frame(DATA, 0, 1, b"b" * 10))
    started = time.time()
    time.sleep(1)
    held = metric("gw_in_flight ") - before
    got, closed = frames(s, STREAM_IDLE + SLACK - 1, lambda got: (HEADERS, 1, 0) in got)
    took = time.time() - started
    time.sleep(0.5)
    left = metric("gw_in_flight ") - before
    ok = (HEADERS, 1, 0) in got and not closed and STREAM_IDLE - 0.5 <= took and held >= 1 and left <= 0
    check("an HTTP/2 request whose body stops arriving is answered and gives up its place", ok, f"answered: {(HEADERS, 1, 0) in got} after {took:.1f}s, closed: {closed}, in flight: {held:.0f} while stalled, {left:.0f} after")
    s.close()


def http2_unfinished_body():
    # Here the backend has answered, and nothing waits for anything but the
    # proxy for the rest of the body. Only the connection can be closed.
    stalled = lambda: metric("gw_http_connections_closed_total", 'reason="stalled"')
    before, closed = metric("gw_in_flight "), stalled()
    s = http2()
    s.sendall(post(1, b"/v1?early=1", 100000) + frame(DATA, 0, 1, b"b" * 10))
    started = time.time()
    got, _ = frames(s, 2, lambda got: (HEADERS, 1, 0) in got)
    time.sleep(1)
    held = metric("gw_in_flight ") - before
    expect_closed("an HTTP/2 request that is answered and never finished is given up", s, STREAM_IDLE + 1, started)
    time.sleep(0.5)
    left, counted = metric("gw_in_flight ") - before, stalled() - closed
    check("a request given up for its body frees its place and is counted", (HEADERS, 1, 0) in got and held >= 1 and left <= 0 and counted == 1, f"answered: {(HEADERS, 1, 0) in got}, in flight: {held:.0f} while stalled, {left:.0f} after; counted: {counted:.0f}")


def http2_slow_body():
    # Slow is not stalled: a byte a second, for longer than the limit.
    s, n = http2(), int(STREAM_IDLE) + 3
    s.sendall(post(1, b"/v1", n))
    try:
        for i in range(n):
            time.sleep(1)
            s.sendall(frame(DATA, END_STREAM if i == n - 1 else 0, 1, b"b"))
    except OSError:
        pass
    got, closed = frames(s, 5, lambda got: (HEADERS, 1, 0) in got)
    check("an HTTP/2 request whose body arrives slowly is served", (HEADERS, 1, 0) in got and not closed, f"answered: {(HEADERS, 1, 0) in got}, closed: {closed}")
    s.close()


def http2_rapid_reset():
    def send(s):
        for i in range(5000):
            s.sendall(get(2 * i + 1, b"/v1?delay=300") + frame(RST_STREAM, 0, 2 * i + 1, struct.pack(">I", CANCEL)))

    flood("HTTP/2 streams opened and reset in a row end the connection", send)


def http2_continuation_flood():
    def send(s):
        s.sendall(get(1, b"/v1", end_headers=False))
        more = b"".join(b"\x00\x07x-j%04d\x64" % i + b"v" * 100 for i in range(8))
        for _ in range(20000):
            s.sendall(frame(CONTINUATION, 0, 1, more))

    flood("an HTTP/2 header that never ends ends the connection", send)


def http2_too_many_streams():
    s = http2()
    s.sendall(b"".join(get(2 * i + 1, b"/v1?delay=1000") for i in range(150)))
    count = lambda got, kind, code=0: sum(1 for f in got if f[0] == kind and f[2] == code)
    # The backend of this test takes its time with 100 requests at once.
    got, closed = frames(s, 30, lambda got: count(got, HEADERS) + count(got, RST_STREAM, REFUSED_STREAM) >= 150)
    refused, answered = count(got, RST_STREAM, REFUSED_STREAM), count(got, HEADERS)
    check("HTTP/2 streams beyond 100 at once are refused, the others served", refused == 50 and answered == 100 and not closed, f"{refused} refused, {answered} answered, closed: {closed}")
    s.close()


def attempt(probe):
    """A probe that breaks has failed, not passed unseen."""
    try:
        probe()
    except Exception as e:
        check(probe.__name__, False, repr(e))


def run(*probes):
    threads = [threading.Thread(target=attempt, args=(p,)) for p in probes]
    for t in threads:
        t.start()
    for t in threads:
        t.join()


# Those that only wait run together; those that count requests in flight or
# fill the connection limit need the proxy to themselves.
run(silent, silent_before_handshake, stalled_handshake, silent_after_handshake, dripped_header, idle_keepalive, busy_keepalive, http2_silent, websocket_idle, websocket_listener, http2_slow_body)
for probe in (large_header, endless_header, unread_response, http2_no_window, http2_stalled_body, http2_unfinished_body, http2_rapid_reset, http2_continuation_flood, http2_too_many_streams, handshakes_count, more_connections_than_room):
    attempt(probe)
    time.sleep(0.5)
sys.exit(1 if failed else 0)
