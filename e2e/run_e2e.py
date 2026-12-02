#!/usr/bin/env python3
"""End-to-end test for ctorrent.

Runs a local HTTP tracker and a seeder that speaks the raw BitTorrent wire
protocol, downloads a random 300 KiB file with the client, and verifies the
bytes match. Needs only the Python standard library.

Usage:  python3 e2e/run_e2e.py   (run from the repo root)
"""

import hashlib
import os
import random
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PIECE_LEN = 65536
PEER_ID = b"-CT0001-1234567890ab"
TRACKER_PORT = 6970
SEEDER_PORT = 6971
CLIENT_PORT = 6972
CLIENT = os.path.join(os.path.dirname(__file__), "..", "ctorrent")


def bencode(v):
    if isinstance(v, int):
        return b"i%de" % v
    if isinstance(v, bytes):
        return b"%d:%s" % (len(v), v)
    if isinstance(v, str):
        b = v.encode()
        return b"%d:%s" % (len(b), b)
    if isinstance(v, list):
        return b"l" + b"".join(bencode(x) for x in v) + b"e"
    if isinstance(v, dict):
        return b"d" + b"".join(
            bencode(k) + bencode(x) for k, x in sorted(v.items())) + b"e"
    raise TypeError(type(v))


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return buf if buf else None
        buf += chunk
    return buf


class TrackerHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        q = urllib.parse.urlparse(self.path)
        if q.path != "/announce":
            self.send_error(404)
            return
        peer = socket.inet_aton("127.0.0.1") + struct.pack(">H", SEEDER_PORT)
        body = bencode({"interval": 5, "complete": 1, "incomplete": 0,
                        "peers": peer})
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class Seeder(threading.Thread):
    def __init__(self, data, ihash):
        super().__init__(daemon=True)
        self.data = data
        self.ihash = ihash
        self.port = SEEDER_PORT
        self.duplicates = 0
        self.lock = threading.Lock()

    def run(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", self.port))
        sock.listen(4)
        while True:
            try:
                conn, _ = sock.accept()
            except OSError:
                return
            threading.Thread(target=self.handle, args=(conn,), daemon=True).start()

    def handle(self, conn):
        conn.settimeout(20)
        try:
            pkt = recv_exact(conn, 68)
            if not pkt or pkt[28:48] != self.ihash:
                conn.close()
                return
            conn.sendall(b"\x13BitTorrent protocol"
                         b"\x00\x00\x00\x00\x00\x00\x00\x00"
                         + self.ihash + PEER_ID)
            npieces = (len(self.data) + PIECE_LEN - 1) // PIECE_LEN
            blen = (npieces + 7) // 8
            conn.sendall(struct.pack(">IB", 1 + blen, 5) + b"\xff" * blen)
            seen = set()
            while True:
                hdr = recv_exact(conn, 4)
                if not hdr:
                    return
                ln = struct.unpack(">I", hdr)[0]
                if ln == 0:
                    continue
                mid = recv_exact(conn, 1)[0]
                payload = recv_exact(conn, ln - 1) if ln > 1 else b""
                if mid == 2:  # interested -> unchoke
                    conn.sendall(struct.pack(">IB", 1, 1))
                elif mid == 6:  # request -> piece
                    idx, begin, length = struct.unpack(">III", payload)
                    key = (idx, begin, length)
                    with self.lock:
                        if key in seen:
                            self.duplicates += 1
                        seen.add(key)
                    block = self.data[idx * PIECE_LEN + begin:
                                      idx * PIECE_LEN + begin + length]
                    conn.sendall(struct.pack(">IBI", 9 + len(block), 7, idx)
                                 + struct.pack(">I", begin) + block)
        except (OSError, socket.timeout):
            pass
        finally:
            conn.close()


def main():
    rng = random.Random(42)
    data = bytes(rng.randrange(256) for _ in range(300 * 1024))
    pieces = b"".join(hashlib.sha1(data[i:i + PIECE_LEN]).digest()
                      for i in range(0, len(data), PIECE_LEN))
    meta = {
        "announce": "http://127.0.0.1:%d/announce" % TRACKER_PORT,
        "info": {
            "name": "e2e.bin",
            "piece length": PIECE_LEN,
            "length": len(data),
            "pieces": pieces,
        },
    }
    ihash = hashlib.sha1(bencode(meta["info"])).digest()

    work = tempfile.mkdtemp(prefix="ctorrent-e2e-")
    with open(os.path.join(work, "e2e.torrent"), "wb") as f:
        f.write(bencode(meta))
    os.makedirs(os.path.join(work, "out"), exist_ok=True)

    tracker = ThreadingHTTPServer(("127.0.0.1", TRACKER_PORT), TrackerHandler)
    threading.Thread(target=tracker.serve_forever, daemon=True).start()
    seeder = Seeder(data, ihash)
    seeder.start()

    proc = subprocess.run(
        [CLIENT, "-o", os.path.join(work, "out"), "-p", str(CLIENT_PORT), "-S",
         os.path.join(work, "e2e.torrent")],
        capture_output=True, text=True, timeout=60)
    sys.stdout.write(proc.stdout)
    sys.stderr.write(proc.stderr)

    got_path = os.path.join(work, "out", "e2e.bin")
    got = open(got_path, "rb").read() if os.path.exists(got_path) else b""
    if got != data:
        print("E2E FAIL: got %d bytes, want %d" % (len(got), len(data)))
        return 1
    if proc.returncode != 0:
        print("E2E FAIL: client exited with %d" % proc.returncode)
        return 1
    if seeder.duplicates:
        print("E2E FAIL: %d duplicate block requests" % seeder.duplicates)
        return 1
    print("E2E PASS: %d bytes match, %d pieces"
          % (len(got), len(pieces) // 20))
    return 0


if __name__ == "__main__":
    sys.exit(main())
