# CTorrent

A minimal, dependency-free BitTorrent client written in C11. It is a
deliberately educational implementation of the 1.0 peer wire protocol: every
piece is implemented from scratch against the [BitTorrent spec][spec] and the
[extension-free 1.0 protocol][bep3], with no third-party libraries.

[spec]: https://www.bittorrent.org/beps/bep_0003.html
[bep3]: https://www.bittorrent.org/beps/bep_0003.html

## Why

Most educational BitTorrent clients reach for a networking framework and a
crypto library. CTorrent is built to answer one question: *how small can a
working client be when the only dependencies are the C standard library and
POSIX sockets?* The answer, as measured here, is about 2,500 lines.

That constraint is the point. It makes the protocol visible: bencoding, the
info hash, the wire messages, rarest-first selection, the request window and
the SHA-1 verification are all ordinary code you can read top to bottom.

## Protocol support

- HTTP trackers (`announce` + `announce-list`), compact (`compact=1`) and
  dict peer responses
- Full handshake, keepalive, bitfield, have, interested/not interested,
  choke/unchoke, request, piece, cancel
- 16 KiB request blocks, 16 blocks in flight per peer
- Rarest-first piece selection with up to 4 active pieces
- Piece verification against the torrent's SHA-1 digests
- Seeding (uploads verified pieces) or `-S` to exit on completion
- Multi-file torrents (`files` + `length` forms), zero-fill of sparse ranges
- Stall watchdog: drops requests from stalled peers, disconnects idle ones,
  rotates trackers on failure

## Not included (by design)

- DHT, PEX, uTP — the 1.0 client era
- TLS trackers (HTTPS) — requires a crypto dependency
- TCP hole punching / UPnP port mapping — assumes a reachable listen port

## Build

```sh
make            # ctorrent binary
make test       # SHA-1, bencode and URL parser tests
make debug      # ASan/UBSan build
```

Requires a POSIX system with `cc`, `make` and `arpa/inet.h`. No `apt`,
`brew`, `conan` or `vcpkg` needed.

## Usage

```sh
./ctorrent [-o <out-dir>] [-p <listen-port>] [-m <max-peers>] [-S] file.torrent
```

- `-o` output directory (default: current directory; files land in
  `out-dir/<torrent-name>/`)
- `-p` listen port (default 6881; peers must reach it for seeding)
- `-m` max concurrent peers (default 30)
- `-S` stop after the download completes instead of seeding

### Test it locally

`tests/` ships a Python harness (`e2e/`) that runs a tracker, a seeder
speaking the raw wire protocol, and verifies the downloaded bytes match:

```sh
python3 e2e/run_e2e.py
```

## Layout

```
src/sha1.c     RFC 3174 SHA-1 (no OpenSSL)
src/bencode.c  bencode parser with arena allocation
src/torrent.c  .torrent decode, info hash, path safety
src/net.c      socket helpers, URL parsing, HTTP GET
src/peer.c     wire protocol framing + message dispatch
src/tracker.c  announce request + response decode
src/engine.c   piece state, selection, disk I/O, event loop
src/main.c     CLI
```

## What this client trades off

This is not production software. The single biggest simplification is that
the wire scheduler never chokes a peer and has no tit-for-tat: it keeps
requesting from everyone who unchokes it. On a real swarm that works, but a
greedy peer can waste its bandwidth. The other deliberate simplification is
the lack of resume: re-running a partially completed download starts over.
Each of these is a small, well-scoped project on its own — the code is
structured so they can be added without disturbing the protocol core.
