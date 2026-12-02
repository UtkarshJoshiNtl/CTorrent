#ifndef CTORRENT_ENGINE_H
#define CTORRENT_ENGINE_H

#include <stddef.h>
#include <stdint.h>

#include "peer.h"
#include "torrent.h"
#include "tracker.h"

typedef struct ct_active_piece {
    int index;      /* -1 = free slot */
    uint8_t *buf;   /* assembled block data for this piece */
    size_t buf_len;
    uint64_t *req;      /* blocks we have asked for */
    uint32_t *req_owner; /* peer id that owns each request */
} ct_active_piece;

typedef struct ct_engine {
    ct_torrent tor;
    char peer_id[20];
    int listen_port;
    char *out_dir;
    int max_peers;
    int seed_after_complete;

    /* download state */
    uint8_t *piece_done;      /* piece_count */
    uint64_t *piece_blocks;   /* received-block bitmask: piece_count * block_words */
    uint32_t *piece_inflight; /* outstanding requests per piece */
    uint8_t *piece_attempts;  /* failed verifications per piece */
    size_t block_words;       /* uint64 words needed for one piece's blocks */
    size_t downloaded_bytes;

    ct_active_piece active[4];

    /* on-disk files */
    FILE **files;
    size_t *file_start; /* cumulative offset of each file */
    size_t file_count;
    char *root_dir; /* directory actually containing data */

    ct_peer *peers;
    size_t peer_count;

    int listen_fd;
    int running;
    int complete;
    int failed;
    int announced_started;
    uint32_t next_peer_id;

    uint64_t uploaded;        /* bytes served */
    uint64_t downloaded_wire; /* bytes received */

    /* timers (monotonic ms) */
    long now_ms;
    long next_announce;
    long next_keepalive;
    long next_progress;
    size_t next_tracker;
    int announce_interval;
    size_t prev_downloaded;
    long prev_time;

    long last_recv; /* ms of last wire activity */
    int max_blocks_in_flight;
} ct_engine;

int ct_engine_init(ct_engine *e, const ct_torrent *t, const char *peer_id,
                   int port, const char *out_dir, int max_peers,
                   int seed_after_complete);
void ct_engine_destroy(ct_engine *e);

/* First tracker announce (event=started) and peer bootstrap. */
int ct_engine_start(ct_engine *e);

/* Re-announce to the next tracker, merge new peers. */
int ct_engine_reannounce(ct_engine *e);

/* Run the event loop until download finishes or interrupted. */
int ct_engine_run(ct_engine *e);

/* Handlers invoked by the peer wire protocol. */
void ct_engine_on_handshake(void *eng, ct_peer *peer);
void ct_engine_on_choke(void *eng, ct_peer *peer, int choking);
void ct_engine_on_interest(void *eng, ct_peer *peer, int interested);
void ct_engine_on_bitfield(void *eng, ct_peer *peer);
void ct_engine_on_have(void *eng, ct_peer *peer, uint32_t index);
void ct_engine_on_request(void *eng, ct_peer *peer, uint32_t index,
                          uint32_t begin, uint32_t length);
void ct_engine_on_piece(void *eng, ct_peer *peer, uint32_t index,
                        uint32_t begin, const uint8_t *data, size_t len);

#endif
