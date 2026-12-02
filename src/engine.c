/* Download engine — piece state, disk I/O, peer scheduling, event loop. */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "engine.h"
#include "peer.h"
#include "sha1.h"

#define ACTIVE_CAP 4
#define MAX_ATTEMPTS 8
#define STALL_RESET_MS 30000
#define PEER_IDLE_MS 120000

static ct_engine *g_eng;

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

static void on_sigint(int sig) {
    (void)sig;
    if (g_eng)
        g_eng->running = 0;
}

/* ------------------------------------------------------------------ */
/* piece geometry                                                      */

static size_t piece_len(const ct_engine *e, int i) {
    if (i == (int)e->tor.piece_count - 1) {
        size_t l = e->tor.total_length - (size_t)i * e->tor.piece_length;
        return l ? l : e->tor.piece_length;
    }
    return e->tor.piece_length;
}

static int blocks_of(const ct_engine *e, int i) {
    return (int)((piece_len(e, i) + CT_BLOCK - 1) / CT_BLOCK);
}

static size_t block_len(const ct_engine *e, int i, int b) {
    size_t base = (size_t)b * CT_BLOCK;
    size_t l = piece_len(e, i) - base;
    return l > CT_BLOCK ? CT_BLOCK : l;
}

/* Received-block bitmasks: block_words uint64 words per piece. */
static size_t blk_word_idx(const ct_engine *e, int piece, int block) {
    return (size_t)piece * e->block_words + (size_t)(block / 64);
}

static int block_get(const ct_engine *e, int piece, int block) {
    size_t w = blk_word_idx(e, piece, block);
    return (int)((e->piece_blocks[w] >> (block % 64)) & 1);
}

static void block_set(ct_engine *e, int piece, int block) {
    size_t w = blk_word_idx(e, piece, block);
    e->piece_blocks[w] |= 1ULL << (block % 64);
}

static void block_clear_all(ct_engine *e, int piece) {
    for (size_t w = 0; w < e->block_words; w++)
        e->piece_blocks[(size_t)piece * e->block_words + w] = 0;
}

static int piece_all_received(const ct_engine *e, int piece) {
    int bl = blocks_of(e, piece);
    for (int b = 0; b < bl; b++)
        if (!block_get(e, piece, b))
            return 0;
    return 1;
}

/* ------------------------------------------------------------------ */
/* active piece buffers                                                */

static int active_index(ct_engine *e, int idx) {
    for (int i = 0; i < ACTIVE_CAP; i++)
        if (e->active[i].index == idx)
            return i;
    return -1;
}

static int active_start(ct_engine *e, int idx) {
    int slot = -1;
    for (int i = 0; i < ACTIVE_CAP; i++)
        if (e->active[i].index < 0) {
            slot = i;
            break;
        }
    if (slot < 0)
        return -1;
    size_t pl = piece_len(e, idx);
    size_t nblocks = (size_t)blocks_of(e, idx);
    uint8_t *buf = malloc(pl);
    uint64_t *req = calloc(e->block_words, sizeof(uint64_t));
    uint32_t *owner = calloc(nblocks, sizeof(uint32_t));
    if (!buf || !req || !owner) {
        free(buf);
        free(req);
        free(owner);
        return -1;
    }
    memset(buf, 0, pl);
    e->active[slot].buf = buf;
    e->active[slot].buf_len = pl;
    e->active[slot].req = req;
    e->active[slot].req_owner = owner;
    e->active[slot].index = idx;
    return 0;
}

static void active_release(ct_engine *e, int idx) {
    int slot = active_index(e, idx);
    if (slot < 0)
        return;
    free(e->active[slot].buf);
    free(e->active[slot].req);
    free(e->active[slot].req_owner);
    e->active[slot].buf = NULL;
    e->active[slot].req = NULL;
    e->active[slot].req_owner = NULL;
    e->active[slot].buf_len = 0;
    e->active[slot].index = -1;
    if (idx >= 0 && (size_t)idx < e->tor.piece_count)
        e->piece_inflight[idx] = 0;
}

static int req_get(const ct_engine *e, int slot, int block) {
    size_t w = (size_t)(block / 64);
    return (int)((e->active[slot].req[w] >> (block % 64)) & 1);
}

static void req_set(ct_engine *e, int slot, int block, uint32_t owner) {
    size_t w = (size_t)(block / 64);
    e->active[slot].req[w] |= 1ULL << (block % 64);
    e->active[slot].req_owner[block] = owner;
}

static void req_clear(ct_engine *e, int slot, int block) {
    size_t w = (size_t)(block / 64);
    e->active[slot].req[w] &= ~(1ULL << (block % 64));
    e->active[slot].req_owner[block] = 0;
}

static void unrequest_block(ct_engine *e, int piece, int block) {
    int slot = active_index(e, piece);
    if (slot < 0 || !req_get(e, slot, block))
        return;
    req_clear(e, slot, block);
    if (e->piece_inflight[piece] > 0)
        e->piece_inflight[piece]--;
}

static void drop_peer_requests(ct_engine *e, ct_peer *p) {
    for (int a = 0; a < ACTIVE_CAP; a++) {
        int idx = e->active[a].index;
        if (idx < 0)
            continue;
        int nblocks = blocks_of(e, idx);
        for (int b = 0; b < nblocks; b++) {
            if (!req_get(e, a, b) || e->active[a].req_owner[b] != p->id)
                continue;
            req_clear(e, a, b);
            if (e->piece_inflight[idx] > 0)
                e->piece_inflight[idx]--;
        }
    }
    p->blocks_in_flight = 0;
}

/* ------------------------------------------------------------------ */
/* filesystem layout                                                   */

static int mkdirs(const char *path) {
    char *tmp = strdup(path);
    if (!tmp)
        return -1;
    int rc = 0;
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) < 0 && errno != EEXIST)
                rc = -1;
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) < 0 && errno != EEXIST)
        rc = -1;
    free(tmp);
    return rc;
}

static int disk_setup(ct_engine *e) {
    size_t base = strlen(e->out_dir) + 1 + strlen(e->tor.name) + 1;
    e->root_dir = malloc(base);
    if (!e->root_dir)
        return -1;
    snprintf(e->root_dir, base, "%s/%s", e->out_dir, e->tor.name);

    if (e->tor.files) {
        if (mkdirs(e->root_dir) < 0)
            return -1;
        e->file_count = e->tor.file_count;
    } else {
        e->file_count = 1;
    }
    e->files = calloc(e->file_count, sizeof(FILE *));
    e->file_start = calloc(e->file_count, sizeof(size_t));
    if (!e->files || !e->file_start)
        return -1;

    size_t cum = 0;
    for (size_t i = 0; i < e->file_count; i++) {
        e->file_start[i] = cum;
        char path[4096];
        if (e->tor.files) {
            size_t n = 0;
            int k = snprintf(path, sizeof(path), "%s", e->root_dir);
            if (k < 0 || (size_t)k >= sizeof(path))
                return -1;
            n = (size_t)k;
            for (size_t j = 0; j < e->tor.files[i].path_len; j++) {
                int k2 = snprintf(path + n, sizeof(path) - n, "/%s",
                                  e->tor.files[i].path[j]);
                if (k2 < 0 || (size_t)k2 >= sizeof(path) - n)
                    return -1;
                n += (size_t)k2;
            }
            path[n] = '\0';
        } else {
            snprintf(path, sizeof(path), "%s", e->root_dir);
        }
        char *slash = strrchr(path, '/');
        if (slash && slash != path) {
            *slash = '\0';
            if (mkdirs(path) < 0)
                return -1;
            *slash = '/';
        }
        e->files[i] = fopen(path, "w+b");
        if (!e->files[i]) {
            fprintf(stderr, "ctorrent: cannot create %s: %s\n", path,
                    strerror(errno));
            return -1;
        }
        size_t flen = e->tor.files ? e->tor.files[i].length
                                   : e->tor.total_length;
        if (ftruncate(fileno(e->files[i]), (off_t)flen) < 0) {
            fprintf(stderr, "ctorrent: cannot size %s: %s\n", path,
                    strerror(errno));
            return -1;
        }
        cum += flen;
    }
    return 0;
}

static void offset_to_file(const ct_engine *e, size_t off, size_t *file_idx,
                           size_t *off_in) {
    size_t lo = 0, hi = e->file_count;
    while (lo + 1 < hi) {
        size_t mid = (lo + hi) / 2;
        if (e->file_start[mid] <= off)
            lo = mid;
        else
            hi = mid;
    }
    *file_idx = lo;
    *off_in = off - e->file_start[lo];
}

static int disk_write_range(ct_engine *e, size_t abs_off, const uint8_t *data,
                            size_t len) {
    while (len > 0) {
        size_t fi, fo;
        offset_to_file(e, abs_off, &fi, &fo);
        size_t avail = e->tor.files
                           ? (e->file_start[fi] + e->tor.files[fi].length -
                              abs_off)
                           : (e->tor.total_length - abs_off);
        if (avail > len)
            avail = len;
        if (fseeko(e->files[fi], (off_t)fo, SEEK_SET) != 0)
            return -1;
        if (fwrite(data, 1, avail, e->files[fi]) != avail)
            return -1;
        if (fflush(e->files[fi]) != 0)
            return -1;
        data += avail;
        abs_off += avail;
        len -= avail;
    }
    return 0;
}

static int disk_read_range(ct_engine *e, size_t abs_off, uint8_t *data,
                           size_t len) {
    while (len > 0) {
        size_t fi, fo;
        offset_to_file(e, abs_off, &fi, &fo);
        size_t avail = e->tor.files
                           ? (e->file_start[fi] + e->tor.files[fi].length -
                              abs_off)
                           : (e->tor.total_length - abs_off);
        if (avail > len)
            avail = len;
        if (fseeko(e->files[fi], (off_t)fo, SEEK_SET) != 0)
            return -1;
        if (fread(data, 1, avail, e->files[fi]) != avail)
            return -1;
        data += avail;
        abs_off += avail;
        len -= avail;
    }
    return 0;
}

static int flush_files(ct_engine *e) {
    for (size_t i = 0; i < e->file_count; i++)
        if (e->files[i] && fflush(e->files[i]) != 0)
            return -1;
    return 0;
}

/* ------------------------------------------------------------------ */
/* peer management                                                     */

static int peer_rarity(ct_engine *e, int idx) {
    int r = 0;
    for (size_t i = 0; i < e->peer_count; i++) {
        ct_peer *p = &e->peers[i];
        if (!p->dead && p->handshake_done && ct_peer_has_piece(p, idx))
            r++;
    }
    return r;
}

static void engine_peer_add(ct_engine *e, int fd, int outgoing) {
    if (e->peer_count >= (size_t)e->max_peers) {
        close(fd);
        return;
    }
    ct_peer *p = &e->peers[e->peer_count++];
    ct_peer_init(p, fd, e->tor.info_hash, (int)e->tor.piece_count);
    p->engine = e;
    p->id = ++e->next_peer_id;
    if (p->id == 0)
        p->id = ++e->next_peer_id;
    p->connecting = outgoing;
    p->last_recv_ms = e->now_ms;
    p->last_request_ms = e->now_ms;
    if (!outgoing)
        ct_peer_send_handshake(p, e->peer_id);
}

static void engine_add_peer_addrs(ct_engine *e, const ct_peer_addr *addrs,
                                  size_t n) {
    char host[64];
    for (size_t i = 0; i < n; i++) {
        if (e->peer_count >= (size_t)e->max_peers)
            break;
        if (!inet_ntop(AF_INET, &addrs[i].ip, host, sizeof(host)))
            continue;
        int port = ntohs(addrs[i].port);
        if (port == 0)
            continue;
        int fd = ct_connect_nonblock(host, port);
        if (fd < 0)
            continue;
        engine_peer_add(e, fd, 1);
    }
}

static void compact_peers(ct_engine *e) {
    size_t w = 0;
    for (size_t i = 0; i < e->peer_count; i++) {
        if (e->peers[i].dead) {
            drop_peer_requests(e, &e->peers[i]);
            ct_peer_close(&e->peers[i]);
            continue;
        }
        if (w != i)
            e->peers[w] = e->peers[i];
        w++;
    }
    e->peer_count = w;
}

/* ------------------------------------------------------------------ */
/* piece selection                                                     */

static int pick_block(ct_engine *e, ct_peer *peer, uint32_t *o_index,
                      uint32_t *o_begin, uint32_t *o_len) {
    /* Contribute to an already-active piece. */
    for (int a = 0; a < ACTIVE_CAP; a++) {
        int idx = e->active[a].index;
        if (idx < 0)
            continue;
        if (e->piece_done[idx])
            continue;
        if (e->piece_attempts[idx] >= MAX_ATTEMPTS)
            continue;
        if (!ct_peer_has_piece(peer, idx))
            continue;
        int bl = blocks_of(e, idx);
        if (piece_all_received(e, idx))
            continue;
        for (int b = 0; b < bl; b++) {
            if (!block_get(e, idx, b) && !req_get(e, a, b)) {
                *o_index = (uint32_t)idx;
                *o_begin = (uint32_t)(b * CT_BLOCK);
                *o_len = (uint32_t)block_len(e, idx, b);
                req_set(e, a, b, peer->id);
                e->piece_inflight[idx]++;
                return 1;
            }
        }
    }

    /* Start a new active piece, rarest-first. */
    int free_slot = -1;
    for (int i = 0; i < ACTIVE_CAP; i++)
        if (e->active[i].index < 0) {
            free_slot = i;
            break;
        }
    if (free_slot < 0)
        return 0;

    int best = -1, best_rarity = INT_MAX;
    for (int i = 0; i < (int)e->tor.piece_count; i++) {
        if (e->piece_done[i])
            continue;
        if (e->piece_attempts[i] >= MAX_ATTEMPTS)
            continue;
        if (active_index(e, i) >= 0)
            continue;
        if (!ct_peer_has_piece(peer, i))
            continue;
        int r = peer_rarity(e, i);
        if (r < best_rarity) {
            best_rarity = r;
            best = i;
        }
    }
    if (best < 0)
        return 0;
    if (active_start(e, best) < 0)
        return 0;
    int slot = active_index(e, best);
    if (slot < 0)
        return 0;
    *o_index = (uint32_t)best;
    *o_begin = 0;
    *o_len = (uint32_t)block_len(e, best, 0);
    req_set(e, slot, 0, peer->id);
    e->piece_inflight[best]++;
    return 1;
}

static void schedule_requests(ct_engine *e) {
    if (e->complete)
        return;
    for (size_t i = 0; i < e->peer_count; i++) {
        ct_peer *p = &e->peers[i];
        if (p->dead || p->connecting || !p->handshake_done)
            continue;
        if (p->peer_choking || !p->am_interested)
            continue;
        while (p->blocks_in_flight < e->max_blocks_in_flight) {
            uint32_t idx, begin, len;
            if (!pick_block(e, p, &idx, &begin, &len))
                break;
            if (ct_peer_send_request(p, idx, begin, len) < 0) {
                unrequest_block(e, (int)idx, (int)(begin / CT_BLOCK));
                p->dead = 1;
                break;
            }
            p->blocks_in_flight++;
            p->last_request_ms = e->now_ms;
        }
    }
}

/* ------------------------------------------------------------------ */
/* wire handlers                                                       */

void ct_engine_on_handshake(void *eng, ct_peer *peer) {
    ct_engine *e = eng;
    if (e->downloaded_bytes > 0) {
        size_t blen = (size_t)((e->tor.piece_count + 7) / 8);
        uint8_t *bf = calloc(blen, 1);
        if (bf) {
            for (size_t i = 0; i < e->tor.piece_count; i++)
                if (e->piece_done[i])
                    bf[i / 8] |= (uint8_t)(1u << (7 - i % 8));
            ct_peer_send_bitfield(peer, bf, blen);
            free(bf);
        }
    }
    if (!e->complete)
        ct_peer_send_interested(peer);
}

void ct_engine_on_choke(void *eng, ct_peer *peer, int choking) {
    ct_engine *e = eng;
    (void)choking;
    if (choking)
        drop_peer_requests(e, peer);
}

void ct_engine_on_interest(void *eng, ct_peer *peer, int interested) {
    ct_engine *e = eng;
    if (interested && peer->am_choking) {
        peer->am_choking = 0;
        ct_peer_send_msg(peer, CT_MSG_UNCHOKE, NULL, 0);
    }
    (void)e;
}

void ct_engine_on_bitfield(void *eng, ct_peer *peer) {
    (void)eng;
    (void)peer;
}

void ct_engine_on_have(void *eng, ct_peer *peer, uint32_t index) {
    (void)eng;
    (void)peer;
    (void)index;
}

void ct_engine_on_request(void *eng, ct_peer *peer, uint32_t index,
                          uint32_t begin, uint32_t length) {
    ct_engine *e = eng;
    if (!peer->peer_interested)
        return;
    if (index >= e->tor.piece_count)
        return;
    if (!e->piece_done[index])
        return;
    if (length == 0 || length > CT_BLOCK || begin % CT_BLOCK != 0)
        return;
    if ((uint64_t)begin + length > piece_len(e, index))
        return;
    uint8_t *block = malloc(length);
    if (!block)
        return;
    if (disk_read_range(e, (size_t)index * e->tor.piece_length + begin, block,
                        length) < 0) {
        free(block);
        return;
    }
    if (ct_peer_send_msg(peer, CT_MSG_PIECE, block, length) < 0) {
        peer->dead = 1;
        free(block);
        return;
    }
    peer->uploaded += length;
    e->uploaded += length;
    free(block);
}

void ct_engine_on_piece(void *eng, ct_peer *peer, uint32_t index,
                        uint32_t begin, const uint8_t *data, size_t len) {
    ct_engine *e = eng;
    if (index >= e->tor.piece_count)
        return;
    if (peer->blocks_in_flight > 0)
        peer->blocks_in_flight--;
    if (e->piece_done[index])
        return;
    if (begin % CT_BLOCK != 0 || len == 0 || len > CT_BLOCK)
        return;
    if ((uint64_t)begin + len > piece_len(e, index))
        return;
    int block = (int)(begin / CT_BLOCK);
    if (block >= blocks_of(e, index))
        return;
    if (len != block_len(e, index, block))
        return;
    int a = active_index(e, (int)index);
    if (a < 0)
        return;
    if (!req_get(e, a, block) || e->active[a].req_owner[block] != peer->id)
        return;
    memcpy(e->active[a].buf + begin, data, len);
    block_set(e, (int)index, block);
    req_clear(e, a, block);
    if (e->piece_inflight[index] > 0)
        e->piece_inflight[index]--;
    e->downloaded_wire += len;
    e->last_recv = e->now_ms;
    peer->last_request_ms = e->now_ms;

    if (piece_all_received(e, (int)index)) {
        size_t pl = piece_len(e, index);
        uint8_t digest[20];
        ct_sha1(e->active[a].buf, pl, digest);
        if (memcmp(digest, e->tor.pieces + (size_t)index * 20, 20) == 0) {
            if (disk_write_range(e, (size_t)index * e->tor.piece_length,
                                 e->active[a].buf, pl) < 0) {
                fprintf(stderr, "\nctorrent: disk write failed\n");
                e->failed = 1;
                e->running = 0;
                return;
            }
            e->piece_done[index] = 1;
            e->downloaded_bytes += pl;
            active_release(e, (int)index);
            for (size_t i = 0; i < e->peer_count; i++) {
                ct_peer *q = &e->peers[i];
                if (!q->dead && q->handshake_done)
                    ct_peer_send_have(q, index);
            }
        } else {
            e->piece_attempts[index]++;
            block_clear_all(e, (int)index);
            active_release(e, (int)index);
            fprintf(stderr, "\nctorrent: piece %u failed SHA-1 (attempt %u/%d)\n",
                    index, e->piece_attempts[index], MAX_ATTEMPTS);
        }
    }
}

/* ------------------------------------------------------------------ */
/* tracker                                                             */

static int do_announce(ct_engine *e, const char *event,
                       ct_announce_result *res) {
    if (e->tor.announce_count == 0)
        return -1;
    if (e->next_tracker >= e->tor.announce_count)
        e->next_tracker = 0;
    size_t idx = e->next_tracker;
    e->next_tracker = (idx + 1) % e->tor.announce_count;
    uint64_t left = 0;
    if (e->downloaded_bytes < e->tor.total_length)
        left = (uint64_t)(e->tor.total_length - e->downloaded_bytes);
    return ct_tracker_announce(e->tor.announce[idx], e->tor.info_hash,
                               e->peer_id, e->listen_port, e->uploaded,
                               e->downloaded_wire, left, event, 8000, res);
}

/* Merge a tracker response into the engine. Returns -1 if the tracker
 * itself reported a failure or sent something unusable. */
static int apply_announce(ct_engine *e, ct_announce_result *res) {
    if (res->failure) {
        fprintf(stderr, "ctorrent: tracker error: %s\n", res->failure);
        return -1;
    }
    int iv = res->interval;
    if (iv < 60)
        iv = 60;
    if (iv > 7200)
        iv = 7200;
    e->announce_interval = iv;
    engine_add_peer_addrs(e, res->peers, res->peer_count);
    return 0;
}

int ct_engine_start(ct_engine *e) {
    e->now_ms = now_ms();
    int ok = 0;
    for (size_t i = 0; i < e->tor.announce_count; i++) {
        ct_announce_result res;
        if (do_announce(e, "started", &res) != 0) {
            fprintf(stderr, "ctorrent: tracker announce failed\n");
            continue;
        }
        ok = apply_announce(e, &res) == 0;
        ct_tracker_result_free(&res);
        if (ok)
            break;
    }
    if (ok) {
        e->announced_started = 1;
    } else {
        fprintf(stderr, "ctorrent: no tracker accepted the announce\n");
        e->announce_interval = 60;
    }
    e->next_announce = e->now_ms + (long)e->announce_interval * 1000;
    return ok ? 0 : -1;
}

int ct_engine_reannounce(ct_engine *e) {
    ct_announce_result res;
    e->now_ms = now_ms();
    if (do_announce(e, "", &res) != 0) {
        fprintf(stderr, "ctorrent: tracker announce failed\n");
        e->next_announce = e->now_ms + 60000;
        return -1;
    }
    int rc = apply_announce(e, &res);
    ct_tracker_result_free(&res);
    if (rc < 0) {
        e->next_announce = e->now_ms + 60000;
        return -1;
    }
    e->next_announce = e->now_ms + (long)e->announce_interval * 1000;
    return 0;
}

/* ------------------------------------------------------------------ */
/* status / loop                                                       */

static void print_status(ct_engine *e) {
    size_t done = 0;
    for (size_t i = 0; i < e->tor.piece_count; i++)
        if (e->piece_done[i])
            done++;
    double pct = 100.0 * (double)e->downloaded_bytes /
                 (double)e->tor.total_length;
    size_t peers = 0;
    for (size_t i = 0; i < e->peer_count; i++)
        if (!e->peers[i].dead && e->peers[i].handshake_done)
            peers++;
    long dt = e->now_ms - e->prev_time;
    double kbps = 0;
    if (dt > 0)
        kbps = (double)(e->downloaded_bytes - e->prev_downloaded) /
               ((double)dt / 1000.0) / 1024.0;
    fprintf(stderr,
            "\r[%5.1f%%] %zu/%zu pieces | %zu peers | "
            "%llu KiB received | %llu KiB uploaded | %.0f KiB/s   ",
            pct, done, e->tor.piece_count, peers,
            (unsigned long long)(e->downloaded_bytes / 1024),
            (unsigned long long)(e->uploaded / 1024), kbps);
    fflush(stderr);
    e->prev_time = e->now_ms;
    e->prev_downloaded = e->downloaded_bytes;
}

static int listen_setup(ct_engine *e) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    sa.sin_port = htons((uint16_t)e->listen_port);
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        /* Requested port is taken; fall back to any free port. */
        sa.sin_port = 0;
        if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
            close(fd);
            return -1;
        }
    }
    if (listen(fd, 32) < 0) {
        close(fd);
        return -1;
    }
    socklen_t slen = sizeof(sa);
    if (getsockname(fd, (struct sockaddr *)&sa, &slen) == 0)
        e->listen_port = ntohs(sa.sin_port);
    else
        e->listen_port = 0;
    int fl = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    e->listen_fd = fd;
    return 0;
}

static void accept_peers(ct_engine *e) {
    for (;;) {
        int cfd = accept(e->listen_fd, NULL, NULL);
        if (cfd < 0)
            break;
        int fl = fcntl(cfd, F_GETFL, 0);
        fcntl(cfd, F_SETFL, fl | O_NONBLOCK);
        engine_peer_add(e, cfd, 0);
    }
}

int ct_engine_run(ct_engine *e) {
    e->now_ms = now_ms();
    e->running = 1;
    e->next_keepalive = e->now_ms + 120000;
    e->next_progress = e->now_ms + 2000;
    e->next_announce = e->now_ms + (long)e->announce_interval * 1000;
    e->last_recv = e->now_ms;
    e->prev_time = e->now_ms;
    e->prev_downloaded = 0;
    g_eng = e;

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sigint;
    sigaction(SIGINT, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    long last_stall_check = e->now_ms;

    while (e->running) {
        e->now_ms = now_ms();
        compact_peers(e);

        struct pollfd *pfds =
            calloc(1 + e->max_peers, sizeof(struct pollfd));
        if (!pfds)
            break;
        int nfds = 1;
        pfds[0].fd = e->listen_fd;
        pfds[0].events = POLLIN;
        for (size_t i = 0; i < e->peer_count; i++) {
            ct_peer *p = &e->peers[i];
            if (p->dead)
                continue;
            pfds[nfds].fd = p->fd;
            pfds[nfds].events = POLLIN;
            if (p->connecting || p->out.len > 0)
                pfds[nfds].events |= POLLOUT;
            nfds++;
        }

        long timeout = 1000;
        if (e->next_keepalive - e->now_ms < timeout)
            timeout = e->next_keepalive - e->now_ms;
        if (e->next_announce - e->now_ms < timeout)
            timeout = e->next_announce - e->now_ms;
        if (e->next_progress - e->now_ms < timeout)
            timeout = e->next_progress - e->now_ms;
        if (timeout < 0)
            timeout = 0;

        poll(pfds, (nfds_t)nfds, (int)timeout);
        e->now_ms = now_ms();

        if (pfds[0].revents & (POLLIN | POLLERR))
            accept_peers(e);

        for (size_t i = 0; i < e->peer_count; i++) {
            ct_peer *p = &e->peers[i];
            short revents = pfds[1 + i].revents;
            if (p->dead || revents == 0)
                continue;
            if (p->connecting && (revents & (POLLOUT | POLLERR | POLLHUP))) {
                int err = 0;
                socklen_t elen = sizeof(err);
                if (getsockopt(p->fd, SOL_SOCKET, SO_ERROR, &err, &elen) < 0 ||
                    err != 0) {
                    p->dead = 1;
                    continue;
                }
                p->connecting = 0;
                if (ct_peer_send_handshake(p, e->peer_id) < 0) {
                    p->dead = 1;
                    continue;
                }
            }
            if (p->dead)
                continue;
            if (revents & (POLLIN | POLLERR | POLLHUP)) {
                ssize_t n = ct_peer_recv(p);
                if (n > 0)
                    p->last_recv_ms = e->now_ms;
                if (n <= 0) {
                    p->dead = 1;
                    continue;
                }
                if (ct_peer_process(p) < 0) {
                    p->dead = 1;
                    continue;
                }
            }
            if (!p->dead && (revents & POLLOUT)) {
                if (ct_peer_flush(p) < 0)
                    p->dead = 1;
            }
        }

        /* stall watchdog: drop requests from peers that stopped sending */
        if (e->now_ms - last_stall_check >= STALL_RESET_MS) {
            last_stall_check = e->now_ms;
            for (size_t i = 0; i < e->peer_count; i++) {
                ct_peer *p = &e->peers[i];
                if (p->dead || p->connecting)
                    continue;
                if (e->now_ms - p->last_recv_ms > PEER_IDLE_MS)
                    p->dead = 1;
                else if (p->blocks_in_flight > 0 &&
                         e->now_ms - p->last_request_ms > STALL_RESET_MS)
                    drop_peer_requests(e, p);
            }
        }

        if (e->now_ms >= e->next_keepalive) {
            for (size_t i = 0; i < e->peer_count; i++)
                if (!e->peers[i].dead)
                    ct_peer_send_keepalive(&e->peers[i]);
            e->next_keepalive = e->now_ms + 120000;
        }
        if (e->now_ms >= e->next_progress) {
            print_status(e);
            e->next_progress = e->now_ms + 2000;
        }
        if (e->now_ms >= e->next_announce)
            ct_engine_reannounce(e);

        schedule_requests(e);
        free(pfds);

        if (!e->complete && e->downloaded_bytes >= e->tor.total_length) {
            if (flush_files(e) < 0) {
                fprintf(stderr, "\nctorrent: could not flush output files\n");
                e->failed = 1;
                e->running = 0;
                continue;
            }
            e->complete = 1;
            fprintf(stderr,
                    "\nctorrent: download complete — %zu bytes (%zu pieces)\n",
                    e->tor.total_length, e->tor.piece_count);
            ct_announce_result res;
            if (do_announce(e, "completed", &res) == 0)
                ct_tracker_result_free(&res);
            if (!e->seed_after_complete)
                e->running = 0;
            else
                fprintf(stderr,
                        "ctorrent: seeding to %zu peer(s); Ctrl+C to stop\n",
                        e->peer_count);
        }
    }

    fprintf(stderr, "\n");
    if (e->failed || !e->complete)
        return -1;
    return 0;
}

/* ------------------------------------------------------------------ */
/* lifecycle                                                           */

int ct_engine_init(ct_engine *e, const ct_torrent *t, const char *peer_id,
                   int port, const char *out_dir, int max_peers,
                   int seed_after_complete) {
    memset(e, 0, sizeof(*e));
    e->tor = *t; /* shallow copy; caller owns the pointers */
    memcpy(e->peer_id, peer_id, 20);
    e->listen_port = port;
    e->out_dir = strdup(out_dir);
    e->max_peers = max_peers < 4 ? 4 : max_peers;
    e->seed_after_complete = seed_after_complete;
    e->max_blocks_in_flight = 16;
    e->announce_interval = 1800;
    e->listen_fd = -1;
    for (int i = 0; i < ACTIVE_CAP; i++)
        e->active[i].index = -1;

    if (!e->out_dir)
        return -1;

    e->piece_done = calloc(t->piece_count, 1);
    size_t max_blocks =
        (t->piece_length + CT_BLOCK - 1) / CT_BLOCK;
    e->block_words = (max_blocks + 63) / 64;
    e->piece_blocks = calloc((size_t)t->piece_count * e->block_words,
                             sizeof(uint64_t));
    e->piece_inflight = calloc(t->piece_count, sizeof(uint32_t));
    e->piece_attempts = calloc(t->piece_count, 1);
    if (!e->piece_done || !e->piece_blocks || !e->piece_inflight ||
        !e->piece_attempts)
        return -1;

    e->peers = calloc((size_t)e->max_peers, sizeof(ct_peer));
    if (!e->peers)
        return -1;
    for (int i = 0; i < e->max_peers; i++)
        e->peers[i].fd = -1;

    if (disk_setup(e) < 0)
        return -1;
    if (listen_setup(e) < 0) {
        e->listen_port = 0;
        fprintf(stderr, "ctorrent: warning: could not open a listen port\n");
    }
    return 0;
}

void ct_engine_destroy(ct_engine *e) {
    if (!e)
        return;
    if (g_eng == e)
        g_eng = NULL;

    if (e->announced_started && e->tor.announce_count > 0) {
        ct_announce_result res;
        for (size_t i = 0; i < e->tor.announce_count; i++) {
            if (do_announce(e, "stopped", &res) == 0) {
                ct_tracker_result_free(&res);
                break;
            }
        }
        e->announced_started = 0;
    }

    if (e->listen_fd >= 0)
        close(e->listen_fd);
    for (size_t i = 0; i < e->peer_count; i++)
        ct_peer_close(&e->peers[i]);
    free(e->peers);
    free(e->piece_done);
    free(e->piece_blocks);
    free(e->piece_inflight);
    free(e->piece_attempts);
    for (int i = 0; i < ACTIVE_CAP; i++) {
        free(e->active[i].buf);
        free(e->active[i].req);
        free(e->active[i].req_owner);
    }
    if (e->files) {
        for (size_t i = 0; i < e->file_count; i++)
            if (e->files[i] && fclose(e->files[i]) != 0)
                fprintf(stderr, "ctorrent: error closing output file\n");
    }
    free(e->files);
    free(e->file_start);
    free(e->root_dir);
    free(e->out_dir);
}
