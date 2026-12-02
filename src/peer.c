/* Peer wire protocol — framing, handshake, and message dispatch. */

#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "engine.h"
#include "peer.h"

static uint32_t rd_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void wr_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

void ct_peer_init(ct_peer *p, int fd, const uint8_t info_hash[20],
                  int piece_count) {
    memset(p, 0, sizeof(*p));
    p->fd = fd;
    p->piece_count = piece_count;
    memcpy(p->info_hash, info_hash, 20);
    p->peer_choking = 1;
    p->am_choking = 1;
    p->bitfield_len = (size_t)((piece_count + 7) / 8);
    p->bitfield = calloc(p->bitfield_len, 1);
    ct_buf_init(&p->in, 16384);
    ct_buf_init(&p->out, 16384);
}

void ct_peer_close(ct_peer *p) {
    if (p->fd >= 0)
        close(p->fd);
    p->fd = -1;
    free(p->bitfield);
    p->bitfield = NULL;
    ct_buf_free(&p->in);
    ct_buf_free(&p->out);
}

int ct_peer_send_handshake(ct_peer *p, const char peer_id[20]) {
    uint8_t hs[CT_HANDSHAKE_LEN];
    memset(hs, 0, sizeof(hs));
    hs[0] = CT_PROTOCOL_LEN;
    memcpy(hs + 1, CT_PROTOCOL, CT_PROTOCOL_LEN);
    memcpy(hs + 28, p->info_hash, 20);
    memcpy(hs + 48, peer_id, 20);
    p->sent_handshake = 1;
    return ct_buf_append(&p->out, hs, sizeof(hs));
}

int ct_peer_send_msg(ct_peer *p, uint8_t id, const void *payload,
                     uint32_t payload_len) {
    if (payload_len > CT_MAX_MSG - 1)
        return -1;
    if (p->out.len + 5 + payload_len > CT_MAX_OUT)
        return -1;
    uint8_t hdr[5];
    wr_be32(hdr, 1 + payload_len);
    hdr[4] = id;
    if (ct_buf_append(&p->out, hdr, sizeof(hdr)) < 0)
        return -1;
    if (payload_len && ct_buf_append(&p->out, payload, payload_len) < 0)
        return -1;
    return 0;
}

int ct_peer_send_keepalive(ct_peer *p) {
    uint8_t z[4] = {0, 0, 0, 0};
    return ct_buf_append(&p->out, z, sizeof(z));
}

int ct_peer_send_bitfield(ct_peer *p, const uint8_t *bitfield, size_t len) {
    return ct_peer_send_msg(p, CT_MSG_BITFIELD, bitfield, (uint32_t)len);
}

int ct_peer_send_interested(ct_peer *p) {
    p->am_interested = 1;
    return ct_peer_send_msg(p, CT_MSG_INTERESTED, NULL, 0);
}

int ct_peer_send_request(ct_peer *p, uint32_t index, uint32_t begin,
                         uint32_t length) {
    uint8_t payload[12];
    wr_be32(payload, index);
    wr_be32(payload + 4, begin);
    wr_be32(payload + 8, length);
    return ct_peer_send_msg(p, CT_MSG_REQUEST, payload, sizeof(payload));
}

int ct_peer_send_have(ct_peer *p, uint32_t index) {
    uint8_t payload[4];
    wr_be32(payload, index);
    return ct_peer_send_msg(p, CT_MSG_HAVE, payload, sizeof(payload));
}

ssize_t ct_peer_recv(ct_peer *p) {
    uint8_t tmp[16384];
    ssize_t n = recv(p->fd, tmp, sizeof(tmp), 0);
    if (n > 0) {
        if ((size_t)n > CT_MAX_IN - p->in.len)
            return -1;
        if (ct_buf_append(&p->in, tmp, (size_t)n) < 0)
            return -1;
    }
    return n;
}

int ct_peer_flush(ct_peer *p) {
    while (p->out.len > 0) {
        uint8_t *head = ct_buf_head(&p->out);
        ssize_t n = send(p->fd, head, p->out.len, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
                return 0;
            return -1;
        }
        if (n == 0)
            return -1;
        ct_buf_consume(&p->out, (size_t)n);
    }
    return 0;
}

static int ct_peer_parse_handshake(ct_peer *p) {
    uint8_t *head = ct_buf_head(&p->in);
    if (head[0] != CT_PROTOCOL_LEN ||
        memcmp(head + 1, CT_PROTOCOL, CT_PROTOCOL_LEN) != 0)
        return -1;
    if (memcmp(head + 28, p->info_hash, 20) != 0)
        return -1;
    memcpy(p->peer_id, head + 48, 20);
    p->handshake_done = 1;
    ct_buf_consume(&p->in, CT_HANDSHAKE_LEN);
    ct_engine_on_handshake(p->engine, p);
    return 0;
}

static void ct_peer_set_piece(ct_peer *p, int index) {
    if (index >= 0 && index < p->piece_count)
        p->bitfield[index / 8] |= (uint8_t)(1u << (7 - index % 8));
}

int ct_peer_has_piece(const ct_peer *p, int index) {
    if (!p->bitfield || index < 0 || index >= p->piece_count)
        return 0;
    return (p->bitfield[index / 8] >> (7 - index % 8)) & 1;
}

int ct_peer_process(ct_peer *p) {
    for (;;) {
        if (!p->handshake_done) {
            if (ct_buf_available(&p->in) < CT_HANDSHAKE_LEN)
                return 0;
            if (ct_peer_parse_handshake(p) < 0)
                return -1;
            continue;
        }
        if (ct_buf_available(&p->in) < 4)
            return 0;
        uint8_t *head = ct_buf_head(&p->in);
        uint32_t mlen = rd_be32(head);
        if (mlen == 0) { /* keepalive */
            ct_buf_consume(&p->in, 4);
            continue;
        }
        if (mlen > CT_MAX_MSG)
            return -1;
        size_t need = 4 + (size_t)mlen;
        if (ct_buf_available(&p->in) < need)
            return 0;
        const uint8_t *msg = head + 4;
        uint8_t id = msg[0];
        const uint8_t *payload = msg + 1;
        uint32_t plen = mlen - 1;

        switch (id) {
        case CT_MSG_CHOKE:
            p->peer_choking = 1;
            ct_engine_on_choke(p->engine, p, 1);
            break;
        case CT_MSG_UNCHOKE:
            p->peer_choking = 0;
            ct_engine_on_choke(p->engine, p, 0);
            break;
        case CT_MSG_INTERESTED:
            p->peer_interested = 1;
            ct_engine_on_interest(p->engine, p, 1);
            break;
        case CT_MSG_NOT_INTERESTED:
            p->peer_interested = 0;
            ct_engine_on_interest(p->engine, p, 0);
            break;
        case CT_MSG_HAVE:
            if (plen >= 4) {
                uint32_t index = rd_be32(payload);
                ct_peer_set_piece(p, (int)index);
                ct_engine_on_have(p->engine, p, index);
            }
            break;
        case CT_MSG_BITFIELD:
            if (plen == p->bitfield_len) {
                memcpy(p->bitfield, payload, p->bitfield_len);
                ct_engine_on_bitfield(p->engine, p);
            }
            break;
        case CT_MSG_REQUEST:
            if (plen >= 12) {
                uint32_t index = rd_be32(payload);
                uint32_t begin = rd_be32(payload + 4);
                uint32_t length = rd_be32(payload + 8);
                ct_engine_on_request(p->engine, p, index, begin, length);
            }
            break;
            case CT_MSG_PIECE:
                if (plen >= 8) {
                    uint32_t index = rd_be32(payload);
                    uint32_t begin = rd_be32(payload + 4);
                    ct_engine_on_piece(p->engine, p, index, begin, payload + 8,
                                       plen - 8);
                }
                break;
        case CT_MSG_CANCEL:
        case CT_MSG_PORT:
        default:
            break;
        }
        ct_buf_consume(&p->in, need);
    }
}
