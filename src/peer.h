#ifndef CTORRENT_PEER_H
#define CTORRENT_PEER_H

#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

#include "net.h"

#define CT_BLOCK 16384

/* BitTorrent wire protocol message ids. */
#define CT_MSG_CHOKE 0
#define CT_MSG_UNCHOKE 1
#define CT_MSG_INTERESTED 2
#define CT_MSG_NOT_INTERESTED 3
#define CT_MSG_HAVE 4
#define CT_MSG_BITFIELD 5
#define CT_MSG_REQUEST 6
#define CT_MSG_PIECE 7
#define CT_MSG_CANCEL 8
#define CT_MSG_PORT 9

#define CT_HANDSHAKE_LEN 68
#define CT_PROTOCOL "BitTorrent protocol"
#define CT_PROTOCOL_LEN 19

/* Sanity limits for buffers fed by the network. */
#define CT_MAX_MSG (1024u * 1024u)
#define CT_MAX_IN  (2u * 1024u * 1024u)
#define CT_MAX_OUT (2u * 1024u * 1024u)

typedef struct ct_peer {
    int fd;
    uint32_t id;       /* stays stable while the peer array is compacted */
    int dead;          /* connection is closed, remove from engine */
    int connecting;    /* TCP connect() still in progress */
    int handshake_done;
    int sent_handshake;
    int peer_choking;  /* the peer is choking us */
    int am_interested; /* we are interested in their pieces */
    int peer_interested;
    int am_choking;
    int blocks_in_flight;

    int piece_count;
    uint8_t info_hash[20];
    char peer_id[20];

    uint8_t *bitfield;
    size_t bitfield_len;

    uint64_t uploaded;
    uint64_t downloaded;

    long last_recv_ms; /* monotonic ms of last socket activity */
    long last_request_ms; /* monotonic ms of last block request or reply */

    ct_buf in;
    ct_buf out;
    void *engine;
} ct_peer;

void ct_peer_init(ct_peer *p, int fd, const uint8_t info_hash[20],
                  int piece_count);
void ct_peer_close(ct_peer *p);

int ct_peer_send_handshake(ct_peer *p, const char peer_id[20]);

/* Append a framed wire message to the peer's outgoing buffer. */
int ct_peer_send_msg(ct_peer *p, uint8_t id, const void *payload,
                     uint32_t payload_len);

int ct_peer_send_keepalive(ct_peer *p);

int ct_peer_send_bitfield(ct_peer *p, const uint8_t *bitfield, size_t len);
int ct_peer_send_interested(ct_peer *p);
int ct_peer_send_request(ct_peer *p, uint32_t index, uint32_t begin,
                         uint32_t length);
int ct_peer_send_have(ct_peer *p, uint32_t index);

/* Process any complete messages sitting in the read buffer.
 * Returns 0 normally, -1 if the peer should be dropped. */
int ct_peer_process(ct_peer *p);

/* Flush pending outbound bytes; returns 0 normally, -1 on write error. */
int ct_peer_flush(ct_peer *p);

/* Read into the in-buffer from the socket; returns bytes read, 0 on EOF. */
ssize_t ct_peer_recv(ct_peer *p);

int ct_peer_has_piece(const ct_peer *p, int index);

#endif
