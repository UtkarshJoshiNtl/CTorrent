#ifndef CTORRENT_NET_H
#define CTORRENT_NET_H

#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

/* Growable byte buffer used for socket reads and writes. */
typedef struct ct_buf {
    uint8_t *data;
    size_t len;      /* bytes stored starting at read_off */
    size_t read_off; /* logical start of valid data */
    size_t cap;
} ct_buf;

int ct_buf_init(ct_buf *b, size_t cap);
void ct_buf_free(ct_buf *b);
int ct_buf_append(ct_buf *b, const void *data, size_t len);
/* Pointer to the next unread byte; compacts the buffer if necessary. */
uint8_t *ct_buf_head(ct_buf *b);
/* Discard `n` bytes from the front of the buffer. */
void ct_buf_consume(ct_buf *b, size_t n);
/* Bytes available to read. */
size_t ct_buf_available(const ct_buf *b);

/* Split "http://host[:port]/path" — returns 0 on success. */
int ct_url_parse(const char *url, char *host, size_t hostsz, int *port,
                 char *path, size_t pathsz);

/* Non-blocking TCP connect. On success returns the fd (may be mid-handshake),
 * on error returns -1. */
int ct_connect_nonblock(const char *host, int port);

/* Blocking HTTP GET of `url` (built by caller with query string).
 * Returns 0 on success (2xx) with body in *out / *out_len, -1 otherwise. */
int ct_http_get(const char *host, int port, const char *path_and_query,
                int timeout_ms, uint8_t **out, size_t *out_len);

#endif
