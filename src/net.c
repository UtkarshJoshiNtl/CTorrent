/* Networking and buffer helpers. Pure POSIX, no external dependencies. */

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>

#include "net.h"

int ct_buf_init(ct_buf *b, size_t cap) {
    b->data = malloc(cap ? cap : 4096);
    if (!b->data)
        return -1;
    b->len = 0;
    b->read_off = 0;
    b->cap = cap ? cap : 4096;
    return 0;
}

void ct_buf_free(ct_buf *b) {
    free(b->data);
    b->data = NULL;
    b->len = b->read_off = b->cap = 0;
}

uint8_t *ct_buf_head(ct_buf *b) {
    if (b->read_off > 0) {
        memmove(b->data, b->data + b->read_off, b->len);
        b->read_off = 0;
    }
    return b->data;
}

void ct_buf_consume(ct_buf *b, size_t n) {
    if (n > b->len)
        n = b->len;
    b->read_off += n;
    b->len -= n;
    if (b->len == 0)
        b->read_off = 0;
}

size_t ct_buf_available(const ct_buf *b) { return b->len; }

int ct_buf_append(ct_buf *b, const void *data, size_t len) {
    if (b->read_off > 0) {
        memmove(b->data, b->data + b->read_off, b->len);
        b->read_off = 0;
    }
    if (b->len + len > b->cap) {
        size_t ncap = b->cap;
        while (ncap < b->len + len)
            ncap *= 2;
        uint8_t *nn = realloc(b->data, ncap);
        if (!nn)
            return -1;
        b->data = nn;
        b->cap = ncap;
    }
    memcpy(b->data + b->len, data, len);
    b->len += len;
    return 0;
}

int ct_url_parse(const char *url, char *host, size_t hostsz, int *port,
                 char *path, size_t pathsz) {
    const char *p = url;
    if (strncmp(p, "http://", 7) != 0)
        return -1;
    p += 7;
    const char *hostend = strpbrk(p, ":/");
    if (!hostend)
        hostend = p + strlen(p);
    size_t hlen = (size_t)(hostend - p);
    if (hlen == 0 || hlen >= hostsz)
        return -1;
    memcpy(host, p, hlen);
    host[hlen] = '\0';
    *port = 80;
    const char *pathstart = hostend;
    if (*hostend == ':') {
        pathstart = strchr(hostend, '/');
        char portbuf[16];
        size_t plen = pathstart ? (size_t)(pathstart - hostend - 1)
                                : strlen(hostend + 1);
        if (plen >= sizeof(portbuf))
            return -1;
        memcpy(portbuf, hostend + 1, plen);
        portbuf[plen] = '\0';
        char *end = NULL;
        long v = strtol(portbuf, &end, 10);
        if (!end || *end || v <= 0 || v > 65535)
            return -1;
        *port = (int)v;
    }
    if (*pathstart != '/') {
        path[0] = '/';
        path[1] = '\0';
    } else {
        size_t plen = strlen(pathstart);
        if (plen >= pathsz)
            return -1;
        memcpy(path, pathstart, plen + 1);
    }
    return 0;
}

int ct_connect_nonblock(const char *host, int port) {
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    char portstr[16];
    snprintf(portstr, sizeof(portstr), "%d", port);
    struct addrinfo *res = NULL;
    if (getaddrinfo(host, portstr, &hints, &res) != 0)
        return -1;
    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0)
            continue;
        int fl = fcntl(fd, F_GETFL, 0);
        fcntl(fd, F_SETFL, fl | O_NONBLOCK);
        int rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (rc == 0) {
            break;
        } else if (errno == EINPROGRESS) {
            break;
        } else {
            close(fd);
            fd = -1;
        }
    }
    freeaddrinfo(res);
    return fd;
}

static int sock_set_timeout(int fd, int timeout_ms) {
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    return setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
}

int ct_http_get(const char *host, int port, const char *path_and_query,
                int timeout_ms, uint8_t **out, size_t *out_len) {
    int fd = -1;
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    char portstr[16];
    snprintf(portstr, sizeof(portstr), "%d", port);
    struct addrinfo *res = NULL;
    if (getaddrinfo(host, portstr, &hints, &res) != 0)
        return -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0)
            continue;
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0)
            break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0)
        return -1;

    sock_set_timeout(fd, timeout_ms);
    int fl = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);

    char req[2048];
    snprintf(req, sizeof(req),
             "GET %s HTTP/1.1\r\n"
             "Host: %s\r\n"
             "User-Agent: ctorrent/1.0\r\n"
             "Connection: close\r\n"
             "\r\n",
             path_and_query, host);

    size_t len = strlen(req);
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, req + sent, len - sent, 0);
        if (n <= 0)
            goto fail;
        sent += (size_t)n;
    }

    ct_buf resp;
    if (ct_buf_init(&resp, 8192) < 0)
        goto fail;
    uint8_t chunk[8192];
    for (;;) {
        ssize_t n = recv(fd, chunk, sizeof(chunk), 0);
        if (n == 0)
            break;
        if (n < 0) {
            if (errno == EINTR)
                continue;
            break; /* timeout or error: use what we have */
        }
        if (ct_buf_append(&resp, chunk, (size_t)n) < 0) {
            ct_buf_free(&resp);
            goto fail;
        }
    }
    close(fd);

    uint8_t *head = ct_buf_head(&resp);
    size_t bodylen = 0;
    uint8_t *body = NULL;
    /* Split headers from body at "\r\n\r\n". */
    for (size_t i = 0; i + 3 < resp.len; i++) {
        if (head[i] == '\r' && head[i + 1] == '\n' && head[i + 2] == '\r' &&
            head[i + 3] == '\n') {
            body = head + i + 4;
            bodylen = resp.len - (i + 4);
            break;
        }
    }
    if (!body) {
        ct_buf_free(&resp);
        return -1;
    }

    uint8_t *copy = malloc(bodylen ? bodylen : 1);
    if (!copy) {
        ct_buf_free(&resp);
        return -1;
    }
    memcpy(copy, body, bodylen);
    ct_buf_free(&resp);
    *out = copy;
    *out_len = bodylen;
    return 0;

fail:
    close(fd);
    return -1;
}
