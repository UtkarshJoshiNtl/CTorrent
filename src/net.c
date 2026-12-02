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
    const char *hostend = strpbrk(p, ":/?");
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
        const char *portend = strpbrk(hostend + 1, "/?");
        if (!portend)
            portend = hostend + 1 + strlen(hostend + 1);
        char portbuf[16];
        size_t plen = (size_t)(portend - hostend - 1);
        if (plen >= sizeof(portbuf))
            return -1;
        memcpy(portbuf, hostend + 1, plen);
        portbuf[plen] = '\0';
        char *end = NULL;
        long v = strtol(portbuf, &end, 10);
        if (!end || *end || v <= 0 || v > 65535)
            return -1;
        *port = (int)v;
        pathstart = portend;
    }
    if (*pathstart == '\0') {
        path[0] = '/';
        path[1] = '\0';
    } else if (*pathstart == '/') {
        size_t plen = strlen(pathstart);
        if (plen >= pathsz)
            return -1;
        memcpy(path, pathstart, plen + 1);
    } else if (*pathstart == '?') {
        size_t plen = strlen(pathstart);
        if (plen + 2 > pathsz)
            return -1;
        path[0] = '/';
        memcpy(path + 1, pathstart, plen + 1);
    } else {
        return -1;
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

#define CT_HTTP_MAX (8u * 1024u * 1024u)

static int sock_set_timeout(int fd, int timeout_ms) {
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0)
        return -1;
    return setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

static int wait_connect(int fd, int timeout_ms) {
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLOUT;
    pfd.revents = 0;
    int rc;
    do {
        rc = poll(&pfd, 1, timeout_ms);
    } while (rc < 0 && errno == EINTR);
    if (rc <= 0)
        return -1;
    int err = 0;
    socklen_t elen = sizeof(err);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) < 0)
        return -1;
    return err == 0 ? 0 : -1;
}

static int ci_equal(const uint8_t *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        uint8_t c = a[i];
        if (c >= 'A' && c <= 'Z')
            c = (uint8_t)(c - 'A' + 'a');
        if (c != (uint8_t)b[i])
            return 0;
    }
    return 1;
}

static int ci_contains(const uint8_t *p, size_t len, const char *needle) {
    size_t n = strlen(needle);
    for (size_t i = 0; i + n <= len; i++)
        if (ci_equal(p + i, needle, n))
            return 1;
    return 0;
}

static const uint8_t *header_value(const uint8_t *head, size_t hlen,
                                   const char *name) {
    size_t n = strlen(name);
    for (size_t i = 0; i + n < hlen; i++) {
        if (i != 0 && head[i - 1] != '\n')
            continue;
        if (!ci_equal(head + i, name, n) || head[i + n] != ':')
            continue;
        const uint8_t *v = head + i + n + 1;
        while (v < head + hlen && (*v == ' ' || *v == '\t'))
            v++;
        return v;
    }
    return NULL;
}

static int header_contains(const uint8_t *head, size_t hlen,
                           const char *name, const char *token) {
    const uint8_t *v = header_value(head, hlen, name);
    if (!v)
        return 0;
    size_t left = hlen - (size_t)(v - head);
    return ci_contains(v, left, token);
}

static int http_status(const uint8_t *head, size_t hlen) {
    if (hlen < 12 || memcmp(head, "HTTP/", 5) != 0)
        return -1;
    const uint8_t *sp = memchr(head, ' ', hlen);
    if (!sp || (size_t)(sp - head) + 4 > hlen)
        return -1;
    sp++;
    int code = 0;
    for (int i = 0; i < 3; i++) {
        if (sp[i] < '0' || sp[i] > '9')
            return -1;
        code = code * 10 + (sp[i] - '0');
    }
    return code;
}

static int hex_value(uint8_t c) {
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static int dechunk(const uint8_t *p, size_t len, uint8_t **out,
                   size_t *out_len) {
    ct_buf body;
    if (ct_buf_init(&body, len ? len : 1) < 0)
        return -1;
    size_t i = 0;
    for (;;) {
        size_t eol = i;
        while (eol < len && p[eol] != '\r')
            eol++;
        if (eol + 1 >= len || p[eol + 1] != '\n')
            goto fail;
        size_t size = 0;
        int digits = 0;
        for (size_t j = i; j < eol && p[j] != ';'; j++) {
            int d = hex_value(p[j]);
            if (d < 0)
                goto fail;
            if (size > ((size_t)-1 - (size_t)d) / 16)
                goto fail;
            size = size * 16 + (size_t)d;
            digits++;
        }
        if (!digits)
            goto fail;
        i = eol + 2;
        if (size == 0)
            break;
        if (size > len - i || size > CT_HTTP_MAX - body.len)
            goto fail;
        if (ct_buf_append(&body, p + i, size) < 0)
            goto fail;
        i += size;
        if (i + 1 >= len || p[i] != '\r' || p[i + 1] != '\n')
            goto fail;
        i += 2;
    }
    *out = body.data;
    *out_len = body.len;
    return 0;

fail:
    ct_buf_free(&body);
    return -1;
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
        int fl = fcntl(fd, F_GETFL, 0);
        fcntl(fd, F_SETFL, fl | O_NONBLOCK);
        int rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (rc == 0 || (rc < 0 && errno == EINPROGRESS &&
                        wait_connect(fd, timeout_ms) == 0))
            break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0)
        return -1;

    int fl = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    if (sock_set_timeout(fd, timeout_ms) < 0)
        goto fail;

    char hosthdr[300];
    if (port == 80)
        snprintf(hosthdr, sizeof(hosthdr), "%s", host);
    else
        snprintf(hosthdr, sizeof(hosthdr), "%s:%d", host, port);

    char req[2048];
    int rlen = snprintf(req, sizeof(req),
                        "GET %s HTTP/1.1\r\n"
                        "Host: %s\r\n"
                        "User-Agent: ctorrent/1.0\r\n"
                        "Connection: close\r\n"
                        "\r\n",
                        path_and_query, hosthdr);
    if (rlen < 0 || (size_t)rlen >= sizeof(req))
        goto fail;

    size_t len = (size_t)rlen;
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
        if ((size_t)n > CT_HTTP_MAX - resp.len) {
            ct_buf_free(&resp);
            goto fail;
        }
        if (ct_buf_append(&resp, chunk, (size_t)n) < 0) {
            ct_buf_free(&resp);
            goto fail;
        }
    }
    close(fd);
    fd = -1;

    uint8_t *head = ct_buf_head(&resp);
    size_t header_len = 0;
    uint8_t *body = NULL;
    size_t bodylen = 0;
    /* Split headers from body at "\r\n\r\n". */
    for (size_t i = 0; i + 3 < resp.len; i++) {
        if (head[i] == '\r' && head[i + 1] == '\n' && head[i + 2] == '\r' &&
            head[i + 3] == '\n') {
            header_len = i;
            body = head + i + 4;
            bodylen = resp.len - (i + 4);
            break;
        }
    }
    if (!body) {
        ct_buf_free(&resp);
        return -1;
    }

    int status = http_status(head, header_len);
    if (status < 200 || status >= 300) {
        ct_buf_free(&resp);
        return -1;
    }

    uint8_t *copy = NULL;
    size_t copylen = 0;
    if (header_contains(head, header_len, "transfer-encoding", "chunked")) {
        if (dechunk(body, bodylen, &copy, &copylen) < 0) {
            ct_buf_free(&resp);
            return -1;
        }
    } else {
        copy = malloc(bodylen ? bodylen : 1);
        if (!copy) {
            ct_buf_free(&resp);
            return -1;
        }
        memcpy(copy, body, bodylen);
        copylen = bodylen;
    }
    ct_buf_free(&resp);
    *out = copy;
    *out_len = copylen;
    return 0;

fail:
    if (fd >= 0)
        close(fd);
    return -1;
}
