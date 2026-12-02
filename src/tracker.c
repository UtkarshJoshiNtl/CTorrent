/* HTTP tracker announce — GET request, bencoded response parsing. */

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bencode.h"
#include "net.h"
#include "tracker.h"

static int percent_enc(const uint8_t *data, size_t len, char **out) {
    static const char *digits = "0123456789abcdef";
    size_t cap = len * 3 + 1;
    char *s = malloc(cap);
    if (!s)
        return -1;
    size_t n = 0;
    for (size_t i = 0; i < len; i++) {
        s[n++] = '%';
        s[n++] = digits[data[i] >> 4];
        s[n++] = digits[data[i] & 0xf];
    }
    s[n] = '\0';
    *out = s;
    return 0;
}

int ct_tracker_announce(const char *url, const uint8_t info_hash[20],
                        const char peer_id[20], int port, uint64_t uploaded,
                        uint64_t downloaded, uint64_t left, const char *event,
                        int timeout_ms, ct_announce_result *result) {
    memset(result, 0, sizeof(*result));

    char host[256];
    int hport = 80;
    char path[1024];
    if (ct_url_parse(url, host, sizeof(host), &hport, path, sizeof(path)) < 0)
        return -1;

    char *enc_hash = NULL;
    char *enc_peer = NULL;
    if (percent_enc(info_hash, 20, &enc_hash) < 0)
        return -1;
    if (percent_enc((const uint8_t *)peer_id, 20, &enc_peer) < 0) {
        free(enc_hash);
        return -1;
    }

    char query[4096];
    const char *sep = strchr(path, '?') ? "&" : "?";
    const char *ev = (event && *event) ? "&event=" : "";
    int qlen = snprintf(query, sizeof(query),
                        "%s%sinfo_hash=%s&peer_id=%s&port=%d&uploaded=%llu"
                        "&downloaded=%llu&left=%llu&compact=1&numwant=50%s%s",
                        path, sep, enc_hash, enc_peer, port,
                        (unsigned long long)uploaded,
                        (unsigned long long)downloaded,
                        (unsigned long long)left, ev, ev[0] ? event : "");
    free(enc_hash);
    free(enc_peer);
    if (qlen < 0 || (size_t)qlen >= sizeof(query))
        return -1;

    uint8_t *body = NULL;
    size_t bodylen = 0;
    if (ct_http_get(host, hport, query, timeout_ms, &body, &bodylen) < 0)
        return -1;

    ct_be_arena arena = {0};
    ct_be_node *root = ct_be_parse(body, bodylen, &arena);
    if (!root) {
        free(body);
        ct_be_arena_free(&arena);
        return -1;
    }

    const ct_be_node *failure = ct_be_dict_get(root, "failure reason");
    if (ct_be_is_str(failure)) {
        result->failure = malloc(failure->len + 1);
        if (result->failure) {
            memcpy(result->failure, failure->data, failure->len);
            result->failure[failure->len] = '\0';
        }
        free(body);
        ct_be_arena_free(&arena);
        return 0;
    }

    const ct_be_node *interval = ct_be_dict_get(root, "interval");
    result->interval = ct_be_is_int(interval) ? (int)interval->integer : 1800;

    const ct_be_node *warn = ct_be_dict_get(root, "warning message");
    if (ct_be_is_str(warn)) {
        result->warning = 1;
        result->warning_msg = malloc(warn->len + 1);
        if (result->warning_msg) {
            memcpy(result->warning_msg, warn->data, warn->len);
            result->warning_msg[warn->len] = '\0';
        }
    }

    const ct_be_node *peers = ct_be_dict_get(root, "peers");
    if (ct_be_is_str(peers) && peers->len >= 6 && peers->len % 6 == 0) {
        size_t count = peers->len / 6;
        result->peers = calloc(count, sizeof(*result->peers));
        if (result->peers) {
            result->peer_count = count;
            for (size_t i = 0; i < count; i++) {
                memcpy(&result->peers[i].ip, peers->data + i * 6, 4);
                memcpy(&result->peers[i].port, peers->data + i * 6 + 4, 2);
            }
        }
    } else if (peers && peers->type == BE_LIST && peers->nchildren > 0) {
        result->peers = calloc(peers->nchildren, sizeof(*result->peers));
        if (result->peers) {
            size_t n = 0;
            for (size_t i = 0; i < peers->nchildren; i++) {
                const ct_be_node *pd = &peers->children[i];
                const ct_be_node *ip = ct_be_dict_get(pd, "ip");
                const ct_be_node *pt = ct_be_dict_get(pd, "port");
                if (!ct_be_is_str(ip) || !ct_be_is_int(pt))
                    continue;
                if (pt->integer <= 0 || pt->integer > 65535)
                    continue;
                char ipbuf[64];
                size_t iplen = ip->len < sizeof(ipbuf) - 1 ? ip->len
                                                           : sizeof(ipbuf) - 1;
                memcpy(ipbuf, ip->data, iplen);
                ipbuf[iplen] = '\0';
                result->peers[n].ip = 0;
                if (inet_pton(AF_INET, ipbuf, &result->peers[n].ip) != 1)
                    continue;
                result->peers[n].port = htons((uint16_t)pt->integer);
                n++;
            }
            result->peer_count = n;
        }
    }

    free(body);
    ct_be_arena_free(&arena);
    return 0;
}

void ct_tracker_result_free(ct_announce_result *result) {
    free(result->peers);
    free(result->warning_msg);
    free(result->failure);
    memset(result, 0, sizeof(*result));
}
