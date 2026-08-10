#ifndef CTORRENT_TRACKER_H
#define CTORRENT_TRACKER_H

#include <stddef.h>
#include <stdint.h>

typedef struct ct_peer_addr {
    uint32_t ip;   /* network byte order */
    uint16_t port; /* network byte order */
} ct_peer_addr;

typedef struct ct_announce_result {
    ct_peer_addr *peers;
    size_t peer_count;
    int interval;      /* seconds between re-announces */
    int warning;       /* 1 if the tracker included a warning message */
    char *warning_msg;
    char *failure;     /* non-NULL on tracker-reported failure */
} ct_announce_result;

/* Announce to a tracker over plain HTTP (no TLS — no dependencies).
 * Returns 0 on success even if the tracker reported a failure (check
 * result->failure), -1 on transport error. */
int ct_tracker_announce(const char *url, const uint8_t info_hash[20],
                        const char peer_id[20], int port, uint64_t uploaded,
                        uint64_t downloaded, uint64_t left, const char *event,
                        int timeout_ms, ct_announce_result *result);

void ct_tracker_result_free(ct_announce_result *result);

#endif
