#ifndef CTORRENT_SHA1_H
#define CTORRENT_SHA1_H

#include <stddef.h>
#include <stdint.h>

typedef struct ct_sha1_ctx {
    uint32_t state[5];
    uint64_t count;
    uint8_t buffer[64];
} ct_sha1_ctx;

void ct_sha1_init(ct_sha1_ctx *ctx);
void ct_sha1_update(ct_sha1_ctx *ctx, const void *data, size_t len);
void ct_sha1_final(ct_sha1_ctx *ctx, uint8_t digest[20]);
void ct_sha1(const void *data, size_t len, uint8_t digest[20]);

#endif
