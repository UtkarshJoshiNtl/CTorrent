/* Self-contained SHA-1 (RFC 3174). No external dependencies. */

#include "sha1.h"

#define ROL32(x, n) (((x) << (n)) | ((x) >> (32 - (n))))

void ct_sha1_init(ct_sha1_ctx *ctx) {
    ctx->state[0] = 0x67452301u;
    ctx->state[1] = 0xEFCDAB89u;
    ctx->state[2] = 0x98BADCFEu;
    ctx->state[3] = 0x10325476u;
    ctx->state[4] = 0xC3D2E1F0u;
    ctx->count = 0;
}

static void ct_sha1_block(ct_sha1_ctx *ctx, const uint8_t block[64]) {
    uint32_t w[80];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               (uint32_t)block[i * 4 + 3];
    }
    for (int i = 16; i < 80; i++)
        w[i] = ROL32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);

    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2],
             d = ctx->state[3], e = ctx->state[4];

    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20) {
            f = (b & c) | (~b & d);
            k = 0x5A827999u;
        } else if (i < 40) {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1u;
        } else if (i < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDCu;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6u;
        }
        uint32_t tmp = ROL32(a, 5) + f + e + k + w[i];
        e = d;
        d = c;
        c = ROL32(b, 30);
        b = a;
        a = tmp;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
}

void ct_sha1_update(ct_sha1_ctx *ctx, const void *data, size_t len) {
    const uint8_t *p = data;
    size_t have = (size_t)(ctx->count & 63);
    ctx->count += len;
    if (have) {
        size_t take = 64 - have;
        if (len < take) {
            for (size_t i = 0; i < len; i++)
                ctx->buffer[have + i] = p[i];
            return;
        }
        for (size_t i = 0; i < take; i++)
            ctx->buffer[have + i] = p[i];
        ct_sha1_block(ctx, ctx->buffer);
        p += take;
        len -= take;
    }
    while (len >= 64) {
        ct_sha1_block(ctx, p);
        p += 64;
        len -= 64;
    }
    for (size_t i = 0; i < len; i++)
        ctx->buffer[i] = p[i];
}

void ct_sha1_final(ct_sha1_ctx *ctx, uint8_t digest[20]) {
    uint64_t bits = ctx->count * 8;
    uint8_t pad = 0x80;
    ct_sha1_update(ctx, &pad, 1);
    uint8_t zero = 0;
    while ((ctx->count & 63) != 56)
        ct_sha1_update(ctx, &zero, 1);
    for (int i = 7; i >= 0; i--)
        ctx->buffer[56 + i] = (uint8_t)(bits >> ((7 - i) * 8));
    ct_sha1_block(ctx, ctx->buffer);
    for (int i = 0; i < 5; i++) {
        digest[i * 4] = (uint8_t)(ctx->state[i] >> 24);
        digest[i * 4 + 1] = (uint8_t)(ctx->state[i] >> 16);
        digest[i * 4 + 2] = (uint8_t)(ctx->state[i] >> 8);
        digest[i * 4 + 3] = (uint8_t)ctx->state[i];
    }
}

void ct_sha1(const void *data, size_t len, uint8_t digest[20]) {
    ct_sha1_ctx ctx;
    ct_sha1_init(&ctx);
    ct_sha1_update(&ctx, data, len);
    ct_sha1_final(&ctx, digest);
}
