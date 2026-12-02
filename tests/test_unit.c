/* Self-checks for the SHA-1 and bencode modules. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bencode.h"
#include "net.h"
#include "sha1.h"

static int failures = 0;

static void expect(int cond, const char *what) {
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", what);
        failures++;
    }
}

static void test_sha1(const char *input, const char *expected_hex) {
    uint8_t digest[20];
    ct_sha1(input, strlen(input), digest);
    static const char *d = "0123456789abcdef";
    char hex[41];
    for (int i = 0; i < 20; i++) {
        hex[i * 2] = d[digest[i] >> 4];
        hex[i * 2 + 1] = d[digest[i] & 0xf];
    }
    hex[40] = '\0';
    char label[64];
    snprintf(label, sizeof(label), "sha1(\"%s\")", input);
    expect(strcmp(hex, expected_hex) == 0, label);
}

/* Streamed update path: feed bytes one at a time, then all at once. */
static void test_sha1_streamed(void) {
    const char *input =
        "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    const char *expected = "84983e441c3bd26ebaae4aa1f95129e5e54670f1";
    uint8_t digest[20];

    ct_sha1_ctx ctx;
    ct_sha1_init(&ctx);
    for (size_t i = 0; input[i]; i++)
        ct_sha1_update(&ctx, &input[i], 1);
    ct_sha1_final(&ctx, digest);

    static const char *d = "0123456789abcdef";
    char hex[41];
    for (int i = 0; i < 20; i++) {
        hex[i * 2] = d[digest[i] >> 4];
        hex[i * 2 + 1] = d[digest[i] & 0xf];
    }
    hex[40] = '\0';
    expect(strcmp(hex, expected) == 0, "sha1 streamed update");
}

static void test_bencode(void) {
    /* A minimal torrent-like structure. */
    static const uint8_t data[] =
        "d"
        "8:announce" "22:http://x.test/announce"
        "4:info" "d"
        "6:length" "i123456e"
        "4:name" "4:test"
        "12:piece length" "i16384e"
        "6:pieces" "20:0123456789abcdefghij"
        "e"
        "e";

    ct_be_arena arena = {0};
    ct_be_node *root = ct_be_parse(data, sizeof(data) - 1, &arena);
    expect(root != NULL, "bencode root parses");

    if (root) {
        const ct_be_node *announce = ct_be_dict_get(root, "announce");
        expect(ct_be_is_str(announce) && announce->len == 22 &&
                   memcmp(announce->data, "http://x.test/announce", 22) == 0,
               "announce string");

        const ct_be_node *info = ct_be_dict_get(root, "info");
        expect(info && info->type == BE_DICT, "info dict");

        const ct_be_node *len = ct_be_dict_get(info, "length");
        expect(ct_be_is_int(len) && len->integer == 123456, "length int");

        const ct_be_node *name = ct_be_dict_get(info, "name");
        expect(ct_be_is_str(name) && name->len == 4 &&
                   memcmp(name->data, "test", 4) == 0,
               "name string");

        const ct_be_node *pieces = ct_be_dict_get(info, "pieces");
        expect(ct_be_is_str(pieces) && pieces->len == 20, "pieces string");
        expect(ct_be_dict_get(root, "nonexistent") == NULL, "missing key");
    }
    ct_be_arena_free(&arena);
}

static void test_bencode_limits(void) {
    /* Deep nesting must be rejected instead of blowing the C stack. */
    size_t depth = 100;
    uint8_t *buf = malloc(depth * 2);
    if (buf) {
        memset(buf, 'l', depth);
        memset(buf + depth, 'e', depth);
        ct_be_arena arena = {0};
        expect(ct_be_parse(buf, depth * 2, &arena) == NULL,
               "bencode nesting limit");
        ct_be_arena_free(&arena);
        free(buf);
    }

    static const uint8_t big[] = "i99999999999999999999e";
    ct_be_arena arena = {0};
    expect(ct_be_parse(big, sizeof(big) - 1, &arena) == NULL,
           "bencode integer overflow");
    ct_be_arena_free(&arena);
}

static void test_url_parse(void) {
    char host[64];
    char path[128];
    int port = 0;

    expect(ct_url_parse("http://example.com/announce", host, sizeof(host),
                        &port, path, sizeof(path)) == 0,
           "url parse basic");
    expect(strcmp(host, "example.com") == 0 && port == 80 &&
               strcmp(path, "/announce") == 0,
           "url parse basic fields");

    expect(ct_url_parse("http://127.0.0.1:8080", host, sizeof(host), &port,
                        path, sizeof(path)) == 0,
           "url parse port without path");
    expect(strcmp(host, "127.0.0.1") == 0 && port == 8080 &&
               strcmp(path, "/") == 0,
           "url parse port without path fields");

    expect(ct_url_parse("http://x.test:7000/announce?a=1", host, sizeof(host),
                        &port, path, sizeof(path)) == 0,
           "url parse query");
    expect(strcmp(path, "/announce?a=1") == 0, "url parse query path");

    expect(ct_url_parse("http://x.test?a=1", host, sizeof(host), &port, path,
                        sizeof(path)) == 0,
           "url parse query only");
    expect(strcmp(path, "/?a=1") == 0, "url parse query only path");

    expect(ct_url_parse("https://x.test/", host, sizeof(host), &port, path,
                        sizeof(path)) < 0,
           "url parse rejects https");
    expect(ct_url_parse("http://x.test:99999/", host, sizeof(host), &port,
                        path, sizeof(path)) < 0,
           "url parse rejects bad port");
}

int main(void) {
    test_sha1("", "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    test_sha1("abc", "a9993e364706816aba3e25717850c26c9cd0d89d");
    test_sha1("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
              "84983e441c3bd26ebaae4aa1f95129e5e54670f1");
    test_sha1_streamed();
    test_bencode();
    test_bencode_limits();
    test_url_parse();

    if (failures) {
        fprintf(stderr, "%d test(s) failed\n", failures);
        return 1;
    }
    printf("all unit tests passed\n");
    return 0;
}
