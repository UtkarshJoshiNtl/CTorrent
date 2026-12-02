/* Bencode parser — minimal, arena-allocated, no external dependencies. */

#include <stdlib.h>
#include <string.h>

#include "bencode.h"

static ct_be_node *be_alloc(ct_be_arena *arena) {
    if (arena->len == arena->cap) {
        size_t ncap = arena->cap ? arena->cap * 2 : 256;
        ct_be_node *nn = realloc(arena->nodes, ncap * sizeof(*nn));
        if (!nn)
            return NULL;
        arena->nodes = nn;
        arena->cap = ncap;
    }
    ct_be_node *node = &arena->nodes[arena->len++];
    memset(node, 0, sizeof(*node));
    return node;
}

static int be_add_child(ct_be_node *parent, ct_be_node *child) {
    if (parent->nchildren == parent->cap) {
        size_t ncap = parent->cap ? parent->cap * 2 : 16;
        ct_be_node *nn = realloc(parent->children, ncap * sizeof(*nn));
        if (!nn)
            return -1;
        parent->children = nn;
        parent->cap = ncap;
    }
    parent->children[parent->nchildren++] = *child;
    return 0;
}

/* Parse a decimal integer from a byte span. Returns -1 on overflow. */
static int be_parse_int_str(const uint8_t *p, const uint8_t *q, int64_t *out) {
    if (p >= q)
        return -1;
    int negative = 0;
    if (*p == '-') {
        negative = 1;
        p++;
    }
    if (p >= q || *p < '0' || *p > '9')
        return -1;
    uint64_t v = 0;
    while (p < q) {
        if (*p < '0' || *p > '9')
            return -1;
        uint64_t d = (uint64_t)(*p - '0');
        if (v > ((uint64_t)INT64_MAX - d) / 10)
            return -1;
        v = v * 10 + d;
        p++;
    }
    *out = negative ? -(int64_t)v : (int64_t)v;
    return 0;
}

static const uint8_t *be_parse_value(const uint8_t *p, const uint8_t *end,
                                     ct_be_arena *arena, ct_be_node *out,
                                     int depth);

#define BE_MAX_DEPTH 64

static const uint8_t *be_parse_string(const uint8_t *p, const uint8_t *end,
                                      ct_be_node *out) {
    const uint8_t *colon = memchr(p, ':', (size_t)(end - p));
    if (!colon || colon == p)
        return NULL;
    int64_t slen;
    if (be_parse_int_str(p, colon, &slen) < 0 || slen < 0)
        return NULL;
    const uint8_t *data = colon + 1;
    if ((size_t)(end - data) < (size_t)slen)
        return NULL;
    out->type = BE_STR;
    out->start = p;
    out->data = data;
    out->len = (size_t)slen;
    out->end = data + slen;
    return out->end;
}

static const uint8_t *be_parse_list(const uint8_t *p, const uint8_t *end,
                                    ct_be_arena *arena, ct_be_node *out,
                                    int depth) {
    if (depth > BE_MAX_DEPTH)
        return NULL;
    out->type = BE_LIST;
    out->start = p;
    p++; /* skip 'l' */
    while (p < end && *p != 'e') {
        ct_be_node child = {0};
        p = be_parse_value(p, end, arena, &child, depth + 1);
        if (!p)
            return NULL;
        if (be_add_child(out, &child) < 0)
            return NULL;
    }
    if (p >= end)
        return NULL;
    out->end = p + 1; /* include 'e' */
    return out->end;
}

static const uint8_t *be_parse_dict(const uint8_t *p, const uint8_t *end,
                                    ct_be_arena *arena, ct_be_node *out,
                                    int depth) {
    if (depth > BE_MAX_DEPTH)
        return NULL;
    out->type = BE_DICT;
    out->start = p;
    p++; /* skip 'd' */
    while (p < end && *p != 'e') {
        ct_be_node key = {0};
        p = be_parse_string(p, end, &key);
        if (!p)
            return NULL;
        if (be_add_child(out, &key) < 0)
            return NULL;
        ct_be_node value = {0};
        p = be_parse_value(p, end, arena, &value, depth + 1);
        if (!p)
            return NULL;
        if (be_add_child(out, &value) < 0)
            return NULL;
    }
    if (p >= end)
        return NULL;
    out->end = p + 1;
    return out->end;
}

static const uint8_t *be_parse_value(const uint8_t *p, const uint8_t *end,
                                     ct_be_arena *arena, ct_be_node *out,
                                     int depth) {
    if (p >= end || depth > BE_MAX_DEPTH)
        return NULL;
    switch (*p) {
    case 'i': {
        const uint8_t *e = memchr(p + 1, 'e', (size_t)(end - p));
        if (!e)
            return NULL;
        if (be_parse_int_str(p + 1, e, &out->integer) < 0)
            return NULL;
        out->type = BE_INT;
        out->start = p;
        out->end = e + 1;
        return out->end;
    }
    case 'l':
        return be_parse_list(p, end, arena, out, depth);
    case 'd':
        return be_parse_dict(p, end, arena, out, depth);
    default:
        return be_parse_string(p, end, out);
    }
}

ct_be_node *ct_be_parse(const uint8_t *buf, size_t len, ct_be_arena *arena) {
    ct_be_node *root = be_alloc(arena);
    if (!root)
        return NULL;
    const uint8_t *p = be_parse_value(buf, buf + len, arena, root, 0);
    if (!p || p != buf + len)
        return NULL;
    return root;
}

static void be_free_node(ct_be_node *node) {
    for (size_t i = 0; i < node->nchildren; i++)
        be_free_node(&node->children[i]);
    free(node->children);
    node->children = NULL;
    node->nchildren = 0;
    node->cap = 0;
}

void ct_be_arena_free(ct_be_arena *arena) {
    if (arena) {
        for (size_t i = 0; i < arena->len; i++)
            be_free_node(&arena->nodes[i]);
        free(arena->nodes);
        memset(arena, 0, sizeof(*arena));
    }
}

const ct_be_node *ct_be_dict_get(const ct_be_node *dict, const char *key) {
    if (!dict || dict->type != BE_DICT)
        return NULL;
    size_t klen = strlen(key);
    for (size_t i = 0; i + 1 < dict->nchildren; i += 2) {
        const ct_be_node *k = &dict->children[i];
        if (k->type == BE_STR && k->len == klen &&
            memcmp(k->data, key, klen) == 0)
            return &dict->children[i + 1];
    }
    return NULL;
}

int ct_be_is_int(const ct_be_node *n) { return n && n->type == BE_INT; }
int ct_be_is_str(const ct_be_node *n) { return n && n->type == BE_STR; }
