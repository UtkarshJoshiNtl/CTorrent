#ifndef CTORRENT_BENCODE_H
#define CTORRENT_BENCODE_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    BE_INT,
    BE_STR,
    BE_LIST,
    BE_DICT,
} ct_be_type;

typedef struct ct_be_node {
    ct_be_type type;
    const uint8_t *start; /* start of this value in the source buffer */
    const uint8_t *end;   /* one past the end of this value */
    int64_t integer;      /* BE_INT */
    const uint8_t *data;  /* BE_STR */
    size_t len;           /* BE_STR */
    struct ct_be_node *children;
    size_t nchildren;
    size_t cap;
} ct_be_node;

typedef struct ct_be_arena {
    ct_be_node *nodes;
    size_t cap;
    size_t len;
} ct_be_arena;

/* Parse `len` bytes starting at `buf` into a tree owned by `arena`.
 * Returns the root node (always a dict for a .torrent) or NULL on error. */
ct_be_node *ct_be_parse(const uint8_t *buf, size_t len, ct_be_arena *arena);
void ct_be_arena_free(ct_be_arena *arena);

/* Return the value node for `key` in a dict, or NULL. */
const ct_be_node *ct_be_dict_get(const ct_be_node *dict, const char *key);

/* True if node is an integer. */
int ct_be_is_int(const ct_be_node *n);
/* True if node is a string. */
int ct_be_is_str(const ct_be_node *n);

#endif
