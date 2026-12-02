/* .torrent parsing — wraps the bencode parser into a usable Torrent struct. */

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bencode.h"
#include "sha1.h"
#include "torrent.h"

static int safe_component(const char *s) {
    if (!s || !*s)
        return 0;
    if (strcmp(s, ".") == 0 || strcmp(s, "..") == 0)
        return 0;
    if (strchr(s, '/'))
        return 0;
    return 1;
}

static char *be_strdup(const ct_be_node *n, size_t *len_out) {
    if (!ct_be_is_str(n))
        return NULL;
    char *s = malloc(n->len + 1);
    if (!s)
        return NULL;
    memcpy(s, n->data, n->len);
    s[n->len] = '\0';
    if (len_out)
        *len_out = n->len;
    return s;
}

static int read_file(const char *path, uint8_t **out, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f)
        return -1;
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return -1;
    }
    long sz = ftell(f);
    if (sz < 0 || fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return -1;
    }
    uint8_t *buf = malloc((size_t)sz);
    if (!buf) {
        fclose(f);
        return -1;
    }
    size_t got = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    if (got != (size_t)sz) {
        free(buf);
        return -1;
    }
    *out = buf;
    *out_len = (size_t)sz;
    return 0;
}

static int add_announce(ct_torrent *t, const char *url) {
    if (!url || !*url)
        return 0;
    char *copy = strdup(url);
    if (!copy)
        return -1;
    char **nn = realloc(t->announce, (t->announce_count + 1) * sizeof(char *));
    if (!nn) {
        free(copy);
        return -1;
    }
    t->announce = nn;
    t->announce[t->announce_count++] = copy;
    return 0;
}

static int parse_files(const ct_be_node *info, ct_torrent *t) {
    const ct_be_node *files = ct_be_dict_get(info, "files");
    if (!files || files->type != BE_LIST) {
        const ct_be_node *len = ct_be_dict_get(info, "length");
        if (!ct_be_is_int(len) || len->integer < 0 ||
            (uint64_t)len->integer > SIZE_MAX)
            return -1;
        t->total_length = (size_t)len->integer;
        return 0;
    }
    if (files->nchildren == 0)
        return -1;
    t->files = calloc(files->nchildren, sizeof(*t->files));
    if (!t->files)
        return -1;
    size_t total = 0;
    for (size_t i = 0; i < files->nchildren; i++) {
        const ct_be_node *fd = &files->children[i];
        if (fd->type != BE_DICT)
            return -1;
        const ct_be_node *flen = ct_be_dict_get(fd, "length");
        if (!ct_be_is_int(flen) || flen->integer < 0 ||
            (uint64_t)flen->integer > SIZE_MAX)
            return -1;
        const ct_be_node *fpath = ct_be_dict_get(fd, "path");
        if (!fpath || fpath->type != BE_LIST || fpath->nchildren == 0)
            return -1;
        ct_file *f = &t->files[t->file_count];
        f->path = calloc(fpath->nchildren, sizeof(char *));
        if (!f->path)
            return -1;
        f->length = (size_t)flen->integer;
        if (f->length > SIZE_MAX - total)
            return -1;
        t->file_count++;
        for (size_t j = 0; j < fpath->nchildren; j++) {
            const ct_be_node *comp = &fpath->children[j];
            char *part = be_strdup(comp, NULL);
            if (!part || !safe_component(part)) {
                free(part);
                return -1;
            }
            f->path[f->path_len++] = part;
        }
        total += f->length;
    }
    t->total_length = total;
    return 0;
}

int ct_torrent_load(const char *path, ct_torrent *t) {
    memset(t, 0, sizeof(*t));

    uint8_t *buf = NULL;
    size_t buflen = 0;
    if (read_file(path, &buf, &buflen) < 0)
        return -1;

    ct_be_arena arena = {0};
    ct_be_node *root = ct_be_parse(buf, buflen, &arena);
    if (!root) {
        ct_be_arena_free(&arena);
        free(buf);
        return -1;
    }

    const ct_be_node *info = ct_be_dict_get(root, "info");
    if (!info || info->type != BE_DICT) {
        ct_be_arena_free(&arena);
        free(buf);
        return -1;
    }

    /* info_hash must hash the exact raw bytes of the info dict. */
    ct_sha1(info->start, (size_t)(info->end - info->start), t->info_hash);

    const ct_be_node *name = ct_be_dict_get(info, "name");
    if (!ct_be_is_str(name))
        goto fail;
    t->name = be_strdup(name, NULL);
    if (!t->name || !safe_component(t->name))
        goto fail;

    const ct_be_node *plen = ct_be_dict_get(info, "piece length");
    if (!ct_be_is_int(plen) || plen->integer <= 0 ||
        (uint64_t)plen->integer > SIZE_MAX)
        goto fail;
    t->piece_length = (size_t)plen->integer;

    const ct_be_node *pieces = ct_be_dict_get(info, "pieces");
    if (!ct_be_is_str(pieces) || pieces->len % 20 != 0)
        goto fail;
    t->piece_count = pieces->len / 20;
    if (t->piece_count > (size_t)INT_MAX)
        goto fail;
    t->pieces = malloc(pieces->len);
    if (!t->pieces)
        goto fail;
    memcpy(t->pieces, pieces->data, pieces->len);

    if (parse_files(info, t) < 0)
        goto fail;

    size_t expected = t->total_length / t->piece_length;
    if (t->total_length % t->piece_length)
        expected++;
    if (expected != t->piece_count)
        goto fail;

    const ct_be_node *announce = ct_be_dict_get(root, "announce");
    if (ct_be_is_str(announce)) {
        char *url = be_strdup(announce, NULL);
        if (!url)
            goto fail;
        int rc = add_announce(t, url);
        free(url);
        if (rc < 0)
            goto fail;
    }
    const ct_be_node *alist = ct_be_dict_get(root, "announce-list");
    if (alist && alist->type == BE_LIST) {
        for (size_t i = 0; i < alist->nchildren; i++) {
            const ct_be_node *tier = &alist->children[i];
            if (tier->type != BE_LIST)
                continue;
            for (size_t j = 0; j < tier->nchildren; j++) {
                const ct_be_node *u = &tier->children[j];
                if (ct_be_is_str(u)) {
                    char *url = be_strdup(u, NULL);
                    if (!url)
                        goto fail;
                    int rc = add_announce(t, url);
                    free(url);
                    if (rc < 0)
                        goto fail;
                }
            }
        }
    }

    if (t->announce_count == 0) {
        fprintf(stderr, "ctorrent: torrent has no announce URL\n");
        goto fail;
    }

    ct_be_arena_free(&arena);
    free(buf);
    return 0;

fail:
    ct_torrent_free(t);
    ct_be_arena_free(&arena);
    free(buf);
    return -1;
}

void ct_torrent_free(ct_torrent *t) {
    if (!t)
        return;
    free(t->name);
    free(t->pieces);
    if (t->files) {
        for (size_t i = 0; i < t->file_count; i++) {
            for (size_t j = 0; j < t->files[i].path_len; j++)
                free(t->files[i].path[j]);
            free(t->files[i].path);
        }
        free(t->files);
    }
    for (size_t i = 0; i < t->announce_count; i++)
        free(t->announce[i]);
    free(t->announce);
    memset(t, 0, sizeof(*t));
}

void ct_torrent_info_hash_hex(const ct_torrent *t, char hex[41]) {
    static const char *digits = "0123456789abcdef";
    for (int i = 0; i < 20; i++) {
        hex[i * 2] = digits[t->info_hash[i] >> 4];
        hex[i * 2 + 1] = digits[t->info_hash[i] & 0xf];
    }
    hex[40] = '\0';
}
