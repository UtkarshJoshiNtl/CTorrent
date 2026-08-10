#ifndef CTORRENT_TORRENT_H
#define CTORRENT_TORRENT_H

#include <stddef.h>
#include <stdint.h>

typedef struct ct_file {
    char **path;   /* path components, joined by '/' */
    size_t path_len;
    size_t length;
} ct_file;

typedef struct ct_torrent {
    char *name;              /* single-file name or top-level dir */
    size_t piece_length;
    size_t piece_count;
    uint8_t *pieces;         /* piece_count * 20 SHA-1 digests */
    ct_file *files;          /* multi-file layout; NULL for single-file */
    size_t file_count;
    size_t total_length;     /* bytes of data in the torrent */

    uint8_t info_hash[20];   /* SHA-1 of the raw "info" dict */

    char **announce;         /* tracker URLs */
    size_t announce_count;
} ct_torrent;

/* Parse a .torrent file into `t`. Returns 0 on success, -1 on error. */
int ct_torrent_load(const char *path, ct_torrent *t);

void ct_torrent_free(ct_torrent *t);

/* Fill `hex` (41 bytes) with the lowercase hex of the info hash. */
void ct_torrent_info_hash_hex(const ct_torrent *t, char hex[41]);

#endif
