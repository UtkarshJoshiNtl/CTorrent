/* CTorrent — a minimal, dependency-free BitTorrent client. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "engine.h"
#include "torrent.h"

static void usage(const char *prog) {
    fprintf(stderr,
            "usage: %s [options] <file.torrent>\n"
            "  -o <dir>   output directory (default: current directory)\n"
            "  -p <port>  listen port (default: 6881)\n"
            "  -m <n>     maximum peers (default: 30)\n"
            "  -S         stop after download completes (do not seed)\n"
            "  -h         show this help\n",
            prog);
}

static void make_peer_id(char out[20]) {
    static const char *alnum =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    memcpy(out, "-CT0001-", 8);
    srand((unsigned)time(NULL) ^ (unsigned)getpid());
    FILE *f = fopen("/dev/urandom", "rb");
    for (int i = 8; i < 20; i++) {
        unsigned char c;
        if (f && fread(&c, 1, 1, f) == 1)
            out[i] = alnum[c % 62];
        else
            out[i] = alnum[rand() % 62];
    }
    if (f)
        fclose(f);
}

static void print_torrent_info(const ct_torrent *t) {
    char hex[41];
    ct_torrent_info_hash_hex(t, hex);
    printf("name:            %s\n", t->name);
    printf("size:            %zu bytes (%zu KiB)\n", t->total_length,
           t->total_length / 1024);
    printf("pieces:          %zu x %zu bytes\n", t->piece_count,
           t->piece_length);
    printf("info hash:       %s\n", hex);
    if (t->files)
        printf("files:           %zu\n", t->file_count);
    if (t->announce_count > 0)
        printf("tracker:         %s\n", t->announce[0]);
}

int main(int argc, char **argv) {
    const char *torrent_path = NULL;
    const char *out_dir = ".";
    int port = 6881;
    int max_peers = 30;
    int seed = 1;

    int opt;
    while ((opt = getopt(argc, argv, "o:p:m:Sh")) != -1) {
        switch (opt) {
        case 'o':
            out_dir = optarg;
            break;
        case 'p':
            port = atoi(optarg);
            if (port <= 0 || port > 65535) {
                fprintf(stderr, "ctorrent: invalid port %s\n", optarg);
                return 1;
            }
            break;
        case 'm':
            max_peers = atoi(optarg);
            if (max_peers < 1) {
                fprintf(stderr, "ctorrent: invalid max peers %s\n", optarg);
                return 1;
            }
            break;
        case 'S':
            seed = 0;
            break;
        case 'h':
        default:
            usage(argv[0]);
            return opt == 'h' ? 0 : 1;
        }
    }
    if (optind >= argc) {
        usage(argv[0]);
        return 1;
    }
    torrent_path = argv[optind];

    ct_torrent tor;
    if (ct_torrent_load(torrent_path, &tor) < 0) {
        fprintf(stderr, "ctorrent: failed to parse %s\n", torrent_path);
        return 1;
    }

    print_torrent_info(&tor);

    char peer_id[20];
    make_peer_id(peer_id);

    ct_engine engine;
    if (ct_engine_init(&engine, &tor, peer_id, port, out_dir, max_peers,
                       seed) < 0) {
        fprintf(stderr, "ctorrent: engine init failed\n");
        ct_torrent_free(&tor);
        return 1;
    }

    ct_engine_start(&engine);
    int rc = ct_engine_run(&engine);
    ct_engine_destroy(&engine);
    ct_torrent_free(&tor);
    return rc < 0 ? 1 : 0;
}
