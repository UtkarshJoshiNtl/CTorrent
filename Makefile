CC      ?= cc
CFLAGS  ?= -O2 -Wall -Wextra -Wpedantic -std=c11
CPPFLAGS ?= -D_DEFAULT_SOURCE -D_POSIX_C_SOURCE=200809L
PREFIX  ?= /usr/local

SRC := src/main.c src/sha1.c src/bencode.c src/torrent.c src/net.c \
       src/peer.c src/tracker.c src/engine.c
OBJ := $(SRC:.c=.o)
HDR := src/sha1.h src/bencode.h src/torrent.h src/net.h src/peer.h \
       src/tracker.h src/engine.h

all: ctorrent

ctorrent: $(OBJ)
	$(CC) $(CFLAGS) -o $@ $(OBJ)

src/%.o: src/%.c $(HDR)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

debug: CFLAGS += -O0 -g -fsanitize=address,undefined -fno-omit-frame-pointer
debug: ctorrent

test: tests/test_unit
	./tests/test_unit

tests/test_unit: tests/test_unit.c src/sha1.c src/bencode.c src/net.c \
                 src/sha1.h src/bencode.h src/net.h
	$(CC) $(CPPFLAGS) -O2 -Wall -Wextra -Wpedantic -std=c11 -Isrc \
	    -o $@ tests/test_unit.c src/sha1.c src/bencode.c src/net.c

e2e: ctorrent
	python3 e2e/run_e2e.py

clean:
	rm -f ctorrent $(OBJ) tests/test_unit

install: ctorrent
	install -Dm755 ctorrent $(DESTDIR)$(PREFIX)/bin/ctorrent

.PHONY: all debug test e2e clean install
