CC ?= cc
CFLAGS ?= -std=c11 -Wall -Wextra -Wpedantic -Werror -O2 -Iinclude

.PHONY: all test clean

all: jtty

libjtty.a: src/jtty.o
	$(AR) rcs $@ $^

src/jtty.o: src/jtty.c include/jtty.h
	$(CC) $(CFLAGS) -c $< -o $@

src/jtty_cli.o: src/jtty_cli.c include/jtty.h
	$(CC) $(CFLAGS) -c $< -o $@

jtty: src/jtty_cli.o libjtty.a
	$(CC) $(CFLAGS) $^ -o $@

test_jtty: tests/test_jtty.c libjtty.a
	$(CC) $(CFLAGS) $^ -o $@

test: test_jtty
	./test_jtty

clean:
	rm -f src/*.o libjtty.a jtty test_jtty
