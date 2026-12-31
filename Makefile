CC      := gcc
AS      := as
AR      := ar
CFLAGS  := -std=c99 -O2 -Wall -Wextra -Wpedantic -Wshadow -Isrc \
           -D_POSIX_C_SOURCE=200809L
LDFLAGS :=
TARGET  := elflinker

PREFIX  ?= /usr/local
BINDIR  := $(DESTDIR)$(PREFIX)/bin
MANDIR  := $(DESTDIR)$(PREFIX)/share/man/man1

SAN_FLAGS := -std=c99 -g3 -Wall -Wextra -Wpedantic -Wshadow -Isrc \
             -D_POSIX_C_SOURCE=200809L \
             -fsanitize=address,undefined

SRCS := src/elflinker.c
OBJS := $(SRCS:.c=.o)

.PHONY: all debug test test-segments test-symtab test-archive run install uninstall clean

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)
	strip $(TARGET)

src/%.o: src/%.c
	$(CC) $(CFLAGS) -c -o $@ $<

tests/a.o: tests/a.S
	$(AS) -o $@ $<

tests/b.o: tests/b.S
	$(AS) -o $@ $<

tests/c.o: tests/c.S
	$(AS) -o $@ $<

tests/d.o: tests/d.S
	$(AS) -o $@ $<

tests/libb.a: tests/b.o
	$(AR) rcs $@ $<

tests/linked_hello: $(TARGET) tests/a.o tests/b.o
	./$(TARGET) tests/a.o tests/b.o -o $@

run: tests/linked_hello
	./tests/linked_hello

debug: CFLAGS += -g3 -fsanitize=address,undefined
debug: LDFLAGS += -fsanitize=address,undefined
debug: clean all

test: src/elflinker.c tests/a.o tests/b.o
	$(CC) $(SAN_FLAGS) -o elflinker_san src/elflinker.c
	./elflinker_san tests/a.o tests/b.o -o tests/linked_hello_san
	./tests/linked_hello_san
	rm -f elflinker_san tests/linked_hello_san

test-segments: src/elflinker.c tests/c.o tests/d.o
	$(CC) $(SAN_FLAGS) -o elflinker_san src/elflinker.c
	./elflinker_san tests/c.o tests/d.o -o tests/linked_segtest_san
	./tests/linked_segtest_san
	rm -f elflinker_san tests/linked_segtest_san

test-symtab: tests/test_symtab.c
	$(CC) $(SAN_FLAGS) -o tests/test_symtab tests/test_symtab.c
	./tests/test_symtab
	rm -f tests/test_symtab

test-archive: src/elflinker.c tests/a.o tests/libb.a
	$(CC) $(SAN_FLAGS) -o elflinker_san src/elflinker.c
	./elflinker_san tests/a.o tests/libb.a -o tests/linked_from_ar_san
	./tests/linked_from_ar_san
	rm -f elflinker_san tests/linked_from_ar_san tests/libb.a

install: $(TARGET) elflinker.1
	install -d $(BINDIR) $(MANDIR)
	install -m 755 $(TARGET) $(BINDIR)/$(TARGET)
	install -m 644 elflinker.1 $(MANDIR)/elflinker.1

uninstall:
	rm -f $(BINDIR)/$(TARGET) $(MANDIR)/elflinker.1

clean:
	rm -f $(OBJS) $(TARGET) elflinker_san \
	      tests/a.o tests/b.o tests/c.o tests/d.o tests/libb.a \
	      tests/linked_hello tests/linked_hello_san tests/linked_segtest_san \
	      tests/linked_from_ar_san tests/test_symtab
