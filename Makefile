CC      := gcc
AS      := as
CFLAGS  := -std=c99 -O2 -Wall -Wextra -Wpedantic -Wshadow -Isrc \
           -D_POSIX_C_SOURCE=200809L
LDFLAGS :=
TARGET  := elflinker

PREFIX  ?= /usr/local
BINDIR  := $(DESTDIR)$(PREFIX)/bin

SAN_FLAGS := -std=c99 -g3 -Wall -Wextra -Wpedantic -Wshadow -Isrc \
             -D_POSIX_C_SOURCE=200809L \
             -fsanitize=address,undefined

SRCS := src/elflinker.c
OBJS := $(SRCS:.c=.o)

.PHONY: all debug test run install uninstall clean

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

src/%.o: src/%.c
	$(CC) $(CFLAGS) -c -o $@ $<

tests/a.o: tests/a.S
	$(AS) -o $@ $<

tests/b.o: tests/b.S
	$(AS) -o $@ $<

tests/linked_hello: $(TARGET) tests/a.o tests/b.o
	./$(TARGET) tests/a.o tests/b.o $@

run: tests/linked_hello
	./tests/linked_hello

debug: CFLAGS += -g3 -fsanitize=address,undefined
debug: LDFLAGS += -fsanitize=address,undefined
debug: clean all

test: src/elflinker.c tests/a.o tests/b.o
	$(CC) $(SAN_FLAGS) -o elflinker_san src/elflinker.c
	./elflinker_san tests/a.o tests/b.o tests/linked_hello_san
	./tests/linked_hello_san
	rm -f elflinker_san tests/linked_hello_san

install: $(TARGET)
	install -d $(BINDIR)
	install -m 755 $(TARGET) $(BINDIR)/$(TARGET)

uninstall:
	rm -f $(BINDIR)/$(TARGET)

clean:
	rm -f $(OBJS) $(TARGET) elflinker_san tests/a.o tests/b.o \
	      tests/linked_hello tests/linked_hello_san
