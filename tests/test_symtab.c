/*
 * elflinker
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 k!M/pizslacker
 */

#define _POSIX_C_SOURCE 200809L

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const char *name;
    uint64_t    addr;
} gsym_t;

typedef struct {
    gsym_t *items;
    size_t  len;
    size_t  cap;
} symtab_t;

static void symtab_free(symtab_t *st) {
    free(st->items);
    st->items = NULL;
    st->len   = 0;
    st->cap   = 0;
}

static int symtab_lookup(const symtab_t *st, const char *name,
                         uint64_t *out_addr) {
    for (size_t i = 0; i < st->len; i++) {
        if (strcmp(st->items[i].name, name) == 0) {
            *out_addr = st->items[i].addr;
            return 0;
        }
    }
    return -1;
}

static int symtab_add(symtab_t *st, const char *name, uint64_t addr) {
    if (st->len == st->cap) {
        size_t new_cap = (st->cap == 0) ? 64 : st->cap * 2;
        if (new_cap < st->cap) {
            return -1;
        }
        gsym_t *grown = realloc(st->items, new_cap * sizeof(gsym_t));
        if (!grown) {
            return -1;
        }
        st->items = grown;
        st->cap   = new_cap;
    }

    st->items[st->len].name = name;
    st->items[st->len].addr = addr;
    st->len++;
    return 0;
}

/* Duplicate-checked insert helper matching collect_globals() behavior */
static int symtab_insert_unique(symtab_t *st, const char *name, uint64_t addr) {
    uint64_t existing = 0;
    if (symtab_lookup(st, name, &existing) == 0) {
        return -1;
    }
    return symtab_add(st, name, addr);
}

int main(void) {
    enum { N_SYMS = 150 }; /* Forces growth: 0 -> 64 -> 128 -> 256 */
    char names[N_SYMS][32];
    symtab_t st = { 0 };

    /* 1. Insert 150 unique symbols */
    for (size_t i = 0; i < N_SYMS; i++) {
        snprintf(names[i], sizeof(names[i]), "sym_%zu", i);
        assert(symtab_insert_unique(&st, names[i], 0x401000UL + (i * 16UL)) == 0);
    }
    assert(st.len == N_SYMS);
    assert(st.cap == 256);

    /* 2. Verify every symbol survived realloc() intact */
    for (size_t i = 0; i < N_SYMS; i++) {
        uint64_t addr = 0;
        assert(symtab_lookup(&st, names[i], &addr) == 0);
        assert(addr == 0x401000UL + (i * 16UL));
    }

    /* 3. Verify duplicate rejection (first, middle, last) */
    assert(symtab_insert_unique(&st, "sym_0",   0xDEAD0000UL) == -1);
    assert(symtab_insert_unique(&st, "sym_64",  0xDEAD0000UL) == -1);
    assert(symtab_insert_unique(&st, "sym_149", 0xDEAD0000UL) == -1);
    assert(st.len == N_SYMS);

    /* 4. Confirm original value was not overwritten */
    uint64_t addr = 0;
    assert(symtab_lookup(&st, "sym_64", &addr) == 0);
    assert(addr == 0x401000UL + (64UL * 16UL));

    /* 5. Verify lookup miss */
    assert(symtab_lookup(&st, "does_not_exist", &addr) == -1);

    /* 6. Clean teardown */
    symtab_free(&st);
    assert(st.items == NULL && st.len == 0 && st.cap == 0);

    printf("test_symtab: passed (%d symbols, reallocs + duplicate rejection ok)\n",
           N_SYMS);
    return 0;
}