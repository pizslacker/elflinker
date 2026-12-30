/*
 * elflinker
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 k!M/pizslacker
 */

#define _POSIX_C_SOURCE 200809L

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define BASE_ADDR    0x400000UL
#define PAGE_SIZE    0x1000UL
#define TEXT_OFF     0x1000UL

#define AR_MAGIC     "!<arch>\n"
#define AR_MAGIC_LEN 8
#define AR_HDR_LEN   60
#define AR_FMAG      "`\n"

/* Output section indices */
enum {
    OUT_SHN_NULL     = 0,
    OUT_SHN_TEXT     = 1,
    OUT_SHN_RODATA   = 2,
    OUT_SHN_DATA     = 3,
    OUT_SHN_BSS      = 4,
    OUT_SHN_SYMTAB   = 5,
    OUT_SHN_STRTAB   = 6,
    OUT_SHN_SHSTRTAB = 7,
    OUT_SHN_COUNT    = 8
};

static uint64_t align_up(uint64_t v, uint64_t a) {
    return (v + a - 1UL) & ~(a - 1UL);
}

typedef struct {
    uint8_t *data;
    size_t   len;
    size_t   cap;
} buf_t;

static void buf_free(buf_t *b) {
    free(b->data);
    b->data = NULL;
    b->len  = 0;
    b->cap  = 0;
}

static int buf_append(buf_t *b, const void *src, size_t n) {
    if (b->len + n > b->cap) {
        size_t new_cap = (b->cap == 0) ? 128 : b->cap;
        while (new_cap < b->len + n) {
            if (new_cap > SIZE_MAX / 2) return -1;
            new_cap *= 2;
        }
        uint8_t *grown = realloc(b->data, new_cap);
        if (!grown) return -1;
        b->data = grown;
        b->cap  = new_cap;
    }
    memcpy(b->data + b->len, src, n);
    b->len += n;
    return 0;
}

static int buf_add_str(buf_t *b, const char *s, uint32_t *out_off) {
    if (out_off) *out_off = (uint32_t)b->len;
    return buf_append(b, s, strlen(s) + 1);
}

typedef struct {
    const char *name;
    uint64_t    addr;
    uint64_t    size;
    uint16_t    out_shndx;
    uint8_t     type; /* STT_FUNC, STT_OBJECT, STT_NOTYPE, etc. */
} gsym_t;

typedef struct {
    gsym_t *items;
    size_t  len;
    size_t  cap;
} symtab_t;

typedef struct {
    const char       *path;
    uint8_t          *buf;
    size_t            len;
    int               owns_buf; /* 1 for standalone .o, 0 for .a slice */
    const Elf64_Ehdr *eh;
    const Elf64_Shdr *shdrs;
    const char       *shstrtab;

    int               text_idx;
    int               rodata_idx;
    int               data_idx;
    int               bss_idx;
    int               rela_text_idx;
    int               rela_rodata_idx;
    int               rela_data_idx;
    int               symtab_idx;
    const char       *strtab;

    const Elf64_Sym  *syms;
    size_t            nsyms;

    uint64_t          text_va;
    uint64_t          rodata_va;
    uint64_t          data_va;
    uint64_t          bss_va;

    uint64_t          text_off;
    uint64_t          rodata_off;
    uint64_t          data_off;
} obj_t;

typedef struct {
    const char *name;
    uint8_t    *data;
    size_t      size;
    int         pulled;
} ar_member_t;

typedef struct {
    const char  *path;
    uint8_t     *buf;
    size_t       len;
    ar_member_t *members;
    size_t       n_members;
} archive_t;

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

static int symtab_add(symtab_t *st, const char *name, uint64_t addr,
                      uint64_t size, uint16_t out_shndx, uint8_t type) {
    if (st->len == st->cap) {
        size_t new_cap = (st->cap == 0) ? 64 : st->cap * 2;
        if (new_cap < st->cap) {
            fprintf(stderr, "elflinker: symbol table capacity overflow\n");
            return -1;
        }
        gsym_t *grown = realloc(st->items, new_cap * sizeof(gsym_t));
        if (!grown) {
            fprintf(stderr, "elflinker: out of memory growing symbol table\n");
            return -1;
        }
        st->items = grown;
        st->cap   = new_cap;
    }

    st->items[st->len].name      = name;
    st->items[st->len].addr      = addr;
    st->items[st->len].size      = size;
    st->items[st->len].out_shndx = out_shndx;
    st->items[st->len].type      = type;
    st->len++;
    return 0;
}

static uint8_t *read_file(const char *path, size_t *out_len) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return NULL;

    struct stat st;
    if (fstat(fd, &st) < 0 || st.st_size <= 0) {
        close(fd);
        return NULL;
    }

    size_t len = (size_t)st.st_size;
    uint8_t *buf = malloc(len);
    if (!buf) {
        close(fd);
        return NULL;
    }

    size_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, buf + got, len - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            free(buf);
            close(fd);
            return NULL;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    close(fd);
    if (got != len) {
        free(buf);
        return NULL;
    }
    *out_len = len;
    return buf;
}

static int parse_obj_mem(const char *path, uint8_t *buf, size_t len,
                         int owns_buf, obj_t *o) {
    memset(o, 0, sizeof(*o));
    o->path            = path;
    o->buf             = buf;
    o->len             = len;
    o->owns_buf        = owns_buf;
    o->text_idx        = -1;
    o->rodata_idx      = -1;
    o->data_idx        = -1;
    o->bss_idx         = -1;
    o->rela_text_idx   = -1;
    o->rela_rodata_idx = -1;
    o->rela_data_idx   = -1;
    o->symtab_idx      = -1;

    if (len < sizeof(Elf64_Ehdr)) {
        fprintf(stderr, "elflinker: %s is too small to be an ELF64 object\n", path);
        return -1;
    }

    o->eh = (const Elf64_Ehdr *)o->buf;
    if (memcmp(o->eh->e_ident, ELFMAG, SELFMAG) != 0 ||
        o->eh->e_ident[EI_CLASS] != ELFCLASS64 ||
        o->eh->e_type != ET_REL ||
        o->eh->e_machine != EM_X86_64) {
        fprintf(stderr, "elflinker: %s is not an x86_64 ELF64 ET_REL object\n", path);
        return -1;
    }

    o->shdrs    = (const Elf64_Shdr *)(o->buf + o->eh->e_shoff);
    o->shstrtab = (const char *)(o->buf + o->shdrs[o->eh->e_shstrndx].sh_offset);

    for (uint16_t i = 0; i < o->eh->e_shnum; i++) {
        const Elf64_Shdr *sh = &o->shdrs[i];
        const char *name = o->shstrtab + sh->sh_name;

        if (strcmp(name, ".text") == 0) {
            o->text_idx = i;
        } else if (strcmp(name, ".rodata") == 0) {
            o->rodata_idx = i;
        } else if (strcmp(name, ".data") == 0) {
            o->data_idx = i;
        } else if (strcmp(name, ".bss") == 0 && sh->sh_type == SHT_NOBITS) {
            o->bss_idx = i;
        } else if (strcmp(name, ".rela.text") == 0 && sh->sh_type == SHT_RELA) {
            o->rela_text_idx = i;
        } else if (strcmp(name, ".rela.rodata") == 0 && sh->sh_type == SHT_RELA) {
            o->rela_rodata_idx = i;
        } else if (strcmp(name, ".rela.data") == 0 && sh->sh_type == SHT_RELA) {
            o->rela_data_idx = i;
        } else if (sh->sh_type == SHT_SYMTAB) {
            o->symtab_idx = i;
            o->syms   = (const Elf64_Sym *)(o->buf + sh->sh_offset);
            o->nsyms  = sh->sh_size / sizeof(Elf64_Sym);
            o->strtab = (const char *)(o->buf + o->shdrs[sh->sh_link].sh_offset);
        }
    }

    if (o->symtab_idx < 0) {
        fprintf(stderr, "elflinker: %s has no symbol table\n", path);
        return -1;
    }
    return 0;
}

static int is_ar_file(const uint8_t *buf, size_t len) {
    return len >= AR_MAGIC_LEN && memcmp(buf, AR_MAGIC, AR_MAGIC_LEN) == 0;
}

static size_t parse_ar_decimal(const char *field, size_t n) {
    size_t val = 0;
    for (size_t i = 0; i < n; i++) {
        if (field[i] == ' ' || field[i] == '\0') break;
        if (field[i] < '0' || field[i] > '9') return 0;
        val = val * 10 + (size_t)(field[i] - '0');
    }
    return val;
}

static int parse_ar(const char *path, uint8_t *buf, size_t len, archive_t *ar) {
    memset(ar, 0, sizeof(*ar));
    ar->path = path;
    ar->buf  = buf;
    ar->len  = len;

    size_t off = AR_MAGIC_LEN;
    size_t cap = 0;

    while (off + AR_HDR_LEN <= len) {
        const char *hdr = (const char *)(buf + off);
        if (memcmp(hdr + 58, AR_FMAG, 2) != 0) {
            fprintf(stderr, "elflinker: corrupt ar header in %s at 0x%zx\n",
                    path, off);
            return -1;
        }

        size_t msize = parse_ar_decimal(hdr + 48, 10);
        size_t data_off = off + AR_HDR_LEN;
        if (data_off + msize > len) {
            fprintf(stderr, "elflinker: truncated ar member in %s\n", path);
            return -1;
        }

        /* Skip symbol index ("/", "/SYM64/") and GNU string table ("//") */
        int is_meta = (hdr[0] == '/' &&
                       (hdr[1] == ' ' || hdr[1] == '/' ||
                        memcmp(hdr, "/SYM64/", 7) == 0));

        if (!is_meta && msize >= sizeof(Elf64_Ehdr) &&
            memcmp(buf + data_off, ELFMAG, SELFMAG) == 0) {
            if (ar->n_members == cap) {
                size_t new_cap = (cap == 0) ? 16 : cap * 2;
                ar_member_t *grown = realloc(ar->members,
                                             new_cap * sizeof(ar_member_t));
                if (!grown) return -1;
                ar->members = grown;
                cap = new_cap;
            }
            uint8_t *copy = malloc(msize);
            if (!copy) return -1;
            memcpy(copy, buf + data_off, msize);

            ar->members[ar->n_members].name   = path;
            ar->members[ar->n_members].data   = copy;
            ar->members[ar->n_members].size   = msize;
            ar->members[ar->n_members].pulled = 0;
            ar->n_members++;
        }

        off = data_off + msize;
        if (off & 1UL) off++; /* ar members are 2-byte aligned */
    }
    return 0;
}

static uint64_t sym_section_va(const obj_t *o, uint16_t shndx) {
    if (shndx == o->text_idx)   return o->text_va;
    if (shndx == o->rodata_idx) return o->rodata_va;
    if (shndx == o->data_idx)   return o->data_va;
    if (shndx == o->bss_idx)    return o->bss_va;
    return 0;
}

static uint16_t sym_out_shndx(const obj_t *o, uint16_t shndx) {
    if (shndx == o->text_idx)   return OUT_SHN_TEXT;
    if (shndx == o->rodata_idx) return OUT_SHN_RODATA;
    if (shndx == o->data_idx)   return OUT_SHN_DATA;
    if (shndx == o->bss_idx)    return OUT_SHN_BSS;
    return OUT_SHN_NULL;
}

static int collect_globals(const obj_t *o, symtab_t *st) {
    for (size_t i = 0; i < o->nsyms; i++) {
        const Elf64_Sym *sym = &o->syms[i];
        if (ELF64_ST_BIND(sym->st_info) != STB_GLOBAL) continue;
        if (sym->st_shndx == SHN_UNDEF) continue;

        const char *name = o->strtab + sym->st_name;
        uint64_t existing = 0;
        if (symtab_lookup(st, name, &existing) == 0) {
            fprintf(stderr, "elflinker: duplicate global symbol: %s\n", name);
            return -1;
        }

        uint64_t sec_va    = sym_section_va(o, sym->st_shndx);
        uint16_t out_shndx = sym_out_shndx(o, sym->st_shndx);
        uint8_t  type      = ELF64_ST_TYPE(sym->st_info);

        if (symtab_add(st, name, sec_va + sym->st_value, sym->st_size,
                       out_shndx, type) != 0) {
            return -1;
        }
    }
    return 0;
}

static int obj_defines_sym(const obj_t *o, const char *name) {
    for (size_t i = 0; i < o->nsyms; i++) {
        const Elf64_Sym *sym = &o->syms[i];
        if (ELF64_ST_BIND(sym->st_info) != STB_GLOBAL) continue;
        if (sym->st_shndx == SHN_UNDEF) continue;
        if (strcmp(o->strtab + sym->st_name, name) == 0) return 1;
    }
    return 0;
}

static int member_satisfies_any(const obj_t *cand,
                                const obj_t *objs, size_t n_objs,
                                const symtab_t *gsyms) {
    for (size_t i = 0; i < n_objs; i++) {
        const obj_t *o = &objs[i];
        for (size_t j = 0; j < o->nsyms; j++) {
            const Elf64_Sym *sym = &o->syms[j];
            if (ELF64_ST_BIND(sym->st_info) != STB_GLOBAL) continue;
            if (sym->st_shndx != SHN_UNDEF) continue;

            const char *name = o->strtab + sym->st_name;
            uint64_t existing = 0;
            if (symtab_lookup(gsyms, name, &existing) == 0) continue;
            if (obj_defines_sym(cand, name)) return 1;
        }
    }
    return 0;
}

static int apply_rela_section(const obj_t *o, int rela_idx,
                              uint64_t target_va, uint64_t target_off,
                              uint8_t *out_img, const symtab_t *st) {
    if (rela_idx < 0) return 0;

    const Elf64_Shdr *rsh   = &o->shdrs[rela_idx];
    const Elf64_Rela *relas = (const Elf64_Rela *)(o->buf + rsh->sh_offset);
    size_t n_relas = rsh->sh_size / sizeof(Elf64_Rela);

    for (size_t i = 0; i < n_relas; i++) {
        const Elf64_Rela *r = &relas[i];
        uint32_t type   = ELF64_R_TYPE(r->r_info);
        uint32_t symidx = ELF64_R_SYM(r->r_info);
        const Elf64_Sym *sym = &o->syms[symidx];

        uint64_t S = 0;
        if (sym->st_shndx == SHN_UNDEF) {
            const char *name = o->strtab + sym->st_name;
            if (symtab_lookup(st, name, &S) != 0) {
                fprintf(stderr, "elflinker: undefined symbol: %s (in %s)\n",
                        name, o->path);
                return -1;
            }
        } else {
            S = sym_section_va(o, sym->st_shndx) + sym->st_value;
        }

        int64_t  A = r->r_addend;
        uint64_t P = target_va + r->r_offset;

        if (type == R_X86_64_PC32 || type == R_X86_64_PLT32) {
            int64_t val = (int64_t)S + A - (int64_t)P;
            if (val < INT32_MIN || val > INT32_MAX) {
                fprintf(stderr, "elflinker: PC32 relocation overflow in %s\n",
                        o->path);
                return -1;
            }
            int32_t v32 = (int32_t)val;
            memcpy(out_img + target_off + r->r_offset, &v32, sizeof(v32));
        } else if (type == R_X86_64_64) {
            uint64_t val = (uint64_t)((int64_t)S + A);
            memcpy(out_img + target_off + r->r_offset, &val, sizeof(val));
        } else {
            fprintf(stderr, "elflinker: unsupported relocation type %u in %s\n",
                    type, o->path);
            return -1;
        }
    }
    return 0;
}

static void free_objs(obj_t *objs, size_t n_objs) {
    if (!objs) return;
    for (size_t i = 0; i < n_objs; i++) {
        if (objs[i].owns_buf) {
            free(objs[i].buf);
        }
    }
    free(objs);
}

static void free_archives(archive_t *ars, size_t n_ars) {
    if (!ars) return;
    for (size_t i = 0; i < n_ars; i++) {
        for (size_t m = 0; m < ars[i].n_members; m++) {
            if (!ars[i].members[m].pulled) {
                free(ars[i].members[m].data);
            }
        }
        free(ars[i].members);
        free(ars[i].buf);
    }
    free(ars);
}

int main(int argc, char *argv[]) {
    int rc = 1;
    const char *out_path = "a.out";
    const char **in_paths = calloc((size_t)argc, sizeof(char *));
    if (!in_paths) return 1;

    obj_t     *objs         = NULL;
    size_t     n_objs       = 0, cap_objs = 0;
    archive_t *ars          = NULL;
    size_t     n_ars        = 0, cap_ars  = 0;
    symtab_t   gsyms        = { 0 };
    buf_t      symtab_buf   = { 0 };
    buf_t      strtab_buf   = { 0 };
    buf_t      shstrtab_buf = { 0 };
    uint8_t   *out          = NULL;

    size_t n_inputs = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-o") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "elflinker: -o requires an output path\n");
                goto cleanup;
            }
            out_path = argv[++i];
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            fprintf(stderr, "Usage: %s <obj1.o|lib.a> [...] [-o <out_exec>]\n",
                    argv[0]);
            rc = 0;
            goto cleanup;
        } else {
            in_paths[n_inputs++] = argv[i];
        }
    }

    if (n_inputs == 0) {
        fprintf(stderr, "Usage: %s <obj1.o|lib.a> [...] [-o <out_exec>]\n",
                argv[0]);
        goto cleanup;
    }

    /* Classify inputs into standalone .o objects and .a archives */
    for (size_t i = 0; i < n_inputs; i++) {
        size_t flen = 0;
        uint8_t *fbuf = read_file(in_paths[i], &flen);
        if (!fbuf) {
            fprintf(stderr, "elflinker: cannot read %s\n", in_paths[i]);
            goto cleanup;
        }

        if (is_ar_file(fbuf, flen)) {
            if (n_ars == cap_ars) {
                size_t new_cap = (cap_ars == 0) ? 8 : cap_ars * 2;
                archive_t *grown = realloc(ars, new_cap * sizeof(archive_t));
                if (!grown) { free(fbuf); goto cleanup; }
                ars = grown;
                cap_ars = new_cap;
            }
            if (parse_ar(in_paths[i], fbuf, flen, &ars[n_ars]) != 0) {
                free(fbuf);
                goto cleanup;
            }
            n_ars++;
        } else {
            if (n_objs == cap_objs) {
                size_t new_cap = (cap_objs == 0) ? 16 : cap_objs * 2;
                obj_t *grown = realloc(objs, new_cap * sizeof(obj_t));
                if (!grown) { free(fbuf); goto cleanup; }
                objs = grown;
                cap_objs = new_cap;
            }
            if (parse_obj_mem(in_paths[i], fbuf, flen, 1, &objs[n_objs]) != 0) {
                free(fbuf);
                goto cleanup;
            }
            n_objs++;
        }
    }

    /* Seed symtab_t with explicit .o objects, then pull needed .a members */
    for (size_t i = 0; i < n_objs; i++) {
        if (collect_globals(&objs[i], &gsyms) != 0) goto cleanup;
    }

    int progress = 1;
    while (progress && n_ars > 0) {
        progress = 0;
        for (size_t a = 0; a < n_ars; a++) {
            for (size_t m = 0; m < ars[a].n_members; m++) {
                ar_member_t *mem = &ars[a].members[m];
                if (mem->pulled) continue;

                obj_t cand;
                if (parse_obj_mem(mem->name, mem->data, mem->size, 1, &cand) != 0) {
                    goto cleanup;
                }

                if (member_satisfies_any(&cand, objs, n_objs, &gsyms)) {
                    if (n_objs == cap_objs) {
                        size_t new_cap = (cap_objs == 0) ? 16 : cap_objs * 2;
                        obj_t *grown = realloc(objs, new_cap * sizeof(obj_t));
                        if (!grown) goto cleanup;
                        objs = grown;
                        cap_objs = new_cap;
                    }
                    objs[n_objs] = cand;
                    if (collect_globals(&objs[n_objs], &gsyms) != 0) goto cleanup;
                    n_objs++;
                    mem->pulled = 1;
                    progress = 1;
                }
            }
        }
    }

    /* Segment 0 (PF_R | PF_X): headers + .text + .rodata */
    uint64_t rx_cursor = TEXT_OFF;
    uint64_t text_off0 = rx_cursor;
    for (size_t i = 0; i < n_objs; i++) {
        if (objs[i].text_idx >= 0) {
            rx_cursor = align_up(rx_cursor, 16);
            objs[i].text_off = rx_cursor;
            objs[i].text_va  = BASE_ADDR + rx_cursor;
            rx_cursor += objs[i].shdrs[objs[i].text_idx].sh_size;
        }
    }
    uint64_t text_sz = rx_cursor - text_off0;

    uint64_t rodata_off0 = rx_cursor;
    for (size_t i = 0; i < n_objs; i++) {
        if (objs[i].rodata_idx >= 0) {
            rx_cursor = align_up(rx_cursor, 16);
            objs[i].rodata_off = rx_cursor;
            objs[i].rodata_va  = BASE_ADDR + rx_cursor;
            rx_cursor += objs[i].shdrs[objs[i].rodata_idx].sh_size;
        }
    }
    uint64_t rodata_sz = rx_cursor - rodata_off0;
    uint64_t rx_filesz = rx_cursor;

    /* Segment 1 (PF_R | PF_W): page-aligned .data (file-backed) + .bss (zeroed) */
    uint64_t rw_off    = align_up(rx_filesz, PAGE_SIZE);
    uint64_t rw_va     = BASE_ADDR + rw_off;
    uint64_t rw_cursor = rw_off;

    uint64_t data_off0 = rw_cursor;
    for (size_t i = 0; i < n_objs; i++) {
        if (objs[i].data_idx >= 0) {
            rw_cursor = align_up(rw_cursor, 16);
            objs[i].data_off = rw_cursor;
            objs[i].data_va  = BASE_ADDR + rw_cursor;
            rw_cursor += objs[i].shdrs[objs[i].data_idx].sh_size;
        }
    }
    uint64_t data_sz         = rw_cursor - data_off0;
    uint64_t rw_filesz       = rw_cursor - rw_off;
    uint64_t total_load_size = rw_cursor;

    uint64_t bss_off0   = rw_cursor;
    uint64_t bss_cursor = rw_cursor;
    for (size_t i = 0; i < n_objs; i++) {
        if (objs[i].bss_idx >= 0) {
            bss_cursor = align_up(bss_cursor, 16);
            objs[i].bss_va = BASE_ADDR + bss_cursor;
            bss_cursor += objs[i].shdrs[objs[i].bss_idx].sh_size;
        }
    }
    uint64_t bss_sz   = bss_cursor - bss_off0;
    uint64_t rw_memsz = bss_cursor - rw_off;

    /* Re-collect final virtual addresses now that section layout is fixed */
    symtab_free(&gsyms);
    for (size_t i = 0; i < n_objs; i++) {
        if (collect_globals(&objs[i], &gsyms) != 0) goto cleanup;
    }

    uint64_t entry = 0;
    if (symtab_lookup(&gsyms, "_start", &entry) != 0) {
        fprintf(stderr, "elflinker: missing _start entry symbol\n");
        goto cleanup;
    }

    /* Build .symtab, .strtab, and .shstrtab (non-alloc metadata sections) */
    Elf64_Sym null_sym;
    memset(&null_sym, 0, sizeof(null_sym));
    if (buf_append(&symtab_buf, &null_sym, sizeof(null_sym)) != 0 ||
        buf_add_str(&strtab_buf, "", NULL) != 0) {
        goto cleanup;
    }

    for (size_t i = 0; i < gsyms.len; i++) {
        uint32_t name_off = 0;
        if (buf_add_str(&strtab_buf, gsyms.items[i].name, &name_off) != 0) {
            goto cleanup;
        }

        Elf64_Sym s;
        memset(&s, 0, sizeof(s));
        s.st_name  = name_off;
        s.st_info  = ELF64_ST_INFO(STB_GLOBAL, gsyms.items[i].type);
        s.st_other = STV_DEFAULT;
        s.st_shndx = gsyms.items[i].out_shndx;
        s.st_value = gsyms.items[i].addr;
        s.st_size  = gsyms.items[i].size;

        if (buf_append(&symtab_buf, &s, sizeof(s)) != 0) {
            goto cleanup;
        }
    }

    uint32_t shname_text = 0, shname_rodata = 0, shname_data = 0, shname_bss = 0;
    uint32_t shname_symtab = 0, shname_strtab = 0, shname_shstrtab = 0;
    if (buf_add_str(&shstrtab_buf, "", NULL) != 0 ||
        buf_add_str(&shstrtab_buf, ".text", &shname_text) != 0 ||
        buf_add_str(&shstrtab_buf, ".rodata", &shname_rodata) != 0 ||
        buf_add_str(&shstrtab_buf, ".data", &shname_data) != 0 ||
        buf_add_str(&shstrtab_buf, ".bss", &shname_bss) != 0 ||
        buf_add_str(&shstrtab_buf, ".symtab", &shname_symtab) != 0 ||
        buf_add_str(&shstrtab_buf, ".strtab", &shname_strtab) != 0 ||
        buf_add_str(&shstrtab_buf, ".shstrtab", &shname_shstrtab) != 0) {
        goto cleanup;
    }

    /* Lay out metadata sections & section header table after loadable data */
    uint64_t symtab_off      = align_up(total_load_size, 8);
    uint64_t strtab_off      = symtab_off + symtab_buf.len;
    uint64_t shstrtab_off    = strtab_off + strtab_buf.len;
    uint64_t shdrs_off       = align_up(shstrtab_off + shstrtab_buf.len, 8);
    uint64_t total_file_size = shdrs_off + (OUT_SHN_COUNT * sizeof(Elf64_Shdr));

    out = calloc(1, (size_t)total_file_size);
    if (!out) goto cleanup;

    /* Copy .text, .rodata, .data into loadable segments */
    for (size_t i = 0; i < n_objs; i++) {
        if (objs[i].text_idx >= 0) {
            const Elf64_Shdr *sh = &objs[i].shdrs[objs[i].text_idx];
            memcpy(out + objs[i].text_off, objs[i].buf + sh->sh_offset, sh->sh_size);
        }
        if (objs[i].rodata_idx >= 0) {
            const Elf64_Shdr *sh = &objs[i].shdrs[objs[i].rodata_idx];
            memcpy(out + objs[i].rodata_off, objs[i].buf + sh->sh_offset, sh->sh_size);
        }
        if (objs[i].data_idx >= 0) {
            const Elf64_Shdr *sh = &objs[i].shdrs[objs[i].data_idx];
            memcpy(out + objs[i].data_off, objs[i].buf + sh->sh_offset, sh->sh_size);
        }
    }

    /* Apply relocations across .text, .rodata, and .data */
    for (size_t i = 0; i < n_objs; i++) {
        if (apply_rela_section(&objs[i], objs[i].rela_text_idx,
                               objs[i].text_va, objs[i].text_off,
                               out, &gsyms) != 0 ||
            apply_rela_section(&objs[i], objs[i].rela_rodata_idx,
                               objs[i].rodata_va, objs[i].rodata_off,
                               out, &gsyms) != 0 ||
            apply_rela_section(&objs[i], objs[i].rela_data_idx,
                               objs[i].data_va, objs[i].data_off,
                               out, &gsyms) != 0) {
            goto cleanup;
        }
    }

    /* Copy .symtab, .strtab, .shstrtab */
    memcpy(out + symtab_off,   symtab_buf.data,   symtab_buf.len);
    memcpy(out + strtab_off,   strtab_buf.data,   strtab_buf.len);
    memcpy(out + shstrtab_off, shstrtab_buf.data, shstrtab_buf.len);

    /* Populate section header table */
    Elf64_Shdr sh[OUT_SHN_COUNT];
    memset(sh, 0, sizeof(sh));

    sh[OUT_SHN_TEXT].sh_name      = shname_text;
    sh[OUT_SHN_TEXT].sh_type      = SHT_PROGBITS;
    sh[OUT_SHN_TEXT].sh_flags     = SHF_ALLOC | SHF_EXECINSTR;
    sh[OUT_SHN_TEXT].sh_addr      = BASE_ADDR + text_off0;
    sh[OUT_SHN_TEXT].sh_offset    = text_off0;
    sh[OUT_SHN_TEXT].sh_size      = text_sz;
    sh[OUT_SHN_TEXT].sh_addralign = 16;

    sh[OUT_SHN_RODATA].sh_name      = shname_rodata;
    sh[OUT_SHN_RODATA].sh_type      = SHT_PROGBITS;
    sh[OUT_SHN_RODATA].sh_flags     = SHF_ALLOC;
    sh[OUT_SHN_RODATA].sh_addr      = BASE_ADDR + rodata_off0;
    sh[OUT_SHN_RODATA].sh_offset    = rodata_off0;
    sh[OUT_SHN_RODATA].sh_size      = rodata_sz;
    sh[OUT_SHN_RODATA].sh_addralign = 16;

    sh[OUT_SHN_DATA].sh_name      = shname_data;
    sh[OUT_SHN_DATA].sh_type      = SHT_PROGBITS;
    sh[OUT_SHN_DATA].sh_flags     = SHF_ALLOC | SHF_WRITE;
    sh[OUT_SHN_DATA].sh_addr      = BASE_ADDR + data_off0;
    sh[OUT_SHN_DATA].sh_offset    = data_off0;
    sh[OUT_SHN_DATA].sh_size      = data_sz;
    sh[OUT_SHN_DATA].sh_addralign = 16;

    sh[OUT_SHN_BSS].sh_name      = shname_bss;
    sh[OUT_SHN_BSS].sh_type      = SHT_NOBITS;
    sh[OUT_SHN_BSS].sh_flags     = SHF_ALLOC | SHF_WRITE;
    sh[OUT_SHN_BSS].sh_addr      = BASE_ADDR + bss_off0;
    sh[OUT_SHN_BSS].sh_offset    = bss_off0;
    sh[OUT_SHN_BSS].sh_size      = bss_sz;
    sh[OUT_SHN_BSS].sh_addralign = 16;

    sh[OUT_SHN_SYMTAB].sh_name      = shname_symtab;
    sh[OUT_SHN_SYMTAB].sh_type      = SHT_SYMTAB;
    sh[OUT_SHN_SYMTAB].sh_offset    = symtab_off;
    sh[OUT_SHN_SYMTAB].sh_size      = symtab_buf.len;
    sh[OUT_SHN_SYMTAB].sh_link      = OUT_SHN_STRTAB;
    sh[OUT_SHN_SYMTAB].sh_info      = 1; /* first non-local (global) symbol */
    sh[OUT_SHN_SYMTAB].sh_addralign = 8;
    sh[OUT_SHN_SYMTAB].sh_entsize   = sizeof(Elf64_Sym);

    sh[OUT_SHN_STRTAB].sh_name      = shname_strtab;
    sh[OUT_SHN_STRTAB].sh_type      = SHT_STRTAB;
    sh[OUT_SHN_STRTAB].sh_offset    = strtab_off;
    sh[OUT_SHN_STRTAB].sh_size      = strtab_buf.len;
    sh[OUT_SHN_STRTAB].sh_addralign = 1;

    sh[OUT_SHN_SHSTRTAB].sh_name      = shname_shstrtab;
    sh[OUT_SHN_SHSTRTAB].sh_type      = SHT_STRTAB;
    sh[OUT_SHN_SHSTRTAB].sh_offset    = shstrtab_off;
    sh[OUT_SHN_SHSTRTAB].sh_size      = shstrtab_buf.len;
    sh[OUT_SHN_SHSTRTAB].sh_addralign = 1;

    memcpy(out + shdrs_off, sh, sizeof(sh));

    /* Populate ELF64 header & two PT_LOAD program headers (R+X and R+W) */
    Elf64_Ehdr eh;
    memset(&eh, 0, sizeof(eh));
    memcpy(eh.e_ident, ELFMAG, SELFMAG);
    eh.e_ident[EI_CLASS]   = ELFCLASS64;
    eh.e_ident[EI_DATA]    = ELFDATA2LSB;
    eh.e_ident[EI_VERSION] = EV_CURRENT;
    eh.e_type      = ET_EXEC;
    eh.e_machine   = EM_X86_64;
    eh.e_version   = EV_CURRENT;
    eh.e_entry     = entry;
    eh.e_phoff     = sizeof(Elf64_Ehdr);
    eh.e_shoff     = shdrs_off;
    eh.e_ehsize    = sizeof(Elf64_Ehdr);
    eh.e_phentsize = sizeof(Elf64_Phdr);
    eh.e_phnum     = 2;
    eh.e_shentsize = sizeof(Elf64_Shdr);
    eh.e_shnum     = OUT_SHN_COUNT;
    eh.e_shstrndx  = OUT_SHN_SHSTRTAB;

    Elf64_Phdr ph[2];
    memset(ph, 0, sizeof(ph));

    /* PT_LOAD[0]: Read + Execute (headers, .text, .rodata) */
    ph[0].p_type   = PT_LOAD;
    ph[0].p_flags  = PF_R | PF_X;
    ph[0].p_offset = 0;
    ph[0].p_vaddr  = BASE_ADDR;
    ph[0].p_paddr  = BASE_ADDR;
    ph[0].p_filesz = rx_filesz;
    ph[0].p_memsz  = rx_filesz;
    ph[0].p_align  = PAGE_SIZE;

    /* PT_LOAD[1]: Read + Write (.data + .bss) */
    ph[1].p_type   = PT_LOAD;
    ph[1].p_flags  = PF_R | PF_W;
    ph[1].p_offset = rw_off;
    ph[1].p_vaddr  = rw_va;
    ph[1].p_paddr  = rw_va;
    ph[1].p_filesz = rw_filesz;
    ph[1].p_memsz  = rw_memsz;
    ph[1].p_align  = PAGE_SIZE;

    memcpy(out, &eh, sizeof(eh));
    memcpy(out + sizeof(eh), ph, sizeof(ph));

    int out_fd = open(out_path, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (out_fd < 0) {
        perror("open(out)");
        goto cleanup;
    }
    if (write(out_fd, out, (size_t)total_file_size) != (ssize_t)total_file_size) {
        perror("write(out)");
        close(out_fd);
        goto cleanup;
    }
    close(out_fd);

    printf("elflinker: linked %zu object(s) -> %s (%zu bytes, %zu globals, entry=0x%lx)\n",
           n_objs, out_path, (size_t)total_file_size, gsyms.len,
           (unsigned long)entry);
    rc = 0;

cleanup:
    free(out);
    buf_free(&symtab_buf);
    buf_free(&strtab_buf);
    buf_free(&shstrtab_buf);
    symtab_free(&gsyms);
    free_objs(objs, n_objs);
    free_archives(ars, n_ars);
    free(in_paths);
    return rc;
}