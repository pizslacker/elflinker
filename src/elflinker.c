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

#define BASE_ADDR  0x400000UL
#define PAGE_SIZE  0x1000UL
#define TEXT_OFF   0x1000UL

static uint64_t align_up(uint64_t v, uint64_t a) {
    return (v + a - 1UL) & ~(a - 1UL);
}

typedef struct {
    const char *name;
    uint64_t    addr;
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

    st->items[st->len].name = name;
    st->items[st->len].addr = addr;
    st->len++;
    return 0;
}

static uint8_t *read_file(const char *path, size_t *out_len) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return NULL;

    struct stat st;
    if (fstat(fd, &st) < 0 || st.st_size < (off_t)sizeof(Elf64_Ehdr)) {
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

static int parse_obj(const char *path, obj_t *o) {
    memset(o, 0, sizeof(*o));
    o->path            = path;
    o->text_idx        = -1;
    o->rodata_idx      = -1;
    o->data_idx        = -1;
    o->bss_idx         = -1;
    o->rela_text_idx   = -1;
    o->rela_rodata_idx = -1;
    o->rela_data_idx   = -1;
    o->symtab_idx      = -1;

    o->buf = read_file(path, &o->len);
    if (!o->buf) {
        fprintf(stderr, "elflinker: cannot read %s\n", path);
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

static uint64_t sym_section_va(const obj_t *o, uint16_t shndx) {
    if (shndx == o->text_idx)   return o->text_va;
    if (shndx == o->rodata_idx) return o->rodata_va;
    if (shndx == o->data_idx)   return o->data_va;
    if (shndx == o->bss_idx)    return o->bss_va;
    return 0;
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

        uint64_t sec_va = sym_section_va(o, sym->st_shndx);
        if (symtab_add(st, name, sec_va + sym->st_value) != 0) {
            return -1;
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
        free(objs[i].buf);
    }
    free(objs);
}

int main(int argc, char *argv[]) {
    const char *out_path = "a.out";
    const char **in_paths = calloc((size_t)argc, sizeof(char *));
    if (!in_paths) return 1;

    size_t n_objs = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-o") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "elflinker: -o requires an output path\n");
                free(in_paths);
                return 1;
            }
            out_path = argv[++i];
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            fprintf(stderr, "Usage: %s <obj1.o> [obj2.o ...] [-o <out_exec>]\n",
                    argv[0]);
            free(in_paths);
            return 0;
        } else {
            in_paths[n_objs++] = argv[i];
        }
    }

    if (n_objs == 0) {
        fprintf(stderr, "Usage: %s <obj1.o> [obj2.o ...] [-o <out_exec>]\n",
                argv[0]);
        free(in_paths);
        return 1;
    }

    obj_t *objs = calloc(n_objs, sizeof(obj_t));
    if (!objs) {
        free(in_paths);
        return 1;
    }

    for (size_t i = 0; i < n_objs; i++) {
        if (parse_obj(in_paths[i], &objs[i]) != 0) {
            free_objs(objs, n_objs);
            free(in_paths);
            return 1;
        }
    }

    /* Segment 0 (PF_R | PF_X): headers + .text + .rodata */
    uint64_t rx_cursor = TEXT_OFF;
    for (size_t i = 0; i < n_objs; i++) {
        if (objs[i].text_idx >= 0) {
            rx_cursor = align_up(rx_cursor, 16);
            objs[i].text_off = rx_cursor;
            objs[i].text_va  = BASE_ADDR + rx_cursor;
            rx_cursor += objs[i].shdrs[objs[i].text_idx].sh_size;
        }
    }
    for (size_t i = 0; i < n_objs; i++) {
        if (objs[i].rodata_idx >= 0) {
            rx_cursor = align_up(rx_cursor, 16);
            objs[i].rodata_off = rx_cursor;
            objs[i].rodata_va  = BASE_ADDR + rx_cursor;
            rx_cursor += objs[i].shdrs[objs[i].rodata_idx].sh_size;
        }
    }
    uint64_t rx_filesz = rx_cursor;

    /* Segment 1 (PF_R | PF_W): page-aligned .data (file-backed) + .bss (zeroed) */
    uint64_t rw_off    = align_up(rx_filesz, PAGE_SIZE);
    uint64_t rw_va     = BASE_ADDR + rw_off;
    uint64_t rw_cursor = rw_off;

    for (size_t i = 0; i < n_objs; i++) {
        if (objs[i].data_idx >= 0) {
            rw_cursor = align_up(rw_cursor, 16);
            objs[i].data_off = rw_cursor;
            objs[i].data_va  = BASE_ADDR + rw_cursor;
            rw_cursor += objs[i].shdrs[objs[i].data_idx].sh_size;
        }
    }
    uint64_t rw_filesz = rw_cursor - rw_off;
    uint64_t total_file_size = rw_cursor;

    uint64_t bss_cursor = rw_cursor;
    for (size_t i = 0; i < n_objs; i++) {
        if (objs[i].bss_idx >= 0) {
            bss_cursor = align_up(bss_cursor, 16);
            objs[i].bss_va = BASE_ADDR + bss_cursor;
            bss_cursor += objs[i].shdrs[objs[i].bss_idx].sh_size;
        }
    }
    uint64_t rw_memsz = bss_cursor - rw_off;

    /* Collect global symbols & resolve _start */
    symtab_t gsyms = { 0 };
    for (size_t i = 0; i < n_objs; i++) {
        if (collect_globals(&objs[i], &gsyms) != 0) {
            symtab_free(&gsyms);
            free_objs(objs, n_objs);
            free(in_paths);
            return 1;
        }
    }

    uint64_t entry = 0;
    if (symtab_lookup(&gsyms, "_start", &entry) != 0) {
        fprintf(stderr, "elflinker: missing _start entry symbol\n");
        symtab_free(&gsyms);
        free_objs(objs, n_objs);
        free(in_paths);
        return 1;
    }

    /* Allocate file-backed output image and copy .text, .rodata, .data */
    uint8_t *out = calloc(1, (size_t)total_file_size);
    if (!out) {
        symtab_free(&gsyms);
        free_objs(objs, n_objs);
        free(in_paths);
        return 1;
    }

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
            free(out);
            symtab_free(&gsyms);
            free_objs(objs, n_objs);
            free(in_paths);
            return 1;
        }
    }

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
    eh.e_ehsize    = sizeof(Elf64_Ehdr);
    eh.e_phentsize = sizeof(Elf64_Phdr);
    eh.e_phnum     = 2;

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
        free(out);
        symtab_free(&gsyms);
        free_objs(objs, n_objs);
        free(in_paths);
        return 1;
    }
    if (write(out_fd, out, (size_t)total_file_size) != (ssize_t)total_file_size) {
        perror("write(out)");
        close(out_fd);
        free(out);
        symtab_free(&gsyms);
        free_objs(objs, n_objs);
        free(in_paths);
        return 1;
    }
    close(out_fd);

    printf("elflinker: linked %zu object(s) -> %s (%zu bytes, %zu globals, entry=0x%lx)\n",
           n_objs, out_path, (size_t)total_file_size, gsyms.len,
           (unsigned long)entry);

    symtab_free(&gsyms);
    free(out);
    free_objs(objs, n_objs);
    free(in_paths);
    return 0;
}