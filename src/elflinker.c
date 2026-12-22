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
#define TEXT_OFF   0x1000UL
#define MAX_SYMS   1024

static uint64_t align_up(uint64_t v, uint64_t a) {
    return (v + a - 1UL) & ~(a - 1UL);
}

typedef struct {
    const char *name;
    uint64_t    addr;
} gsym_t;

typedef struct {
    const char       *path;
    uint8_t          *buf;
    size_t            len;
    const Elf64_Ehdr *eh;
    const Elf64_Shdr *shdrs;
    const char       *shstrtab;

    int               text_idx;
    int               data_idx;
    int               rela_text_idx;
    int               symtab_idx;
    const char       *strtab;

    const Elf64_Sym  *syms;
    size_t            nsyms;

    uint64_t          text_va;
    uint64_t          data_va;
    uint64_t          text_off;
    uint64_t          data_off;
} obj_t;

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
    o->path = path;
    o->text_idx = o->data_idx = o->rela_text_idx = o->symtab_idx = -1;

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
        } else if (strcmp(name, ".data") == 0) {
            o->data_idx = i;
        } else if (strcmp(name, ".rela.text") == 0 && sh->sh_type == SHT_RELA) {
            o->rela_text_idx = i;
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
    if (shndx == o->text_idx) return o->text_va;
    if (shndx == o->data_idx) return o->data_va;
    return 0;
}

static int lookup_global(const gsym_t *gsyms, size_t n_gsyms,
                         const char *name, uint64_t *out_addr) {
    for (size_t i = 0; i < n_gsyms; i++) {
        if (strcmp(gsyms[i].name, name) == 0) {
            *out_addr = gsyms[i].addr;
            return 0;
        }
    }
    return -1;
}

static int collect_globals(const obj_t *o, gsym_t *gsyms, size_t *n_gsyms) {
    for (size_t i = 0; i < o->nsyms; i++) {
        const Elf64_Sym *sym = &o->syms[i];
        if (ELF64_ST_BIND(sym->st_info) != STB_GLOBAL) continue;
        if (sym->st_shndx == SHN_UNDEF) continue;

        const char *name = o->strtab + sym->st_name;
        uint64_t existing = 0;
        if (lookup_global(gsyms, *n_gsyms, name, &existing) == 0) {
            fprintf(stderr, "elflinker: duplicate global symbol: %s\n", name);
            return -1;
        }
        if (*n_gsyms >= MAX_SYMS) {
            fprintf(stderr, "elflinker: symbol table overflow\n");
            return -1;
        }

        uint64_t sec_va = sym_section_va(o, sym->st_shndx);
        gsyms[*n_gsyms].name = name;
        gsyms[*n_gsyms].addr = sec_va + sym->st_value;
        (*n_gsyms)++;
    }
    return 0;
}

static int apply_rela_text(const obj_t *o, uint8_t *out_img,
                           const gsym_t *gsyms, size_t n_gsyms) {
    if (o->rela_text_idx < 0 || o->text_idx < 0) return 0;

    const Elf64_Shdr *rsh   = &o->shdrs[o->rela_text_idx];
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
            if (lookup_global(gsyms, n_gsyms, name, &S) != 0) {
                fprintf(stderr, "elflinker: undefined symbol: %s (in %s)\n",
                        name, o->path);
                return -1;
            }
        } else {
            S = sym_section_va(o, sym->st_shndx) + sym->st_value;
        }

        int64_t  A = r->r_addend;
        uint64_t P = o->text_va + r->r_offset;

        if (type == R_X86_64_PC32 || type == R_X86_64_PLT32) {
            int64_t val = (int64_t)S + A - (int64_t)P;
            if (val < INT32_MIN || val > INT32_MAX) {
                fprintf(stderr, "elflinker: PC32 relocation overflow in %s\n",
                        o->path);
                return -1;
            }
            int32_t v32 = (int32_t)val;
            memcpy(out_img + o->text_off + r->r_offset, &v32, sizeof(v32));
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

    /* Layout: all .text sections then all .data sections, 16-byte aligned */
    uint64_t cursor = TEXT_OFF;
    for (size_t i = 0; i < n_objs; i++) {
        if (objs[i].text_idx >= 0) {
            cursor = align_up(cursor, 16);
            objs[i].text_off = cursor;
            objs[i].text_va  = BASE_ADDR + cursor;
            cursor += objs[i].shdrs[objs[i].text_idx].sh_size;
        }
    }
    for (size_t i = 0; i < n_objs; i++) {
        if (objs[i].data_idx >= 0) {
            cursor = align_up(cursor, 16);
            objs[i].data_off = cursor;
            objs[i].data_va  = BASE_ADDR + cursor;
            cursor += objs[i].shdrs[objs[i].data_idx].sh_size;
        }
    }
    size_t total_size = (size_t)cursor;

    /* Collect global symbols & resolve _start */
    gsym_t gsyms[MAX_SYMS];
    size_t n_gsyms = 0;
    for (size_t i = 0; i < n_objs; i++) {
        if (collect_globals(&objs[i], gsyms, &n_gsyms) != 0) {
            free_objs(objs, n_objs);
            free(in_paths);
            return 1;
        }
    }

    uint64_t entry = 0;
    if (lookup_global(gsyms, n_gsyms, "_start", &entry) != 0) {
        fprintf(stderr, "elflinker: missing _start entry symbol\n");
        free_objs(objs, n_objs);
        free(in_paths);
        return 1;
    }

    /* Allocate output image and copy sections */
    uint8_t *out = calloc(1, total_size);
    if (!out) {
        free_objs(objs, n_objs);
        free(in_paths);
        return 1;
    }

    for (size_t i = 0; i < n_objs; i++) {
        if (objs[i].text_idx >= 0) {
            const Elf64_Shdr *sh = &objs[i].shdrs[objs[i].text_idx];
            memcpy(out + objs[i].text_off, objs[i].buf + sh->sh_offset, sh->sh_size);
        }
        if (objs[i].data_idx >= 0) {
            const Elf64_Shdr *sh = &objs[i].shdrs[objs[i].data_idx];
            memcpy(out + objs[i].data_off, objs[i].buf + sh->sh_offset, sh->sh_size);
        }
    }

    /* Apply PC32 / PLT32 relocations across all objects */
    for (size_t i = 0; i < n_objs; i++) {
        if (apply_rela_text(&objs[i], out, gsyms, n_gsyms) != 0) {
            free(out);
            free_objs(objs, n_objs);
            free(in_paths);
            return 1;
        }
    }

    /* Populate ELF64 header & single PT_LOAD program header */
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
    eh.e_phnum     = 1;

    Elf64_Phdr ph;
    memset(&ph, 0, sizeof(ph));
    ph.p_type   = PT_LOAD;
    ph.p_flags  = PF_R | PF_W | PF_X;
    ph.p_offset = 0;
    ph.p_vaddr  = BASE_ADDR;
    ph.p_paddr  = BASE_ADDR;
    ph.p_filesz = total_size;
    ph.p_memsz  = total_size;
    ph.p_align  = 0x1000;

    memcpy(out, &eh, sizeof(eh));
    memcpy(out + sizeof(eh), &ph, sizeof(ph));

    int out_fd = open(out_path, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (out_fd < 0) {
        perror("open(out)");
        free(out);
        free_objs(objs, n_objs);
        free(in_paths);
        return 1;
    }
    if (write(out_fd, out, total_size) != (ssize_t)total_size) {
        perror("write(out)");
        close(out_fd);
        free(out);
        free_objs(objs, n_objs);
        free(in_paths);
        return 1;
    }
    close(out_fd);

    printf("elflinker: linked %zu object(s) -> %s (%zu bytes, entry=0x%lx)\n",
           n_objs, out_path, total_size, (unsigned long)entry);

    free(out);
    free_objs(objs, n_objs);
    free(in_paths);
    return 0;
}