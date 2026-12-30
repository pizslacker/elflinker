# elflinker

A minimal, zero-dependency C99 static ELF64 linker for x86_64 Linux.

It merges one or more relocatable object files (`ET_REL`) and static archives (`.a`), resolves global symbols via a dynamically growing symbol table, separates `.text`/`.rodata` (`R+X`) and `.data`/`.bss` (`R+W`) into page-aligned `PT_LOAD` segments, applies `R_X86_64_PC32`, `R_X86_64_PLT32`, and `R_X86_64_64` relocations, and emits a runnable `ET_EXEC` binary complete with `.symtab`, `.strtab`, and `.shstrtab` metadata for `nm` and `objdump`.

### Usage
```
./elflinker <obj1.o> [obj2.o ...] [-o <out_exec>]
```
- `-o <out_exec>`: Output path for the linked ET_EXEC binary (defaults to a.out).
- `-h`, `--help`: Print usage information and exit.

## Project Structure

```text
elflinker/
├── .github/
│   └── workflows/
│       └── main.yml       # GitHub Actions CI (GCC + Clang matrix, all ASan/UBSan tests)
├── src/
│   └── elflinker.c        # ET_REL/ar parser, dynamic symtab, relocator, ET_EXEC emitter
├── tests/
│   ├── a.S                # Entry point (_start) calling across object boundaries
│   ├── b.S                # Target routine using RIP-relative addressing
│   ├── c.S                # .bss buffer and R_X86_64_64 pointers in .data
│   ├── d.S                # .section .rodata string and routine dereferencing R_X86_64_64
│   └── test_symtab.c      # Standalone unit test for symtab_t growth and duplicate checks
├── elflinker.1            # groff manual page
├── Makefile               # C99 build, debug, test targets, run, install, uninstall
└── README.md              # Project overview and usage
```

## New Memory & File Laoyout

| Segment	| Flags	| Virtual Address	| Contents |
| :--- | :---: | :---: | :---: | :--- |
| `PT_LOAD[0]`	| `PF_R / PF_X`	| `0x400000`	| `Elf64_Ehdr, 2 × Elf64_Phdr, .text, .rodata` |
| `PT_LOAD[1]`	| `PF_R / PF_W`	| Page-aligned after `PT_LOAD[0]``	| File-backed merged `.data` + zero-initialized `.bss` (`p_memsz` > `p_filesz`) |
| Metadata | _(non-alloc)_ |	—	| `.symtab`, `.strtab`, `.shstrtab`, and 8-entry section header table |

## Build, Test & Run

Requires gcc (or clang), binutils (as), and make on x86_64 Linux.
```bash
# Release build
make

# Debug build with ASan + UBSan
make debug

# Assemble tests/a.S and tests/b.S, link them into tests/linked_hello, and execute it
make run

# Install binary to /usr/local/bin (override with PREFIX or DESTDIR)
sudo make install

# Remove build artifacts
make clean
```

The resulting executable runs directly on x86_64 Linux or through elfload:
```bash
./tests/linked_hello
../elfload/elfload ./tests/linked_hello
```

### How It Works

1. **Parse inputs & archives**: Classifies inputs into standalone ET_REL object files and standard ar archives (`!<arch>\n`), skipping `/`, `//`, and `/SYM64/` metadata members. Archive members are copied into aligned heap buffers before ELF parsing.
2. **Demand-pull resolution**: Seeds `symtab_t` with explicit `.o` globals and loops over archive members, pulling in only those that satisfy currently undefined symbols (handling transitive dependencies automatically).
3. **Assign addresses**: Places merged `.text`/`.rodata` into `PT_LOAD[0]` (`PF_R` | `PF_X`) and `.data`/`.bss` into `PT_LOAD[1]` (`PF_R` | `PF_W`), aligning each section to 16 bytes, then resolves final virtual addresses and `_start`.
4. **Apply relocations**: Evaluates `(S + A) - P` for `R_X86_64_PC32` and `R_X86_64_PLT32` (with signed 32-bit overflow checking) and `S + A` for `R_X86_64_64` across `.rela.text`, `.rela.rodata`, and `.rela.data`.
5. **Emit executable**: Writes the `Elf64_Ehdr`, two `Elf64_Phdr` entries, patched section bytes, `.symtab`, `.strtab`, `.shstrtab`, and the section header table with mode `0755`.


## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

Copyright (C) k!M/pizslacker 2026
