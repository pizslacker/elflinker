# elflinker

A minimal, zero-dependency C99 static ELF64 linker for x86_64 Linux.

It merges two relocatable (/segmented) object files (`ET_REL`,`*.o`), resolves global symbols, applies `R_X86_64_PC32` and `R_X86_64_PLT32` relocations, and emits a runnable `ET_EXEC` binary.

### Usage
```
./elflinker <obj1.o> [obj2.o ...] [-o <out_exec>]
```
- `-o <out_exec>`: Output path for the linked ET_EXEC binary (defaults to a.out).
- `-h`, `--help`: Print usage information and exit.

### Segment Layout

| Segment	| Flags	| Virtual Address	| Contents |
| :--- | :---: | :---: | :--- |
| `PT_LOAD[0]`	| `PF_R` / `PF_X`	| `0x400000`	| `Elf64_Ehdr`, `2 × Elf64_Phdr`, merged `.text` (at `0x401000`), merged `.rodata` |
| `PT_LOAD[1]`	| `PF_R` / `PF_W`	| Page-aligned after `PT_LOAD[0]`	| File-backed merged `.data` + zero-initialized `.bss` (`p_memsz > p_filesz`) |

## Project Structure

```text
elflinker/
├── .github/
│   └── workflows/
│       └── main.yml       # GitHub Actions CI (GCC + Clang matrix, make test, make run)
├── src/
│   └── elflinker.c        # ET_REL parser, dynamic symbol table, relocator, ET_EXEC emitter
├── tests/
│   ├── a.S                # Entry point (_start) calling across object boundaries
│   ├── b.S                # Target routine using RIP-relative addressing
│   ├── c.S                # .bss buffer and R_X86_64_64 pointers in .data
│   └── d.S                # .section .rodata string and routine dereferencing R_X86_64_64
├── elflinker.1            # groff manual page
├── Makefile               # C99 build, debug, test, test-segments, run, install, uninstall
└── README.md              # Project overview and usage
```

## New Memory & File Laoyout

| Segment	| Flags	| Virtual Address	| File Offset	| Contents
| :--- | :---: | :---: | :---: | ---: |
| `PT_LOAD[0]`	| `PF_R / PF_X`	| `0x400000`	| `0x0000`	| `Elf64_Ehdr, 2 × Elf64_Phdr, .text, .rodata` |
| `PT_LOAD[1]`	| `PF_R / PF_W`	| `align_up(rx_end, 0x1000)`	| `align_up(rx_end_off, 0x1000)`	| `.data` (file-backed) + `.bss` (`p_memsz` > `p_filesz`, zeroed by the kernel / `elfload`) |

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

1. **Parse inputs**: Reads both ET_REL object files and locates .text, .data, .rela.text, SHT_SYMTAB, and SHT_STRTAB sections.
2. **Assign addresses**: Places merged .text and .data sections at 16-byte aligned offsets inside a single PT_LOAD segment starting at 0x400000 (with code at 0x401000).
3. **Resolve symbols**: Collects all defined STB_GLOBAL symbols, rejects duplicates, and locates _start for e_entry.
4. **Apply relocations**: Evaluates (S + A) - P for R_X86_64_PC32 and R_X86_64_PLT32 entries in .rela.text, checking for signed 32-bit overflow.
5. **Emit executable**: Writes the Elf64_Ehdr, single Elf64_Phdr, zero-padded header region, and patched section bytes with mode 0755.


## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

Copyright (C) k!M/pizslacker 2026
