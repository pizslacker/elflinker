#!/usr/bin/env bash
gcc -std=c99 -O2 -Wall -Wextra -Wpedantic -o elflinker src/elflinker.c

# a.S calls print_msg (defined in b.S) and exits
cat <<'EOF' > a.S
.global _start
.text
_start:
    call print_msg
    mov $60, %rax
    xor %rdi, %rdi
    syscall
EOF

# b.S defines print_msg using RIP-relative msg(%rip) -> R_X86_64_PC32
cat <<'EOF' > b.S
.global print_msg
.data
msg: .ascii "linked by elflinker!\n"
.text
print_msg:
    mov $1, %rax
    mov $1, %rdi
    lea msg(%rip), %rsi
    mov $21, %rdx
    syscall
    ret
EOF

as -o a.o a.S && as -o b.o b.S
./elflinker a.o b.o linked_hello
./linked_hello                    # Run directly on Linux
../elfload/elfload ./linked_hello # Run through your own elfload!
