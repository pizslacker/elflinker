.global print_ro_and_bss
.global ro_msg

.section .rodata
.align 16
ro_msg:
    .ascii "rodata + bss + R_X86_64_64 ok!\n"
ro_msg_end:
    .equ ro_msg_len, ro_msg_end - ro_msg

.text
print_ro_and_bss:
    # Copy ro_msg bytes into bss_buf using the relocated 64-bit msg_ptr
    mov msg_ptr(%rip), %rsi
    lea bss_buf(%rip), %rdi
    mov $ro_msg_len, %rcx
    rep movsb

    # Print directly from .bss to prove both .rodata and .bss worked
    mov $1, %rax              # sys_write
    mov $1, %rdi              # stdout
    lea bss_buf(%rip), %rsi
    mov $ro_msg_len, %rdx
    syscall
    ret
