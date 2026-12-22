.global _start
.global bss_buf
.global fn_ptr
.global msg_ptr

.bss
.align 16
bss_buf:
    .skip 64

.data
.align 8
fn_ptr:
    .quad print_ro_and_bss    # R_X86_64_64 -> function in tests/d.S
msg_ptr:
    .quad ro_msg              # R_X86_64_64 -> .rodata symbol in tests/d.S

.text
_start:
    # Call through the relocated 64-bit function pointer in .data
    mov fn_ptr(%rip), %rax
    call *%rax

    # Write the message length into .bss to verify R+W permissions
    lea bss_buf(%rip), %rbx
    movq $0x42, (%rbx)

    mov $60, %rax
    xor %rdi, %rdi
    syscall
