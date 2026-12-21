.global _start
.text
_start:
    call print_msg
    mov $60, %rax
    xor %rdi, %rdi
    syscall
