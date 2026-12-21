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
