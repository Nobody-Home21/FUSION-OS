.section .text.start,"ax",@progbits
.global _start
.type _start,@function
.extern main
_start:
    xor %rbp, %rbp
    mov (%rsp), %rdi
    lea 8(%rsp), %rsi
    and $-16, %rsp
    call main
    mov %eax, %edi
    mov $60, %eax
    syscall
1:
    hlt
    jmp 1b
.size _start, .-_start
