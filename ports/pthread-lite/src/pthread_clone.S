.text
.globl dos_pthread_clone_start
.type dos_pthread_clone_start,@function
# long dos_pthread_clone_start(flags, child_stack, tid_address, tls,
#                              child_entry, tcb)
# SysV: rdi, rsi, rdx, rcx, r8, r9
# The child resumes after SYSCALL on its independent user stack. r12/r13 are
# deliberately used because the DefenderOS clone frame preserves nonvolatile
# registers across the synthetic child context.
dos_pthread_clone_start:
    pushq %r12
    pushq %r13
    movq %r9, %r12
    movq %r8, %r13
    movq %rdx, %r10
    movq %rcx, %r8
    movq $56, %rax
    syscall
    testq %rax, %rax
    jz .Lchild
    popq %r13
    popq %r12
    ret
.Lchild:
    movq %r12, %rdi
    call *%r13
    movq %rax, %rdi
    movq $60, %rax
    syscall
.Lhalt:
    hlt
    jmp .Lhalt
.size dos_pthread_clone_start, .-dos_pthread_clone_start
.section .note.GNU-stack,"",@progbits
