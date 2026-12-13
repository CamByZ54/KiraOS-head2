/*
 * KiraOS Freestanding x86-64 Kernel Entry Point
 * Sets up aligned kernel boot stack, zeroes .bss, and enters kira_kmain(bootinfo).
 */

.section .text.boot, "ax", @progbits
.global _start
.type _start, @function

_start:
    cli
    cld

    /* Preserve bootloader-supplied kira_bootinfo_t* in callee-saved %r12 */
    movq %rdi, %r12

    /* Switch to dedicated 16-byte aligned kernel boot stack */
    leaq __kira_boot_stack_top(%rip), %rsp
    andq $-16, %rsp
    xorq %rbp, %rbp

    /* Zero .bss range [__bss_start, __bss_end) */
    leaq __bss_start(%rip), %rdi
    leaq __bss_end(%rip), %rcx
    subq %rdi, %rcx
    shrq $3, %rcx
    xorq %rax, %rax
    rep stosq

    /* Restore bootinfo pointer as first argument to kira_kmain */
    movq %r12, %rdi
    call kira_kmain

.Lhalt_loop:
    cli
    hlt
    jmp .Lhalt_loop

.size _start, . - _start

.section .bss
.align 16
__kira_boot_stack_bottom:
    .skip 16384
__kira_boot_stack_top:

.section .note.GNU-stack, "", @progbits
