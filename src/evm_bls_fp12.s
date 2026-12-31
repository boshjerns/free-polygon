.intel_syntax noprefix
.section .text
.global bls_fp12_mul,bls_fp12_pow,bls_fp2_mulxi,bls_fp2_divxi
# Fp12 polynomial coefficients c0..c5, each Fp2 (96 bytes), w^6=1+i.
bls_fp2_mulxi:
    push r12
    push r13
    sub rsp,56
    mov r12,rdi
    mov r13,rsi
    lea rsi,[r12+48]
    mov rdx,rsp
    call bls_fp_sub
    mov rdi,r12
    lea rsi,[r12+48]
    lea rdx,[r13+48]
    call bls_fp_add
    mov rdi,r13
    mov rsi,rsp
    mov ecx,6
    rep movsq
    add rsp,56
    pop r13
    pop r12
    ret
bls_fp2_divxi:
    push r12
    push r13
    sub rsp,104
    mov r12,rdi
    mov r13,rsi
    lea rsi,[r12+48]
    mov rdx,rsp
    call bls_fp_add
    lea rdi,[r12+48]
    mov rsi,r12
    lea rdx,[rsp+48]
    call bls_fp_sub
    mov rdi,rsp
    lea rsi,[rip+.bls_half]
    mov rdx,r13
    call bls_fp_mul
    lea rdi,[rsp+48]
    lea rsi,[rip+.bls_half]
    lea rdx,[r13+48]
    call bls_fp_mul
    add rsp,104
    pop r13
    pop r12
    ret

bls_fp12_mul:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,1160
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov rdi,rsp
    xor eax,eax
    mov ecx,132
    rep stosq
    xor ebp,ebp
.b12_i:
    xor ebx,ebx
.b12_j:
    imul rax,rbp,96
    lea rdi,[r12+rax]
    imul rax,rbx,96
    lea rsi,[r13+rax]
    lea rdx,[rsp+1056]
    call bls_fp2_mul
    lea rax,[rbp+rbx]
    imul rax,rax,96
    lea rdi,[rsp+rax]
    lea rsi,[rsp+1056]
    mov rdx,rdi
    call bls_fp2_add
    inc ebx
    cmp ebx,6
    jb .b12_j
    inc ebp
    cmp ebp,6
    jb .b12_i
    mov ebp,10
.b12_reduce:
    imul rax,rbp,96
    lea rdi,[rsp+rax]
    lea rsi,[rsp+1056]
    call bls_fp2_mulxi
    lea rax,[rbp-6]
    imul rax,rax,96
    lea rdi,[rsp+rax]
    lea rsi,[rsp+1056]
    mov rdx,rdi
    call bls_fp2_add
    dec ebp
    cmp ebp,6
    jae .b12_reduce
    mov rdi,r14
    mov rsi,rsp
    mov ecx,72
    rep movsq
    add rsp,1160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# pow(input576,LE exponent pointer,bit count,out576); exact alias is allowed.
bls_fp12_pow:
    push r12
    push r13
    push r14
    push r15
    sub rsp,1160
    mov r12,rsi
    mov r13,rcx
    mov r14,rdx
    mov rsi,rdi
    mov rdi,rsp
    mov ecx,72
    rep movsq
    xor eax,eax
    mov ecx,72
    rep stosq
    lea rdi,[rsp+576]
    lea rsi,[rip+bls_fp_one]
    mov ecx,6
    rep movsq
    test r14,r14
    jz .b12_pow_done
.b12_pow_bit:
    dec r14
    lea rdi,[rsp+576]
    mov rsi,rdi
    mov rdx,rdi
    call bls_fp12_mul
    bt [r12],r14
    jnc .b12_pow_next
    lea rdi,[rsp+576]
    mov rsi,rsp
    mov rdx,rdi
    call bls_fp12_mul
.b12_pow_next:
    test r14,r14
    jnz .b12_pow_bit
.b12_pow_done:
    mov rdi,r13
    lea rsi,[rsp+576]
    mov ecx,72
    rep movsq
    add rsp,1160
    pop r15
    pop r14
    pop r13
    pop r12
    ret

.section .rodata
.bls_half:
    .quad 0x1804000000015554,0x855000053ab00001,0x633cb57c253c276f
    .quad 0x6e22d1ec31ebb502,0xd3916126f2d14ca2,0x17fbb8571a006596
.section .note.GNU-stack,"",@progbits
