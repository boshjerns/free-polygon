.intel_syntax noprefix
.section .text
# Streaming exact MSM. All 256 scalar bits are accepted without range rejection.
# Every point is subgroup checked, including zero scalars and infinity partners.
# This uses bounded stack scratch and no global writable memory.
.macro BLS_MSM g,S,stride
.global bls_g\g\()_msm
bls_g\g\()_msm:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,6*\S+32
    mov r12,rdi
    mov r14,rdx
    mov r15,rsp
    test rsi,rsi
    jz .bls_msm\g\()_invalid
    mov rax,rsi
    xor edx,edx
    mov ecx,\stride
    div rcx
    test rdx,rdx
    jnz .bls_msm\g\()_invalid
    cmp rax,8192
    ja .bls_msm\g\()_resource
    mov r13,rax
    mov rdi,r15
    xor eax,eax
    mov ecx,2*\S/8
    rep stosq
.bls_msm\g\()_loop:
    mov rdi,r12
    lea rsi,[r15+2*\S]
    call bls_g\g\()_decode
    test eax,eax
    jnz .bls_msm\g\()_invalid
    lea rdi,[r15+2*\S]
    call bls_g\g\()_subgroup
    test eax,eax
    jz .bls_msm\g\()_invalid
    mov rax,[r12+128*\g+24]
    bswap rax
    mov [r15+6*\S],rax
    mov rax,[r12+128*\g+16]
    bswap rax
    mov [r15+6*\S+8],rax
    mov rax,[r12+128*\g+8]
    bswap rax
    mov [r15+6*\S+16],rax
    mov rax,[r12+128*\g]
    bswap rax
    mov [r15+6*\S+24],rax
    lea rdi,[r15+2*\S]
    lea rsi,[r15+6*\S]
    mov edx,256
    lea rcx,[r15+4*\S]
    call bls_g\g\()_mul
    mov rdi,r15
    lea rsi,[r15+4*\S]
    mov rdx,r15
    call bls_g\g\()_add
    add r12,\stride
    dec r13
    jnz .bls_msm\g\()_loop
    mov rdi,r15
    mov rsi,r14
    call bls_g\g\()_encode
    xor eax,eax
    jmp .bls_msm\g\()_return
.bls_msm\g\()_invalid:
    mov eax,14
    jmp .bls_msm\g\()_return
.bls_msm\g\()_resource:
    mov eax,68
.bls_msm\g\()_return:
    add rsp,6*\S+32
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
.endm
BLS_MSM 1,48,160
BLS_MSM 2,96,288
.section .note.GNU-stack,"",@progbits
