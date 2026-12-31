.intel_syntax noprefix
.section .text
.global evm_bn254_add, evm_bn254_mul

# EIP-196: right-pad short input with zeroes, ignore surplus bytes. Return
# 0 on success, 14 on invalid coordinates. Outputs are canonical BE bytes.
evm_bn254_add:
    push r12
    push r13
    push r14
    sub rsp, 352
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov rdi, rsp
    xor eax, eax
    mov ecx, 44
    rep stosq
    mov rcx, r13
    cmp rcx, 128
    mov eax, 128
    cmova rcx, rax
    mov rsi, r12
    mov rdi, rsp
    rep movsb
    mov rdi, rsp
    lea rsi, [rsp+128]
    call bn_g1_decode
    test rax, rax
    jnz .bna_done
    lea rdi, [rsp+64]
    lea rsi, [rsp+224]
    call bn_g1_decode
    test rax, rax
    jnz .bna_done
    xor eax, eax
    mov ecx, 8
    lea rsi, [rsp+128]
.bna_finite:
    or rax, [rsi]
    add rsi, 8
    dec ecx
    jnz .bna_finite
    test rax, rax
    jz .bna_sum
    lea rsi, [rip+bn_one]
    lea rdi, [rsp+192]
    mov ecx, 4
    rep movsq
.bna_sum:
    lea rdi, [rsp+128]
    lea rsi, [rsp+224]
    mov rdx, rdi
    call bn_g1_add_mixed
    lea rdi, [rsp+128]
    mov rsi, r14
    call bn_g1_encode
    xor eax, eax
.bna_done:
    add rsp, 352
    pop r14
    pop r13
    pop r12
    ret

evm_bn254_mul:
    push r12
    push r13
    push r14
    sub rsp, 288
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov rdi, rsp
    xor eax, eax
    mov ecx, 36
    rep stosq
    mov rcx, r13
    cmp rcx, 96
    mov eax, 96
    cmova rcx, rax
    mov rsi, r12
    mov rdi, rsp
    rep movsb
    mov rdi, rsp
    lea rsi, [rsp+96]
    call bn_g1_decode
    test rax, rax
    jnz .bnm_done
    xor ecx, ecx
.bnm_scalar:
    mov rax, [rsp+64+rcx]
    bswap rax
    mov edx, 24
    sub edx, ecx
    mov [rsp+160+rdx], rax
    add ecx, 8
    cmp ecx, 32
    jb .bnm_scalar
    lea rdi, [rsp+96]
    lea rsi, [rsp+160]
    lea rdx, [rsp+192]
    call bn_g1_mul
    lea rdi, [rsp+192]
    mov rsi, r14
    call bn_g1_encode
    xor eax, eax
.bnm_done:
    add rsp, 288
    pop r14
    pop r13
    pop r12
    ret

.section .note.GNU-stack,"",@progbits
