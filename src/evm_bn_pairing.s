.intel_syntax noprefix
.section .text
.global evm_bn254_pairing

# Full reduced Tate pairing over G1 x G2. EIP-197 specifies only the bilinear
# product-equals-one predicate; a nondegenerate reduced Tate pairing gives the
# same predicate as optimal Ate on the validated prime-order groups.
# The twist embeds (x,y) as (x*w^2,y*w^3), w^6=9+i. Vertical-line denominators
# lie in Fp6 and vanish under exponent (p^12-1)/r, so Miller numerators suffice.
# G2 curve AND subgroup validation is mandatory even when the paired G1 is 0.

# evm_bn254_pairing(input, length, output32) -> 0,14 malformed,68 work cap.
# At most 32 pairs per experimental call. Gas is checked by the wrapper first.
evm_bn254_pairing:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 1448
    mov r12, rdi
    mov r13, rdx
    mov rax, rsi
    xor edx, edx
    mov ecx, 192
    div rcx
    test rdx, rdx
    jnz .bnp_invalid
    cmp rax, 32
    ja .bnp_limit
    mov r14, rax
    mov rdi, rsp
    xor eax, eax
    mov ecx, 181
    rep stosq
    lea rsi, [rip+bn_one]
    lea rdi, [rsp+288]
    mov ecx, 4
    rep movsq
    test r14, r14
    jz .bnp_one
.bnp_pair:
    mov rdi, r12
    mov rsi, rsp
    call bn_g1_decode
    test rax, rax
    jnz .bnp_done
    lea rdi, [r12+64]
    lea rsi, [rsp+64]
    call bn_g2_decode
    test rax, rax
    jnz .bnp_done
    xor eax, eax
    mov ecx, 8
    mov rdi, rsp
.bnp_pzero:
    or rax, [rdi]
    add rdi, 8
    dec ecx
    jnz .bnp_pzero
    test rax, rax
    jz .bnp_next_pair
    xor eax, eax
    mov ecx, 16
    lea rdi, [rsp+64]
.bnp_qzero:
    or rax, [rdi]
    add rdi, 8
    dec ecx
    jnz .bnp_qzero
    test rax, rax
    jz .bnp_next_pair
    mov rsi, rsp
    lea rdi, [rsp+192]
    mov ecx, 8
    rep movsq
    lea rsi, [rip+bn_one]
    mov ecx, 4
    rep movsq
    lea rdi, [rsp+1056]
    xor eax, eax
    mov ecx, 48
    rep stosq
    lea rdi, [rsp+1056]
    lea rsi, [rip+bn_one]
    mov ecx, 4
    rep movsq
    mov ebp, 252
.bnp_miller:
    lea rdi, [rsp+192]
    lea rsi, [rsp+64]
    lea rdx, [rsp+672]
    call .bn_line_double
    lea rdi, [rsp+1056]
    mov rsi, rdi
    mov rdx, rdi
    call bn_fp12_mul
    lea rdi, [rsp+1056]
    lea rsi, [rsp+672]
    mov rdx, rdi
    call bn_fp12_mul
    lea rax, [rip+bn_order]
    bt [rax], rbp
    jnc .bnp_miller_next
    lea rdi, [rsp+192]
    mov rsi, rsp
    lea rdx, [rsp+64]
    lea rcx, [rsp+672]
    call .bn_line_add
    lea rdi, [rsp+1056]
    lea rsi, [rsp+672]
    mov rdx, rdi
    call bn_fp12_mul
.bnp_miller_next:
    dec ebp
    jns .bnp_miller
    lea rdi, [rsp+288]
    lea rsi, [rsp+1056]
    mov rdx, rdi
    call bn_fp12_mul
.bnp_next_pair:
    add r12, 192
    dec r14
    jnz .bnp_pair
    lea rdi, [rsp+288]
    lea rsi, [rip+bn_final_exponent]
    mov edx, 2790
    mov rcx, rdi
    call bn_fp12_pow
    lea rsi, [rsp+288]
    lea rdi, [rip+bn_one]
    mov ecx, 4
    repe cmpsq
    jne .bnp_zero
    xor eax, eax
    mov ecx, 44
.bnp_nonconstant:
    or rax, [rsi]
    add rsi, 8
    dec ecx
    jnz .bnp_nonconstant
    test rax, rax
    jnz .bnp_zero
.bnp_one:
    mov ebp, 1
    jmp .bnp_output
.bnp_zero:
    xor ebp, ebp
.bnp_output:
    mov rdi, r13
    xor eax, eax
    mov ecx, 4
    rep stosq
    mov [r13+31], bpl
    xor eax, eax
    jmp .bnp_done
.bnp_invalid:
    mov eax, 14
    jmp .bnp_done
.bnp_limit:
    mov eax, 68
.bnp_done:
    add rsp, 1448
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# (Jacobian R, affine G2 Q, output Fp12 line), updates R=2R.
.bn_line_double:
    push r12
    push r13
    push r14
    sub rsp, 288
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    # E = 3 X^2; L0=E*X-2Y^2.
    mov rsi, rdi
    lea rdx, [rsp+96]
    call bn_fp_mul
    lea rdi, [rsp+96]
    mov rsi, rdi
    lea rdx, [rsp+128]
    call bn_fp_add
    lea rdi, [rsp+128]
    lea rsi, [rsp+96]
    mov rdx, rdi
    call bn_fp_add
    lea rdi, [rsp+128]
    mov rsi, r12
    mov rdx, rsp
    call bn_fp_mul
    lea rdi, [r12+32]
    mov rsi, rdi
    lea rdx, [rsp+160]
    call bn_fp_mul
    lea rdi, [rsp+160]
    mov rsi, rdi
    mov rdx, rdi
    call bn_fp_add
    mov rdi, rsp
    lea rsi, [rsp+160]
    mov rdx, rsp
    call bn_fp_sub
    # Lx=-E*Z^2; Ly=2Y*Z^3.
    lea rdi, [r12+64]
    mov rsi, rdi
    lea rdx, [rsp+192]
    call bn_fp_mul
    lea rdi, [rsp+192]
    lea rsi, [r12+64]
    lea rdx, [rsp+224]
    call bn_fp_mul
    lea rdi, [rsp+128]
    lea rsi, [rsp+192]
    lea rdx, [rsp+32]
    call bn_fp_mul
    lea rdi, [rip+.bn_pair_zero]
    lea rsi, [rsp+32]
    mov rdx, rsi
    call bn_fp_sub
    lea rdi, [r12+32]
    lea rsi, [rsp+224]
    lea rdx, [rsp+64]
    call bn_fp_mul
    lea rdi, [rsp+64]
    mov rsi, rdi
    mov rdx, rdi
    call bn_fp_add
    mov rdi, rsp
    mov rsi, r13
    mov rdx, r14
    call .bn_line_pack
    mov rdi, r12
    mov rsi, r12
    call bn_g1_double
    add rsp, 288
    pop r14
    pop r13
    pop r12
    ret

# (Jacobian R, affine G1 P, affine G2 Q, output Fp12 line), R=R+P.
.bn_line_add:
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 288
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, rcx
    lea rdi, [r12+64]
    mov rsi, rdi
    lea rdx, [rsp+96]
    call bn_fp_mul
    lea rdi, [rsp+96]
    lea rsi, [r12+64]
    lea rdx, [rsp+128]
    call bn_fp_mul
    # H=Px Z^2-X, r=Py Z^3-Y.
    mov rdi, r13
    lea rsi, [rsp+96]
    lea rdx, [rsp+160]
    call bn_fp_mul
    lea rdi, [rsp+160]
    mov rsi, r12
    mov rdx, rdi
    call bn_fp_sub
    lea rdi, [r13+32]
    lea rsi, [rsp+128]
    lea rdx, [rsp+192]
    call bn_fp_mul
    lea rdi, [rsp+192]
    lea rsi, [r12+32]
    mov rdx, rdi
    call bn_fp_sub
    mov rax, [rsp+160]
    or rax, [rsp+168]
    or rax, [rsp+176]
    or rax, [rsp+184]
    jnz .bnla_general
    mov rax, [rsp+192]
    or rax, [rsp+200]
    or rax, [rsp+208]
    or rax, [rsp+216]
    jnz .bnla_vertical
    mov rdi, r12
    mov rsi, r14
    mov rdx, r15
    call .bn_line_double
    jmp .bnla_done
.bnla_vertical:
    mov rdi, r15
    xor eax, eax
    mov ecx, 48
    rep stosq
    mov rdi, r15
    lea rsi, [rip+bn_one]
    mov ecx, 4
    rep movsq
    jmp .bnla_update
.bnla_general:
    # L0=rX-HY, Lx=-rZ^2, Ly=HZ^3.
    lea rdi, [rsp+192]
    mov rsi, r12
    mov rdx, rsp
    call bn_fp_mul
    lea rdi, [rsp+160]
    lea rsi, [r12+32]
    lea rdx, [rsp+224]
    call bn_fp_mul
    mov rdi, rsp
    lea rsi, [rsp+224]
    mov rdx, rsp
    call bn_fp_sub
    lea rdi, [rsp+192]
    lea rsi, [rsp+96]
    lea rdx, [rsp+32]
    call bn_fp_mul
    lea rdi, [rip+.bn_pair_zero]
    lea rsi, [rsp+32]
    mov rdx, rsi
    call bn_fp_sub
    lea rdi, [rsp+160]
    lea rsi, [rsp+128]
    lea rdx, [rsp+64]
    call bn_fp_mul
    mov rdi, rsp
    mov rsi, r14
    mov rdx, r15
    call .bn_line_pack
.bnla_update:
    mov rdi, r12
    mov rsi, r13
    mov rdx, r12
    call bn_g1_add_mixed
.bnla_done:
    add rsp, 288
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    ret

# Pack L0 + Lx*Qx*w^2 + Ly*Qy*w^3; each L scalar is in Fp.
.bn_line_pack:
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov rdi, r14
    xor eax, eax
    mov ecx, 48
    rep stosq
    mov rdi, r14
    mov rsi, r12
    mov ecx, 4
    rep movsq
    lea rdi, [r12+32]
    mov rsi, r13
    lea rdx, [r14+128]
    call bn_fp_mul
    lea rdi, [r12+32]
    lea rsi, [r13+32]
    lea rdx, [r14+160]
    call bn_fp_mul
    lea rdi, [r12+64]
    lea rsi, [r13+64]
    lea rdx, [r14+192]
    call bn_fp_mul
    lea rdi, [r12+64]
    lea rsi, [r13+96]
    lea rdx, [r14+224]
    call bn_fp_mul
    pop r14
    pop r13
    pop r12
    ret

.section .rodata
.bn_pair_zero:
    .quad 0,0,0,0
.section .note.GNU-stack,"",@progbits
