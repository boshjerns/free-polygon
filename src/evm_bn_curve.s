.intel_syntax noprefix
.section .text
.global bn_g1_double, bn_g1_add_mixed, bn_g1_mul, bn_g1_decode, bn_g1_encode
.global bn_g2_double, bn_g2_add_mixed, bn_g2_mul, bn_g2_decode

# Points: Jacobian X,Y,Z, each W bytes. An affine input contains X,Y only;
# (0,0) denotes infinity, and a Jacobian zero Z denotes infinity. The same
# independently derived a=0 curve formulas operate over Fp and Fp2.
.macro CURVE prefix, W, fadd, fsub, fmul
\prefix\()_double:
    push r12
    push r13
    push r14
    sub rsp, 8*\W
    mov r12, rdi
    mov r13, rsi
    xor eax, eax
    xor ecx, ecx
.\prefix\()_dz:
    or rax, [r12+2*\W+rcx]
    add ecx, 8
    cmp ecx, \W
    jb .\prefix\()_dz
    test rax, rax
    jz .\prefix\()_dinf
    lea rdi, [r12+\W]
    mov rsi, rdi
    lea rdx, [rsp+\W]
    call \fmul
    lea rdi, [rsp+\W]
    mov rsi, rdi
    lea rdx, [rsp+2*\W]
    call \fmul
    mov rdi, r12
    mov rsi, r12
    mov rdx, rsp
    call \fmul
    mov rdi, r12
    lea rsi, [rsp+\W]
    lea rdx, [rsp+3*\W]
    call \fmul
    lea rdi, [rsp+3*\W]
    mov rsi, rdi
    mov rdx, rdi
    call \fadd
    lea rdi, [rsp+3*\W]
    mov rsi, rdi
    mov rdx, rdi
    call \fadd
    mov rdi, rsp
    mov rsi, rsp
    lea rdx, [rsp+4*\W]
    call \fadd
    lea rdi, [rsp+4*\W]
    mov rsi, rsp
    mov rdx, rdi
    call \fadd
    lea rdi, [rsp+4*\W]
    mov rsi, rdi
    lea rdx, [rsp+5*\W]
    call \fmul
    lea rdi, [rsp+5*\W]
    lea rsi, [rsp+3*\W]
    mov rdx, rdi
    call \fsub
    lea rdi, [rsp+5*\W]
    lea rsi, [rsp+3*\W]
    mov rdx, rdi
    call \fsub
    lea rdi, [rsp+3*\W]
    lea rsi, [rsp+5*\W]
    lea rdx, [rsp+6*\W]
    call \fsub
    lea rdi, [rsp+6*\W]
    lea rsi, [rsp+4*\W]
    mov rdx, rdi
    call \fmul
    lea rdi, [rsp+2*\W]
    mov rsi, rdi
    mov rdx, rdi
    call \fadd
    lea rdi, [rsp+2*\W]
    mov rsi, rdi
    mov rdx, rdi
    call \fadd
    lea rdi, [rsp+2*\W]
    mov rsi, rdi
    mov rdx, rdi
    call \fadd
    lea rdi, [rsp+6*\W]
    lea rsi, [rsp+2*\W]
    mov rdx, rdi
    call \fsub
    lea rdi, [r12+\W]
    lea rsi, [r12+2*\W]
    lea rdx, [rsp+7*\W]
    call \fmul
    lea rdi, [rsp+7*\W]
    mov rsi, rdi
    mov rdx, rdi
    call \fadd
    lea rsi, [rsp+5*\W]
    mov rdi, r13
    mov ecx, 3*\W/8
    rep movsq
    jmp .\prefix\()_ddone
.\prefix\()_dinf:
    mov rdi, r13
    mov ecx, 3*\W/8
    xor eax, eax
    rep stosq
.\prefix\()_ddone:
    add rsp, 8*\W
    pop r14
    pop r13
    pop r12
    ret

\prefix\()_add_mixed:
    push r12
    push r13
    push r14
    sub rsp, 13*\W
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    xor eax, eax
    xor ecx, ecx
.\prefix\()_aq:
    or rax, [r13+rcx]
    add ecx, 8
    cmp ecx, 2*\W
    jb .\prefix\()_aq
    test rax, rax
    jz .\prefix\()_acopy_r
    xor ecx, ecx
    xor eax, eax
.\prefix\()_ar:
    or rax, [r12+2*\W+rcx]
    add ecx, 8
    cmp ecx, \W
    jb .\prefix\()_ar
    test rax, rax
    jz .\prefix\()_acopy_q
    lea rdi, [r12+2*\W]
    mov rsi, rdi
    mov rdx, rsp
    call \fmul
    mov rdi, rsp
    lea rsi, [r12+2*\W]
    lea rdx, [rsp+\W]
    call \fmul
    mov rdi, r13
    mov rsi, rsp
    lea rdx, [rsp+2*\W]
    call \fmul
    lea rdi, [r13+\W]
    lea rsi, [rsp+\W]
    lea rdx, [rsp+3*\W]
    call \fmul
    lea rdi, [rsp+2*\W]
    mov rsi, r12
    lea rdx, [rsp+4*\W]
    call \fsub
    lea rdi, [rsp+3*\W]
    lea rsi, [r12+\W]
    lea rdx, [rsp+5*\W]
    call \fsub
    xor eax, eax
    xor ecx, ecx
.\prefix\()_ah:
    or rax, [rsp+4*\W+rcx]
    add ecx, 8
    cmp ecx, \W
    jb .\prefix\()_ah
    test rax, rax
    jnz .\prefix\()_ageneral
    xor ecx, ecx
.\prefix\()_aequal:
    or rax, [rsp+5*\W+rcx]
    add ecx, 8
    cmp ecx, \W
    jb .\prefix\()_aequal
    test rax, rax
    jnz .\prefix\()_ainf
    mov rdi, r12
    mov rsi, r14
    call \prefix\()_double
    jmp .\prefix\()_adone
.\prefix\()_ageneral:
    lea rdi, [rsp+4*\W]
    mov rsi, rdi
    lea rdx, [rsp+6*\W]
    call \fmul
    lea rdi, [rsp+6*\W]
    lea rsi, [rsp+4*\W]
    lea rdx, [rsp+7*\W]
    call \fmul
    mov rdi, r12
    lea rsi, [rsp+6*\W]
    lea rdx, [rsp+8*\W]
    call \fmul
    lea rdi, [rsp+5*\W]
    mov rsi, rdi
    lea rdx, [rsp+10*\W]
    call \fmul
    lea rdi, [rsp+10*\W]
    lea rsi, [rsp+7*\W]
    mov rdx, rdi
    call \fsub
    lea rdi, [rsp+10*\W]
    lea rsi, [rsp+8*\W]
    mov rdx, rdi
    call \fsub
    lea rdi, [rsp+10*\W]
    lea rsi, [rsp+8*\W]
    mov rdx, rdi
    call \fsub
    lea rdi, [rsp+8*\W]
    lea rsi, [rsp+10*\W]
    lea rdx, [rsp+11*\W]
    call \fsub
    lea rdi, [rsp+11*\W]
    lea rsi, [rsp+5*\W]
    mov rdx, rdi
    call \fmul
    lea rdi, [r12+\W]
    lea rsi, [rsp+7*\W]
    lea rdx, [rsp+9*\W]
    call \fmul
    lea rdi, [rsp+11*\W]
    lea rsi, [rsp+9*\W]
    mov rdx, rdi
    call \fsub
    lea rdi, [r12+2*\W]
    lea rsi, [rsp+4*\W]
    lea rdx, [rsp+12*\W]
    call \fmul
    lea rsi, [rsp+10*\W]
    mov rdi, r14
    mov ecx, 3*\W/8
    rep movsq
    jmp .\prefix\()_adone
.\prefix\()_acopy_r:
    mov rsi, r12
    mov rdi, r14
    mov ecx, 3*\W/8
    rep movsq
    jmp .\prefix\()_adone
.\prefix\()_acopy_q:
    mov rsi, r13
    mov rdi, r14
    mov ecx, 2*\W/8
    rep movsq
    mov ecx, \W/8
    xor eax, eax
    rep stosq
    lea rsi, [rip+bn_one]
    lea rdi, [r14+2*\W]
    mov ecx, 4
    rep movsq
    jmp .\prefix\()_adone
.\prefix\()_ainf:
    mov rdi, r14
    mov ecx, 3*\W/8
    xor eax, eax
    rep stosq
.\prefix\()_adone:
    add rsp, 13*\W
    pop r14
    pop r13
    pop r12
    ret

\prefix\()_mul:
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 3*\W
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov rdi, rsp
    mov ecx, 3*\W/8
    xor eax, eax
    rep stosq
    mov ebp, 255
.\prefix\()_mbit:
    mov rdi, rsp
    mov rsi, rsp
    call \prefix\()_double
    bt [r13], rbp
    jnc .\prefix\()_mnext
    mov rdi, rsp
    mov rsi, r12
    mov rdx, rsp
    call \prefix\()_add_mixed
.\prefix\()_mnext:
    dec ebp
    jns .\prefix\()_mbit
    mov rsi, rsp
    mov rdi, r14
    mov ecx, 3*\W/8
    rep movsq
    add rsp, 3*\W
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    ret
.endm

CURVE bn_g1, 32, bn_fp_add, bn_fp_sub, bn_fp_mul
CURVE bn_g2, 64, bn_fp2_add, bn_fp2_sub, bn_fp2_mul

# Decode canonical BE coordinates into affine Montgomery coordinates.
# bn_g1_decode(input64, output64) -> 0 valid, 14 malformed/off-curve.
bn_g1_decode:
    push r12
    push r13
    push r14
    sub rsp, 64
    mov r12, rdi
    mov r13, rsi
    call bn_fp_encode
    test rax, rax
    jnz .bg1d_done
    lea rdi, [r12+32]
    lea rsi, [r13+32]
    call bn_fp_encode
    test rax, rax
    jnz .bg1d_done
    mov ecx, 8
    mov rdi, r13
    xor eax, eax
.bg1d_zero:
    or rax, [rdi]
    add rdi, 8
    dec ecx
    jnz .bg1d_zero
    test rax, rax
    jz .bg1d_done
    mov rdi, r13
    mov rsi, r13
    mov rdx, rsp
    call bn_fp_mul
    mov rdi, rsp
    mov rsi, r13
    mov rdx, rsp
    call bn_fp_mul
    mov rdi, rsp
    lea rsi, [rip+bn_three]
    mov rdx, rsp
    call bn_fp_add
    lea rdi, [r13+32]
    mov rsi, rdi
    lea rdx, [rsp+32]
    call bn_fp_mul
    mov rsi, rsp
    lea rdi, [rsp+32]
    mov ecx, 4
    repe cmpsq
    mov eax, 14
    jne .bg1d_done
    xor eax, eax
.bg1d_done:
    add rsp, 64
    pop r14
    pop r13
    pop r12
    ret

# Convert a Jacobian G1 to canonical BE affine output; infinity -> 64 zeroes.
bn_g1_encode:
    push r12
    push r13
    push r14
    sub rsp, 128
    mov r12, rdi
    mov r13, rsi
    mov rax, [r12+64]
    or rax, [r12+72]
    or rax, [r12+80]
    or rax, [r12+88]
    jz .bg1e_inf
    lea rdi, [r12+64]
    mov rsi, rsp
    call bn_fp_inv
    mov rdi, rsp
    mov rsi, rsp
    lea rdx, [rsp+32]
    call bn_fp_mul
    lea rdi, [rsp+32]
    mov rsi, rsp
    lea rdx, [rsp+64]
    call bn_fp_mul
    mov rdi, r12
    lea rsi, [rsp+32]
    lea rdx, [rsp+96]
    call bn_fp_mul
    lea rdi, [rsp+96]
    mov rsi, r13
    call bn_fp_decode
    lea rdi, [r12+32]
    lea rsi, [rsp+64]
    lea rdx, [rsp+96]
    call bn_fp_mul
    lea rdi, [rsp+96]
    lea rsi, [r13+32]
    call bn_fp_decode
    jmp .bg1e_done
.bg1e_inf:
    mov rdi, r13
    xor eax, eax
    mov ecx, 8
    rep stosq
.bg1e_done:
    add rsp, 128
    pop r14
    pop r13
    pop r12
    ret

# G2 encoding is x_im,x_re,y_im,y_re. Check curve and subgroup order r.
bn_g2_decode:
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 320
    mov r12, rdi
    mov r13, rsi
    xor ebp, ebp
.bg2d_limb:
    lea rdi, [r12+rbp]
    mov rax, rbp
    xor eax, 32
    lea rsi, [r13+rax]
    call bn_fp_encode
    test rax, rax
    jnz .bg2d_done
    add ebp, 32
    cmp ebp, 128
    jb .bg2d_limb
    mov ecx, 16
    mov rdi, r13
    xor eax, eax
.bg2d_zero:
    or rax, [rdi]
    add rdi, 8
    dec ecx
    jnz .bg2d_zero
    test rax, rax
    jz .bg2d_done
    mov rdi, r13
    mov rsi, r13
    mov rdx, rsp
    call bn_fp2_mul
    mov rdi, rsp
    mov rsi, r13
    mov rdx, rsp
    call bn_fp2_mul
    mov rdi, rsp
    lea rsi, [rip+bn_twist_b]
    mov rdx, rsp
    call bn_fp2_add
    lea rdi, [r13+64]
    mov rsi, rdi
    lea rdx, [rsp+64]
    call bn_fp2_mul
    mov rsi, rsp
    lea rdi, [rsp+64]
    mov ecx, 8
    repe cmpsq
    mov eax, 14
    jne .bg2d_done
    mov rdi, r13
    lea rsi, [rip+bn_order]
    lea rdx, [rsp+128]
    call bn_g2_mul
    xor eax, eax
    mov ecx, 8
    lea rdi, [rsp+256]
.bg2d_subgroup:
    or rax, [rdi]
    add rdi, 8
    dec ecx
    jnz .bg2d_subgroup
    test rax, rax
    jz .bg2d_done
    mov eax, 14
.bg2d_done:
    add rsp, 320
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    ret

.section .note.GNU-stack,"",@progbits
