.intel_syntax noprefix
.section .text
# EIP2537/RFC9380 generic simplified SWU, rational isogeny and h_eff P.
# Every arithmetic operation is implemented in the handwritten field/curve code.
# Inputs are already canonical Montgomery Fp/Fp2; output is subgroup affine.
.macro BM_OP f,out,a,b
    lea rdi,[r15+\a]
    lea rsi,[r15+\b]
    lea rdx,[r15+\out]
    call \f
.endm
.macro BM_CONST f,out,a,c
    lea rdi,[r15+\a]
    lea rsi,[rip+\c]
    lea rdx,[r15+\out]
    call \f
.endm
.macro BLS_MAP g,f,S,nxn,nxd,nyn,nyd,bits
.global bls_map_g\g

# Polynomial evaluation by Horner: (x, ascending coefficients, count, out).
.bls_map_g\g\()_poly:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12,rdi
    mov r14,rdx
    mov r15,rcx
    dec r14
    imul rax,r14,\S
    lea r13,[rsi+rax]
    mov rsi,r13
    mov rdi,r15
    mov ecx,\S/8
    rep movsq
.bls_map_g\g\()_poly_loop:
    test r14,r14
    jz .bls_map_g\g\()_poly_done
    mov rdi,r15
    mov rsi,r12
    mov rdx,r15
    call \f\()_mul
    sub r13,\S
    mov rdi,r15
    mov rsi,r13
    mov rdx,r15
    call \f\()_add
    dec r14
    jmp .bls_map_g\g\()_poly_loop
.bls_map_g\g\()_poly_done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

bls_map_g\g:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,12*\S
    mov r13,rsi
    mov r15,rsp
    mov rsi,rdi
    mov rdi,r15
    mov ecx,\S/8
    rep movsq
    # tv1 = inv0((Z*u^2)^2 + Z*u^2).
    BM_OP \f\()_mul,\S,0,0
    BM_CONST \f\()_mul,\S,\S,bls_map_g\g\()_z
    BM_OP \f\()_mul,2*\S,\S,\S
    BM_OP \f\()_add,2*\S,2*\S,\S
    lea rdi,[r15+2*\S]
    lea rsi,[r15+2*\S]
    call \f\()_inv
    xor eax,eax
    xor ecx,ecx
.bls_map_g\g\()_tv_zero:
    or rax,[r15+2*\S+rcx]
    add ecx,8
    cmp ecx,\S
    jb .bls_map_g\g\()_tv_zero
    test rax,rax
    jz .bls_map_g\g\()_exceptional
    BM_CONST \f\()_add,3*\S,2*\S,bls_map_g\g\()_one
    BM_CONST \f\()_mul,3*\S,3*\S,bls_map_g\g\()_minus_b_over_a
    jmp .bls_map_g\g\()_curve_eval
.bls_map_g\g\()_exceptional:
    lea rdi,[r15+3*\S]
    lea rsi,[rip+bls_map_g\g\()_b_over_za]
    mov ecx,\S/8
    rep movsq
.bls_map_g\g\()_curve_eval:
    xor ebx,ebx
.bls_map_g\g\()_candidate:
    BM_OP \f\()_mul,5*\S,3*\S,3*\S
    BM_CONST \f\()_add,5*\S,5*\S,bls_map_g\g\()_a
    BM_OP \f\()_mul,5*\S,5*\S,3*\S
    BM_CONST \f\()_add,5*\S,5*\S,bls_map_g\g\()_b
    lea rdi,[r15+5*\S]
    lea rsi,[r15+4*\S]
    call \f\()_sqrt
    test eax,eax
    jnz .bls_map_g\g\()_sign
    test ebx,ebx
    jnz .bls_map_g\g\()_internal_error
    # Second candidate x2 = Z*u^2*x1 is guaranteed to have a square g(x2).
    BM_OP \f\()_mul,3*\S,3*\S,\S
    inc ebx
    jmp .bls_map_g\g\()_candidate
.bls_map_g\g\()_sign:
    mov rdi,r15
    call \f\()_sgn0
    mov ebx,eax
    lea rdi,[r15+4*\S]
    call \f\()_sgn0
    cmp eax,ebx
    je .bls_map_g\g\()_isogeny
    lea rdi,[r15+4*\S]
    mov rsi,rdi
    call \f\()_neg
.bls_map_g\g\()_isogeny:
    lea rdi,[r15+3*\S]
    lea rsi,[rip+bls_map_g\g\()_xnum]
    mov edx,\nxn
    lea rcx,[r15+7*\S]
    call .bls_map_g\g\()_poly
    lea rdi,[r15+3*\S]
    lea rsi,[rip+bls_map_g\g\()_xden]
    mov edx,\nxd
    lea rcx,[r15+8*\S]
    call .bls_map_g\g\()_poly
    lea rdi,[r15+3*\S]
    lea rsi,[rip+bls_map_g\g\()_ynum]
    mov edx,\nyn
    lea rcx,[r15+9*\S]
    call .bls_map_g\g\()_poly
    lea rdi,[r15+3*\S]
    lea rsi,[rip+bls_map_g\g\()_yden]
    mov edx,\nyd
    lea rcx,[r15+10*\S]
    call .bls_map_g\g\()_poly
    xor eax,eax
    xor edx,edx
    xor ecx,ecx
.bls_map_g\g\()_den_zero:
    or rax,[r15+8*\S+rcx]
    or rdx,[r15+10*\S+rcx]
    add ecx,8
    cmp ecx,\S
    jb .bls_map_g\g\()_den_zero
    test rax,rax
    jz .bls_map_g\g\()_infinity
    test rdx,rdx
    jz .bls_map_g\g\()_infinity
    lea rdi,[r15+8*\S]
    mov rsi,rdi
    call \f\()_inv
    BM_OP \f\()_mul,3*\S,7*\S,8*\S
    lea rdi,[r15+10*\S]
    mov rsi,rdi
    call \f\()_inv
    BM_OP \f\()_mul,4*\S,4*\S,9*\S
    BM_OP \f\()_mul,4*\S,4*\S,10*\S
    lea rdi,[r15+3*\S]
    lea rsi,[rip+bls_map_g\g\()_cofactor]
    mov edx,\bits
    mov rcx,r13
    call bls_g\g\()_mul
    test eax,eax
    jnz .bls_map_g\g\()_internal_error
    jmp .bls_map_g\g\()_return
.bls_map_g\g\()_infinity:
    mov rdi,r13
    xor eax,eax
    mov ecx,2*\S/8
    rep stosq
    jmp .bls_map_g\g\()_return
.bls_map_g\g\()_internal_error:
    mov eax,70
.bls_map_g\g\()_return:
    add rsp,12*\S
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
.endm

BLS_MAP 1,bls_fp,48,12,11,16,16,64
BLS_MAP 2,bls_fp2,96,4,3,4,4,636
.section .note.GNU-stack,"",@progbits
