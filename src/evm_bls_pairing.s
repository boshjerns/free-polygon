.intel_syntax noprefix
.section .text
.global bls_pairing
# Genuine reduced Tate product on validated prime-order G1/G2 subgroups.
# M-twist: Q -> (Qx/w^2,Qy/w^3), w^6=xi=1+i. After dividing coordinates by xi,
# the embedding has x at w^4 and y at w^3. Vertical lines lie in Fp6 and vanish
# after exponentiation by (p^12-1)/r. The product-equals-one predicate is the
# same nondegenerate bilinear predicate specified by EIP2537.
# bls_pairing(input,bytes,out32) ->0/14invalid/68work-cap. Gas charged by wrapper.
bls_pairing:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,2168
    mov r12,rdi
    mov r13,rdx
    mov rax,rsi
    xor edx,edx
    mov ecx,384
    div rcx
    test rdx,rdx
    jnz .bp_invalid
    test rax,rax
    jz .bp_invalid
    cmp rax,64
    ja .bp_limit
    mov r14,rax
    mov rdi,rsp
    xor eax,eax
    mov ecx,271
    rep stosq
    lea rdi,[rsp+432]
    lea rsi,[rip+bls_fp_one]
    mov ecx,6
    rep movsq
.bp_pair:
    mov rdi,r12
    mov rsi,rsp
    call bls_g1_decode
    test eax,eax
    jnz .bp_invalid
    mov rdi,rsp
    call bls_g1_subgroup
    test eax,eax
    jz .bp_invalid
    lea rdi,[r12+128]
    lea rsi,[rsp+96]
    call bls_g2_decode
    test eax,eax
    jnz .bp_invalid
    lea rdi,[rsp+96]
    call bls_g2_subgroup
    test eax,eax
    jz .bp_invalid
    xor eax,eax
    xor ecx,ecx
.bp_pzero:
    or rax,[rsp+rcx]
    add ecx,8
    cmp ecx,96
    jb .bp_pzero
    test rax,rax
    jz .bp_next_pair
    xor eax,eax
    xor ecx,ecx
.bp_qzero:
    or rax,[rsp+rcx+96]
    add ecx,8
    cmp ecx,192
    jb .bp_qzero
    test rax,rax
    jz .bp_next_pair
    lea rdi,[rsp+96]
    mov rsi,rdi
    call bls_fp2_divxi
    lea rdi,[rsp+192]
    mov rsi,rdi
    call bls_fp2_divxi
    lea rdi,[rsp+288]
    mov rsi,rsp
    mov ecx,12
    rep movsq
    lea rsi,[rip+bls_fp_one]
    mov ecx,6
    rep movsq
    lea rdi,[rsp+1584]
    xor eax,eax
    mov ecx,72
    rep stosq
    lea rdi,[rsp+1584]
    lea rsi,[rip+bls_fp_one]
    mov ecx,6
    rep movsq
    mov ebp,253
.bp_miller:
    lea rdi,[rsp+288]
    lea rsi,[rsp+96]
    lea rdx,[rsp+1008]
    call .bls_line_double
    lea rdi,[rsp+1584]
    mov rsi,rdi
    mov rdx,rdi
    call bls_fp12_mul
    lea rdi,[rsp+1584]
    lea rsi,[rsp+1008]
    mov rdx,rdi
    call bls_fp12_mul
    lea rax,[rip+bls_subgroup_order]
    bt [rax],rbp
    jnc .bp_miller_next
    lea rdi,[rsp+288]
    mov rsi,rsp
    lea rdx,[rsp+96]
    lea rcx,[rsp+1008]
    call .bls_line_add
    lea rdi,[rsp+1584]
    lea rsi,[rsp+1008]
    mov rdx,rdi
    call bls_fp12_mul
.bp_miller_next:
    dec ebp
    jns .bp_miller
    lea rdi,[rsp+432]
    lea rsi,[rsp+1584]
    mov rdx,rdi
    call bls_fp12_mul
.bp_next_pair:
    add r12,384
    dec r14
    jnz .bp_pair
    lea rdi,[rsp+432]
    lea rsi,[rip+bls_final_exponent]
    mov edx,4314
    mov rcx,rdi
    call bls_fp12_pow
    lea rsi,[rsp+432]
    lea rdi,[rip+bls_fp_one]
    mov ecx,6
    repe cmpsq
    jne .bp_false
    xor eax,eax
    mov ecx,66
.bp_tail:
    or rax,[rsi]
    add rsi,8
    dec ecx
    jnz .bp_tail
    test rax,rax
    jnz .bp_false
    mov ebx,1
    jmp .bp_output
.bp_false:
    xor ebx,ebx
.bp_output:
    mov rdi,r13
    xor eax,eax
    mov ecx,4
    rep stosq
    mov [r13+31],bl
    xor eax,eax
    jmp .bp_done
.bp_invalid:
    mov eax,14
    jmp .bp_done
.bp_limit:
    mov eax,68
.bp_done:
    add rsp,2168
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# (Jacobian R,G2 affine already divided byxi,line Fp12), updates R=2R.
.bls_line_double:
    push r12
    push r13
    push r14
    sub rsp,432
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov rsi,rdi
    lea rdx,[rsp+144]
    call bls_fp_mul
    lea rdi,[rsp+144]
    mov rsi,rdi
    lea rdx,[rsp+192]
    call bls_fp_add
    lea rdi,[rsp+192]
    lea rsi,[rsp+144]
    mov rdx,rdi
    call bls_fp_add
    lea rdi,[rsp+192]
    mov rsi,r12
    mov rdx,rsp
    call bls_fp_mul
    lea rdi,[r12+48]
    mov rsi,rdi
    lea rdx,[rsp+240]
    call bls_fp_mul
    lea rdi,[rsp+240]
    mov rsi,rdi
    mov rdx,rdi
    call bls_fp_add
    mov rdi,rsp
    lea rsi,[rsp+240]
    mov rdx,rsp
    call bls_fp_sub             # L0 =3X^3-2Y^2
    lea rdi,[r12+96]
    mov rsi,rdi
    lea rdx,[rsp+288]
    call bls_fp_mul
    lea rdi,[rsp+288]
    lea rsi,[r12+96]
    lea rdx,[rsp+336]
    call bls_fp_mul
    lea rdi,[rsp+192]
    lea rsi,[rsp+288]
    lea rdx,[rsp+48]
    call bls_fp_mul
    lea rdi,[rsp+48]
    mov rsi,rdi
    call bls_fp_neg             # Lx = -3X^2Z^2
    lea rdi,[r12+48]
    lea rsi,[rsp+336]
    lea rdx,[rsp+96]
    call bls_fp_mul
    lea rdi,[rsp+96]
    mov rsi,rdi
    mov rdx,rdi
    call bls_fp_add             # Ly =2YZ^3
    mov rdi,rsp
    mov rsi,r13
    mov rdx,r14
    call .bls_line_pack
    mov rdi,r12
    mov rsi,r12
    call bls_g1_jac_double
    add rsp,432
    pop r14
    pop r13
    pop r12
    ret

# (Jacobian R,G1 affine P,G2 affine Q/xi,line Fp12), updates R=R+P.
.bls_line_add:
    push r12
    push r13
    push r14
    push r15
    sub rsp,440
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    lea rdi,[r12+96]
    mov rsi,rdi
    lea rdx,[rsp+144]
    call bls_fp_mul
    lea rdi,[rsp+144]
    lea rsi,[r12+96]
    lea rdx,[rsp+192]
    call bls_fp_mul
    mov rdi,r13
    lea rsi,[rsp+144]
    lea rdx,[rsp+240]
    call bls_fp_mul
    lea rdi,[rsp+240]
    mov rsi,r12
    mov rdx,rdi
    call bls_fp_sub             # H=PxZ^2-X
    lea rdi,[r13+48]
    lea rsi,[rsp+192]
    lea rdx,[rsp+288]
    call bls_fp_mul
    lea rdi,[rsp+288]
    lea rsi,[r12+48]
    mov rdx,rdi
    call bls_fp_sub             # r=PyZ^3-Y
    xor eax,eax
    mov ecx,6
    lea rdi,[rsp+240]
.bla_hzero:
    or rax,[rdi]
    add rdi,8
    dec ecx
    jnz .bla_hzero
    test rax,rax
    jnz .bla_general
    xor eax,eax
    mov ecx,6
.bla_rzero:
    or rax,[rdi]
    add rdi,8
    dec ecx
    jnz .bla_rzero
    test rax,rax
    jnz .bla_vertical
    mov rdi,r12
    mov rsi,r14
    mov rdx,r15
    call .bls_line_double
    jmp .bla_done
.bla_vertical:
    mov rdi,r15
    xor eax,eax
    mov ecx,72
    rep stosq
    mov rdi,r15
    lea rsi,[rip+bls_fp_one]
    mov ecx,6
    rep movsq
    jmp .bla_update
.bla_general:
    lea rdi,[rsp+288]
    mov rsi,r12
    mov rdx,rsp
    call bls_fp_mul
    lea rdi,[rsp+240]
    lea rsi,[r12+48]
    lea rdx,[rsp+336]
    call bls_fp_mul
    mov rdi,rsp
    lea rsi,[rsp+336]
    mov rdx,rsp
    call bls_fp_sub             # L0=rX-HY
    lea rdi,[rsp+288]
    lea rsi,[rsp+144]
    lea rdx,[rsp+48]
    call bls_fp_mul
    lea rdi,[rsp+48]
    mov rsi,rdi
    call bls_fp_neg             # Lx=-rZ^2
    lea rdi,[rsp+240]
    lea rsi,[rsp+192]
    lea rdx,[rsp+96]
    call bls_fp_mul             # Ly=HZ^3
    mov rdi,rsp
    mov rsi,r14
    mov rdx,r15
    call .bls_line_pack
.bla_update:
    mov rdi,r12
    mov rsi,r13
    mov rdx,r12
    call bls_g1_jac_add_mixed
.bla_done:
    add rsp,440
    pop r15
    pop r14
    pop r13
    pop r12
    ret

# L0 + Ly*(Qy/xi)*w^3 + Lx*(Qx/xi)*w^4.
.bls_line_pack:
    push r12
    push r13
    push r14
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov rdi,r14
    xor eax,eax
    mov ecx,72
    rep stosq
    mov rdi,r14
    mov rsi,r12
    mov ecx,6
    rep movsq
    lea rdi,[r12+48]
    mov rsi,r13
    lea rdx,[r14+384]
    call bls_fp_mul
    lea rdi,[r12+48]
    lea rsi,[r13+48]
    lea rdx,[r14+432]
    call bls_fp_mul
    lea rdi,[r12+96]
    lea rsi,[r13+96]
    lea rdx,[r14+288]
    call bls_fp_mul
    lea rdi,[r12+96]
    lea rsi,[r13+144]
    lea rdx,[r14+336]
    call bls_fp_mul
    pop r14
    pop r13
    pop r12
    ret
.section .note.GNU-stack,"",@progbits
