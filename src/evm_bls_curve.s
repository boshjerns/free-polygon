.intel_syntax noprefix
.section .text
# Hand-written Jacobian arithmetic shared as assembler macros between Fp/Fp2.
# Coordinate operations use normalized Montgomery values and support infinity.
.macro BC_OP fn,out,a,b
    lea rdi,[r15+\a]
    lea rsi,[r15+\b]
    lea rdx,[r15+\out]
    call \fn
.endm
.macro BC_COPY out,src,n
    lea rdi,[r15+\out]
    lea rsi,[r15+\src]
    mov ecx,\n/8
    rep movsq
.endm
.macro BLS_CURVE name,f,S,one,curve_b
.global \name\()_add,\name\()_mul,\name\()_decode,\name\()_encode,\name\()_subgroup
.global \name\()_jac_double,\name\()_jac_add_mixed

# Internal coordinate zero test, flags and rax carry the result.
.\name\()_zero:
    xor eax,eax
    xor ecx,ecx
.\name\()_zero_loop:
    or rax,[rdi+rcx]
    add ecx,8
    cmp ecx,\S
    jb .\name\()_zero_loop
    test rax,rax
    ret

# Internal Jacobian accumulator at workspace0; affine addend at3*S.
.\name\()_double:
    sub rsp,8
    lea rdi,[r15+2*\S]
    call .\name\()_zero
    jz .\name\()_point_return
    lea rdi,[r15+\S]
    call .\name\()_zero
    jz .\name\()_infinity
    BC_OP \f\()_mul,5*\S,0,0
    BC_OP \f\()_mul,6*\S,\S,\S
    BC_OP \f\()_mul,7*\S,6*\S,6*\S
    BC_OP \f\()_add,8*\S,0,6*\S
    BC_OP \f\()_mul,8*\S,8*\S,8*\S
    BC_OP \f\()_sub,8*\S,8*\S,5*\S
    BC_OP \f\()_sub,8*\S,8*\S,7*\S
    BC_OP \f\()_add,8*\S,8*\S,8*\S
    BC_OP \f\()_add,9*\S,5*\S,5*\S
    BC_OP \f\()_add,9*\S,9*\S,5*\S
    BC_OP \f\()_mul,10*\S,9*\S,9*\S
    BC_OP \f\()_add,11*\S,8*\S,8*\S
    BC_OP \f\()_sub,10*\S,10*\S,11*\S
    BC_OP \f\()_sub,11*\S,8*\S,10*\S
    BC_OP \f\()_mul,11*\S,9*\S,11*\S
    BC_OP \f\()_add,7*\S,7*\S,7*\S
    BC_OP \f\()_add,7*\S,7*\S,7*\S
    BC_OP \f\()_add,7*\S,7*\S,7*\S
    BC_OP \f\()_sub,11*\S,11*\S,7*\S
    BC_OP \f\()_mul,12*\S,\S,2*\S
    BC_OP \f\()_add,12*\S,12*\S,12*\S
    BC_COPY 0,10*\S,\S
    BC_COPY \S,11*\S,\S
    BC_COPY 2*\S,12*\S,\S
.\name\()_point_return:
    add rsp,8
    ret
.\name\()_infinity:
    mov rdi,r15
    xor eax,eax
    mov ecx,3*\S/8
    rep stosq
    jmp .\name\()_point_return

.\name\()_mixed:
    sub rsp,8
    lea rdi,[r15+3*\S]
    call .\name\()_zero
    jnz .\name\()_add_nonempty
    lea rdi,[r15+4*\S]
    call .\name\()_zero
    jz .\name\()_point_return
.\name\()_add_nonempty:
    lea rdi,[r15+2*\S]
    call .\name\()_zero
    jnz .\name\()_add_general
    BC_COPY 0,3*\S,2*\S
    lea rdi,[r15+2*\S]
    lea rsi,[rip+\one]
    mov ecx,\S/8
    rep movsq
    jmp .\name\()_point_return
.\name\()_add_general:
    BC_OP \f\()_mul,5*\S,2*\S,2*\S
    BC_OP \f\()_mul,6*\S,3*\S,5*\S
    BC_OP \f\()_mul,7*\S,4*\S,2*\S
    BC_OP \f\()_mul,7*\S,7*\S,5*\S
    BC_OP \f\()_sub,8*\S,6*\S,0
    BC_OP \f\()_sub,9*\S,7*\S,\S
    lea rdi,[r15+8*\S]
    call .\name\()_zero
    jnz .\name\()_add_distinct
    lea rdi,[r15+9*\S]
    call .\name\()_zero
    jnz .\name\()_infinity
    add rsp,8
    jmp .\name\()_double
.\name\()_add_distinct:
    BC_OP \f\()_mul,10*\S,8*\S,8*\S
    BC_OP \f\()_mul,11*\S,8*\S,10*\S
    BC_OP \f\()_mul,12*\S,0,10*\S
    BC_OP \f\()_mul,13*\S,9*\S,9*\S
    BC_OP \f\()_sub,13*\S,13*\S,11*\S
    BC_OP \f\()_sub,13*\S,13*\S,12*\S
    BC_OP \f\()_sub,13*\S,13*\S,12*\S
    BC_OP \f\()_sub,14*\S,12*\S,13*\S
    BC_OP \f\()_mul,14*\S,9*\S,14*\S
    BC_OP \f\()_mul,15*\S,\S,11*\S
    BC_OP \f\()_sub,14*\S,14*\S,15*\S
    BC_OP \f\()_mul,15*\S,2*\S,8*\S
    BC_COPY 0,13*\S,\S
    BC_COPY \S,14*\S,\S
    BC_COPY 2*\S,15*\S,\S
    jmp .\name\()_point_return

# Write affine accumulator to r13. Infinity becomes zero coordinates.
.\name\()_affine:
    sub rsp,8
    lea rdi,[r15+2*\S]
    call .\name\()_zero
    jz .\name\()_affine_zero
    lea rdi,[r15+2*\S]
    lea rsi,[r15+5*\S]
    call \f\()_inv
    BC_OP \f\()_mul,6*\S,5*\S,5*\S
    BC_OP \f\()_mul,7*\S,6*\S,5*\S
    mov rdi,r15
    lea rsi,[r15+6*\S]
    mov rdx,r13
    call \f\()_mul
    lea rdi,[r15+\S]
    lea rsi,[r15+7*\S]
    lea rdx,[r13+\S]
    call \f\()_mul
    jmp .\name\()_point_return
.\name\()_affine_zero:
    mov rdi,r13
    xor eax,eax
    mov ecx,2*\S/8
    rep stosq
    jmp .\name\()_point_return

\name\()_add:
    push r12
    push r13
    push r15
    sub rsp,16*\S
    mov r12,rsi
    mov r13,rdx
    mov r15,rsp
    mov rsi,rdi
    mov rdi,r15
    mov ecx,2*\S/8
    rep movsq
    xor eax,eax
    mov ecx,\S/8
    rep stosq
    mov rdi,r15
    call .\name\()_zero
    jnz .\name\()_add_z
    lea rdi,[r15+\S]
    call .\name\()_zero
    jz .\name\()_add_copy_b
.\name\()_add_z:
    lea rdi,[r15+2*\S]
    lea rsi,[rip+\one]
    mov ecx,\S/8
    rep movsq
.\name\()_add_copy_b:
    lea rdi,[r15+3*\S]
    mov rsi,r12
    mov ecx,2*\S/8
    rep movsq
    call .\name\()_mixed
    call .\name\()_affine
    add rsp,16*\S
    pop r15
    pop r13
    pop r12
    ret

\name\()_jac_double:
    push r12
    push r13
    push r15
    sub rsp,16*\S
    mov r13,rsi
    mov r15,rsp
    mov rsi,rdi
    mov rdi,r15
    mov ecx,3*\S/8
    rep movsq
    call .\name\()_double
    mov rdi,r13
    mov rsi,r15
    mov ecx,3*\S/8
    rep movsq
    add rsp,16*\S
    pop r15
    pop r13
    pop r12
    ret
\name\()_jac_add_mixed:
    push r12
    push r13
    push r15
    sub rsp,16*\S
    mov r12,rsi
    mov r13,rdx
    mov r15,rsp
    mov rsi,rdi
    mov rdi,r15
    mov ecx,3*\S/8
    rep movsq
    mov rsi,r12
    mov ecx,2*\S/8
    rep movsq
    call .\name\()_mixed
    mov rdi,r13
    mov rsi,r15
    mov ecx,3*\S/8
    rep movsq
    add rsp,16*\S
    pop r15
    pop r13
    pop r12
    ret

# mul(point,scalarLE,bit_count,out), points can be outside the prime subgroup.
\name\()_mul:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,16*\S
    mov r12,rsi
    mov r13,rcx
    mov r14,rdx
    mov r15,rsp
    mov rsi,rdi
    lea rdi,[r15+3*\S]
    mov ecx,2*\S/8
    rep movsq
    mov rdi,r15
    xor eax,eax
    mov ecx,3*\S/8
    rep stosq
    cmp r14,1024
    ja .\name\()_mul_bad
    mov rbx,r14
    dec rbx
    js .\name\()_mul_output
.\name\()_mul_bit:
    call .\name\()_double
    bt [r12],rbx
    jnc .\name\()_mul_next
    call .\name\()_mixed
.\name\()_mul_next:
    dec rbx
    jns .\name\()_mul_bit
.\name\()_mul_output:
    call .\name\()_affine
    xor eax,eax
    jmp .\name\()_mul_done
.\name\()_mul_bad:
    mov eax,-1
.\name\()_mul_done:
    add rsp,16*\S
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

\name\()_subgroup:
    sub rsp,2*\S+8
    lea rsi,[rip+bls_subgroup_order]
    mov edx,255
    mov rcx,rsp
    call \name\()_mul
    xor eax,eax
    xor ecx,ecx
.\name\()_subgroup_scan:
    or rax,[rsp+rcx]
    add ecx,8
    cmp ecx,2*\S
    jb .\name\()_subgroup_scan
    test rax,rax
    sete al
    movzx eax,al
    add rsp,2*\S+8
    ret

\name\()_decode:
    push rbx
    push r12
    push r13
    sub rsp,3*\S
    mov r12,rsi
    mov r13,rdi
    xor ebx,ebx
.\name\()_decode_field:
    mov rax,rbx
    shl rax,6
    lea rdi,[r13+rax]
    imul rax,rbx,48
    lea rsi,[r12+rax]
    call bls_fp_decode
    test eax,eax
    jnz .\name\()_decode_bad
    inc ebx
    cmp ebx,2*\S/48
    jb .\name\()_decode_field
    xor eax,eax
    xor ecx,ecx
.\name\()_decode_zero:
    or rax,[r12+rcx]
    add ecx,8
    cmp ecx,2*\S
    jb .\name\()_decode_zero
    test rax,rax
    jz .\name\()_decode_ok
    mov rdi,r12
    mov rsi,rdi
    mov rdx,rsp
    call \f\()_mul
    mov rdi,rsp
    mov rsi,r12
    mov rdx,rsp
    call \f\()_mul
    mov rdi,rsp
    lea rsi,[rip+\curve_b]
    mov rdx,rsp
    call \f\()_add
    lea rdi,[r12+\S]
    mov rsi,rdi
    lea rdx,[rsp+\S]
    call \f\()_mul
    mov rdi,rsp
    lea rsi,[rsp+\S]
    mov ecx,\S
    repe cmpsb
    jne .\name\()_decode_bad
.\name\()_decode_ok:
    xor eax,eax
    jmp .\name\()_decode_done
.\name\()_decode_bad:
    mov eax,-1
.\name\()_decode_done:
    add rsp,3*\S
    pop r13
    pop r12
    pop rbx
    ret
\name\()_encode:
    push rbx
    push r12
    push r13
    sub rsp,2*\S
    mov r12,rsi
    mov rsi,rdi
    mov rdi,rsp
    mov ecx,2*\S/8
    rep movsq
    xor ebx,ebx
.\name\()_encode_field:
    imul rax,rbx,48
    lea rdi,[rsp+rax]
    mov rax,rbx
    shl rax,6
    lea rsi,[r12+rax]
    call bls_fp_encode
    inc ebx
    cmp ebx,2*\S/48
    jb .\name\()_encode_field
    add rsp,2*\S
    pop r13
    pop r12
    pop rbx
    ret
.endm

BLS_CURVE bls_g1,bls_fp,48,bls_fp_one,.bc_b1
BLS_CURVE bls_g2,bls_fp2,96,.bc_one2,.bc_b2

.section .rodata
.balign 8
.global bls_subgroup_order
bls_subgroup_order:
    .quad 0xffffffff00000001,0x53bda402fffe5bfe,0x3339d80809a1d805,0x73eda753299d7d48
.bc_one2:
    .quad 0x760900000002fffd,0xebf4000bc40c0002,0x5f48985753c758ba
    .quad 0x77ce585370525745,0x5c071a97a256ec6d,0x15f65ec3fa80e493
    .zero 48
.bc_b1:
    .quad 0xaa270000000cfff3,0x53cc0032fc34000a,0x478fe97a6b0a807f
    .quad 0xb1d37ebee6ba24d7,0x8ec9733bbf78ab2f,0x09d645513d83de7e
.bc_b2:
    .quad 0xaa270000000cfff3,0x53cc0032fc34000a,0x478fe97a6b0a807f
    .quad 0xb1d37ebee6ba24d7,0x8ec9733bbf78ab2f,0x09d645513d83de7e
    .quad 0xaa270000000cfff3,0x53cc0032fc34000a,0x478fe97a6b0a807f
    .quad 0xb1d37ebee6ba24d7,0x8ec9733bbf78ab2f,0x09d645513d83de7e
.section .note.GNU-stack,"",@progbits
