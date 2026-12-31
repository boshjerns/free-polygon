.intel_syntax noprefix
.section .text
.global bn_fp_add, bn_fp_sub, bn_fp_mul, bn_fp_inv, bn_fp_encode, bn_fp_decode
.global bn_fp2_add, bn_fp2_sub, bn_fp2_mul, bn_fp2_inv, bn_fp2_xi
.global bn_fp12_mul, bn_fp12_pow
.global bn_p, bn_order, bn_one, bn_three, bn_twist_b, bn_final_exponent

# BN254 field words are four little-endian limbs in Montgomery form, R=2^256.
# All arithmetic outputs may alias either input. Fp2 is real then imaginary,
# i^2=-1. Fp12 is six Fp2 coefficients of w^0..w^5, with w^6=9+i.
# Public helpers: (a*,b*,out*) or (a*,out*) for inversion/encoding.

bn_fp_add:
    mov r8, [rdi]
    mov r9, [rdi+8]
    mov r10, [rdi+16]
    mov r11, [rdi+24]
    add r8, [rsi]
    adc r9, [rsi+8]
    adc r10, [rsi+16]
    adc r11, [rsi+24]
    # p < 2^254, so normalized operands cannot overflow 256 bits.
    mov rax, r8
    mov rcx, r9
    mov rdi, r10
    mov rsi, r11
    sub rax, [rip+bn_p]
    sbb rcx, [rip+bn_p+8]
    sbb rdi, [rip+bn_p+16]
    sbb rsi, [rip+bn_p+24]
    cmovnc r8, rax
    cmovnc r9, rcx
    cmovnc r10, rdi
    cmovnc r11, rsi
    mov [rdx], r8
    mov [rdx+8], r9
    mov [rdx+16], r10
    mov [rdx+24], r11
    ret

bn_fp_sub:
    mov r8, [rdi]
    mov r9, [rdi+8]
    mov r10, [rdi+16]
    mov r11, [rdi+24]
    sub r8, [rsi]
    sbb r9, [rsi+8]
    sbb r10, [rsi+16]
    sbb r11, [rsi+24]
    jnc .bfs_store
    add r8, [rip+bn_p]
    adc r9, [rip+bn_p+8]
    adc r10, [rip+bn_p+16]
    adc r11, [rip+bn_p+24]
.bfs_store:
    mov [rdx], r8
    mov [rdx+8], r9
    mov [rdx+16], r10
    mov [rdx+24], r11
    ret

bn_fp_mul:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 104
    mov rbx, rsp
    mov [rbx+80], rdx
    mov rdx, rbx
    call evm_u256_mul512
    mov qword ptr [rbx+64], 0
    lea rbp, [rip+bn_p]
    mov r15, 0x87d20782e4866389
    xor r12d, r12d
.bfm_reduce_row:
    mov r14, [rbx+r12*8]
    imul r14, r15
    xor r9d, r9d
    xor r13d, r13d
.bfm_reduce_limb:
    mov rax, r14
    mul qword ptr [rbp+r13*8]
    lea r10, [r12+r13]
    add rax, [rbx+r10*8]
    adc rdx, 0
    add rax, r9
    adc rdx, 0
    mov [rbx+r10*8], rax
    mov r9, rdx
    inc r13
    cmp r13, 4
    jb .bfm_reduce_limb
    lea r10, [r12+4]
    add [rbx+r10*8], r9
    jnc .bfm_next_row
.bfm_carry:
    inc r10
    adc qword ptr [rbx+r10*8], 0
    jc .bfm_carry
.bfm_next_row:
    inc r12
    cmp r12, 4
    jb .bfm_reduce_row
    mov r8, [rbx+32]
    mov r9, [rbx+40]
    mov r10, [rbx+48]
    mov r11, [rbx+56]
    mov rax, r8
    mov rcx, r9
    mov rdi, r10
    mov rsi, r11
    sub rax, [rbp]
    sbb rcx, [rbp+8]
    sbb rdi, [rbp+16]
    sbb rsi, [rbp+24]
    cmovnc r8, rax
    cmovnc r9, rcx
    cmovnc r10, rdi
    cmovnc r11, rsi
    mov rdx, [rbx+80]
    mov [rdx], r8
    mov [rdx+8], r9
    mov [rdx+16], r10
    mov [rdx+24], r11
    add rsp, 104
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

bn_fp_inv:
    push rbp
    push rbx
    push r12
    sub rsp, 64
    mov r12, rsi
    mov rsi, rdi
    mov rdi, rsp
    mov ecx, 4
    rep movsq
    lea rsi, [rip+bn_one]
    lea rdi, [rsp+32]
    mov ecx, 4
    rep movsq
    mov ebp, 253
.bfi_bit:
    lea rdi, [rsp+32]
    mov rsi, rdi
    mov rdx, rdi
    call bn_fp_mul
    lea rax, [rip+.bn_p_minus_two]
    bt [rax], rbp
    jnc .bfi_next
    lea rdi, [rsp+32]
    mov rsi, rsp
    mov rdx, rdi
    call bn_fp_mul
.bfi_next:
    dec ebp
    jns .bfi_bit
    lea rsi, [rsp+32]
    mov rdi, r12
    mov ecx, 4
    rep movsq
    add rsp, 64
    pop r12
    pop rbx
    pop rbp
    ret

bn_fp_encode:
    push rbx
    sub rsp, 32
    mov rbx, rsi
    xor ecx, ecx
.bfe_byte:
    mov rax, [rdi+rcx]
    bswap rax
    mov edx, 24
    sub edx, ecx
    mov [rsp+rdx], rax
    add ecx, 8
    cmp ecx, 32
    jb .bfe_byte
    mov ecx, 3
    lea rdx, [rip+bn_p]
.bfe_check:
    mov rax, [rsp+rcx*8]
    cmp rax, [rdx+rcx*8]
    jb .bfe_valid
    ja .bfe_invalid
    dec ecx
    jns .bfe_check
.bfe_invalid:
    mov eax, 14
    jmp .bfe_done
.bfe_valid:
    mov rdi, rsp
    lea rsi, [rip+.bn_r2]
    mov rdx, rbx
    call bn_fp_mul
    xor eax, eax
.bfe_done:
    add rsp, 32
    pop rbx
    ret

bn_fp_decode:
    push rbx
    sub rsp, 32
    mov rbx, rsi
    lea rsi, [rip+.bn_raw_one]
    mov rdx, rsp
    call bn_fp_mul
    xor ecx, ecx
.bfd_limb:
    mov rax, [rsp+rcx]
    bswap rax
    mov edx, 24
    sub edx, ecx
    mov [rbx+rdx], rax
    add ecx, 8
    cmp ecx, 32
    jb .bfd_limb
    add rsp, 32
    pop rbx
    ret

# Fp2 add/sub: preserve aliasing by each disjoint field component.
bn_fp2_add:
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    call bn_fp_add
    lea rdi, [r12+32]
    lea rsi, [r13+32]
    lea rdx, [r14+32]
    call bn_fp_add
    pop r14
    pop r13
    pop r12
    ret
bn_fp2_sub:
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    call bn_fp_sub
    lea rdi, [r12+32]
    lea rsi, [r13+32]
    lea rdx, [r14+32]
    call bn_fp_sub
    pop r14
    pop r13
    pop r12
    ret
bn_fp2_mul:
    push r12
    push r13
    push r14
    sub rsp, 160
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov rdx, rsp
    call bn_fp_mul
    lea rdi, [r12+32]
    lea rsi, [r13+32]
    lea rdx, [rsp+32]
    call bn_fp_mul
    mov rdi, r12
    lea rsi, [r12+32]
    lea rdx, [rsp+64]
    call bn_fp_add
    mov rdi, r13
    lea rsi, [r13+32]
    lea rdx, [rsp+96]
    call bn_fp_add
    lea rdi, [rsp+64]
    lea rsi, [rsp+96]
    lea rdx, [rsp+128]
    call bn_fp_mul
    lea rdi, [rsp+128]
    mov rsi, rsp
    mov rdx, rdi
    call bn_fp_sub
    lea rdi, [rsp+128]
    lea rsi, [rsp+32]
    lea rdx, [r14+32]
    call bn_fp_sub
    mov rdi, rsp
    lea rsi, [rsp+32]
    mov rdx, r14
    call bn_fp_sub
    add rsp, 160
    pop r14
    pop r13
    pop r12
    ret
bn_fp2_inv:
    push r12
    push r13
    push r14
    sub rsp, 128
    mov r12, rdi
    mov r13, rsi
    mov rsi, rdi
    mov rdx, rsp
    call bn_fp_mul
    lea rdi, [r12+32]
    mov rsi, rdi
    lea rdx, [rsp+32]
    call bn_fp_mul
    mov rdi, rsp
    lea rsi, [rsp+32]
    mov rdx, rsp
    call bn_fp_add
    mov rdi, rsp
    mov rsi, rsp
    call bn_fp_inv
    mov rdi, r12
    mov rsi, rsp
    lea rdx, [rsp+64]
    call bn_fp_mul
    lea rdi, [r12+32]
    mov rsi, rsp
    lea rdx, [rsp+96]
    call bn_fp_mul
    lea rdi, [rip+.bn_zero]
    lea rsi, [rsp+96]
    lea rdx, [rsp+96]
    call bn_fp_sub
    lea rsi, [rsp+64]
    mov rdi, r13
    mov ecx, 8
    rep movsq
    add rsp, 128
    pop r14
    pop r13
    pop r12
    ret
# Multiply by xi=9+i: (9a-b) + (a+9b)i, only additions/subtractions.
bn_fp2_xi:
    push r12
    push r13
    push r14
    sub rsp, 128
    mov r12, rdi
    mov r13, rsi
    mov rsi, rdi
    mov rdx, rsp
    call bn_fp2_add
    mov rdi, rsp
    mov rsi, rsp
    mov rdx, rsp
    call bn_fp2_add
    mov rdi, rsp
    mov rsi, rsp
    mov rdx, rsp
    call bn_fp2_add
    mov rdi, rsp
    mov rsi, r12
    mov rdx, rsp
    call bn_fp2_add
    mov rdi, rsp
    lea rsi, [r12+32]
    lea rdx, [rsp+64]
    call bn_fp_sub
    lea rdi, [rsp+32]
    mov rsi, r12
    lea rdx, [rsp+96]
    call bn_fp_add
    lea rsi, [rsp+64]
    mov rdi, r13
    mov ecx, 8
    rep movsq
    add rsp, 128
    pop r14
    pop r13
    pop r12
    ret

bn_fp12_mul:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 776
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov rdi, rsp
    xor eax, eax
    mov ecx, 88
    rep stosq
    xor ebp, ebp
.bf12_i:
    xor ebx, ebx
.bf12_j:
    mov rax, rbp
    shl rax, 6
    lea rdi, [r12+rax]
    mov rax, rbx
    shl rax, 6
    lea rsi, [r13+rax]
    lea rdx, [rsp+704]
    call bn_fp2_mul
    lea rax, [rbp+rbx]
    shl rax, 6
    lea rdi, [rsp+rax]
    lea rsi, [rsp+704]
    mov rdx, rdi
    call bn_fp2_add
    inc ebx
    cmp ebx, 6
    jb .bf12_j
    inc ebp
    cmp ebp, 6
    jb .bf12_i
    mov ebp, 10
.bf12_reduce:
    mov rax, rbp
    shl rax, 6
    lea rdi, [rsp+rax]
    lea rsi, [rsp+704]
    call bn_fp2_xi
    lea rax, [rbp-6]
    shl rax, 6
    lea rdi, [rsp+rax]
    lea rsi, [rsp+704]
    mov rdx, rdi
    call bn_fp2_add
    dec ebp
    cmp ebp, 6
    jae .bf12_reduce
    mov rsi, rsp
    mov rdi, r14
    mov ecx, 48
    rep movsq
    add rsp, 776
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# bn_fp12_pow(a, exponent little-endian bytes, bit_count, out).
bn_fp12_pow:
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 768
    mov r12, rsi
    mov r13, rcx
    mov rbp, rdx
    mov rsi, rdi
    mov rdi, rsp
    mov ecx, 48
    rep movsq
    xor eax, eax
    mov ecx, 48
    rep stosq
    lea rdi, [rsp+384]
    lea rsi, [rip+bn_one]
    mov ecx, 4
    rep movsq
    test rbp, rbp
    jz .bf12p_done
.bf12p_bit:
    dec rbp
    lea rdi, [rsp+384]
    mov rsi, rdi
    mov rdx, rdi
    call bn_fp12_mul
    bt [r12], rbp
    jnc .bf12p_next
    lea rdi, [rsp+384]
    mov rsi, rsp
    mov rdx, rdi
    call bn_fp12_mul
.bf12p_next:
    test rbp, rbp
    jnz .bf12p_bit
.bf12p_done:
    lea rsi, [rsp+384]
    mov rdi, r13
    mov ecx, 48
    rep movsq
    add rsp, 768
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    ret

.section .rodata
.align 8
bn_p:
    .quad 0x3c208c16d87cfd47, 0x97816a916871ca8d, 0xb85045b68181585d, 0x30644e72e131a029
bn_order:
    .quad 0x43e1f593f0000001, 0x2833e84879b97091, 0xb85045b68181585d, 0x30644e72e131a029
.bn_p_minus_two:
    .quad 0x3c208c16d87cfd45, 0x97816a916871ca8d, 0xb85045b68181585d, 0x30644e72e131a029
.bn_r2:
    .quad 0xf32cfc5b538afa89, 0xb5e71911d44501fb, 0x47ab1eff0a417ff6, 0x06d89f71cab8351f
.bn_raw_one:
    .quad 1,0,0,0
.bn_zero:
    .quad 0,0,0,0
bn_one:
    .quad 0xd35d438dc58f0d9d,0x0a78eb28f5c70b3d,0x666ea36f7879462c,0x0e0a77c19a07df2f
# Constants below are mathematical Montgomery residues, independently checked
# against Python integer arithmetic by the validation suite.
bn_three:
    .quad 0x7a17caa950ad28d7,0x1f6ac17ae15521b9,0x334bea4e696bd284,0x2a1f6744ce179d8e
bn_twist_b:
    .quad 0x3bf938e377b802a8,0x020b1b273633535d,0x26b7edf049755260,0x2514c6324384a86d
    .quad 0x38e7ecccd1dcff67,0x65f0b37d93ce0d3e,0xd749d0dd22ac00aa,0x0141b9ce4a688d4d
# (p^12-1)/r, little endian, exactly 2790 significant bits.
bn_final_exponent:
    .quad 0x86964b64ca86f120,0x40a4efb7e54523a4,0x837fa97896e84abb,0x361102b6b9b2b918
    .quad 0xc0de81def35692da,0xbe04c7e8a6c3c760,0xd766f9c9d570bb7f,0xc230974d83561841
    .quad 0x5bba1668c3be69a3,0x7f3811c410526294,0x29baee7ddadda71c,0xbf813b8d145da900
    .quad 0x641bbadf423f9a2c,0xa80bb4ea44eacc5e,0xcd65664814fde37c,0x4a0364b9580291d2
    .quad 0xee93dfb10826f0dd,0x6b42db8dc5514724,0xbb10cf430b0f3785,0x40494e406f804216
    .quad 0x55cfe107acf3aafb,0x2088ec80e0ebae87,0x846a3ed011a337a0,0x48a45a4a1e3a5195
    .quad 0xe5664568dfc50e16,0xab6a41294c0cc4eb,0x82d0d602d268c7da,0x6668449aed3cc48a
    .quad 0x5062cd0fb2015dfc,0x7f2940a8b1ddb3d1,0x77f5b63a2a226448,0xfef0781361e443ae
    .quad 0xf977870e88d5c6c8,0x790364a61f676baa,0x5887e72eceaddea3,0x1377e563a09a1b70
    .quad 0x0c54efee1bd8c3b2,0x3ec3d15ad524d8f7,0xdaf15466b2383a5d,0xe1e30a73bb94fec0
    .quad 0x6a1c71015f3f7be2,0x842d43bf6369b1ff,0x20fddadf107d20bc,0x0000002f4b6dc970
.section .note.GNU-stack,"",@progbits
