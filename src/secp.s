.intel_syntax noprefix
.section .text
.global mod_add, mod_sub, mod_mul, mod_pow, secp_pubkey, secp_multiply

# All modular values are four little-endian limbs, reduced before entry.
# mod_{add,sub,mul}(rdi=a,rsi=b,rdx=out,rcx=modulus). Aliasing is allowed.
mod_add:
    mov r8, [rdi]
    mov r9, [rdi+8]
    mov r10, [rdi+16]
    mov r11, [rdi+24]
    add r8, [rsi]
    adc r9, [rsi+8]
    adc r10, [rsi+16]
    adc r11, [rsi+24]
    jc .ma_reduce
    cmp r11, [rcx+24]
    jb .ma_store
    ja .ma_reduce
    cmp r10, [rcx+16]
    jb .ma_store
    ja .ma_reduce
    cmp r9, [rcx+8]
    jb .ma_store
    ja .ma_reduce
    cmp r8, [rcx]
    jb .ma_store
.ma_reduce:
    sub r8, [rcx]
    sbb r9, [rcx+8]
    sbb r10, [rcx+16]
    sbb r11, [rcx+24]
.ma_store:
    mov [rdx], r8
    mov [rdx+8], r9
    mov [rdx+16], r10
    mov [rdx+24], r11
    ret
mod_sub:
    mov r8, [rdi]
    mov r9, [rdi+8]
    mov r10, [rdi+16]
    mov r11, [rdi+24]
    sub r8, [rsi]
    sbb r9, [rsi+8]
    sbb r10, [rsi+16]
    sbb r11, [rsi+24]
    jnc .ma_store
    add r8, [rcx]
    adc r9, [rcx+8]
    adc r10, [rcx+16]
    adc r11, [rcx+24]
    jmp .ma_store

# Portable double-and-add baseline. Deliberately correctness-first and NOT
# constant-time. Only ephemeral experiment node identities may use this code.
mod_mul:
    push r12
    push r13
    push r14
    sub rsp, 96
    mov r12, rcx
    mov r13, rdx
    mov r8, rdi
    mov r9, rsi
    lea rdi, [rsp+32]
    mov rsi, r8
    mov ecx, 4
    rep movsq
    lea rdi, [rsp+64]
    mov rsi, r9
    mov ecx, 4
    rep movsq
    mov rdi, rsp
    xor eax, eax
    mov ecx, 4
    rep stosq
    mov r14d, 256
.mm_loop:
    test byte ptr [rsp+64], 1
    jz .mm_double
    mov rdi, rsp
    lea rsi, [rsp+32]
    mov rdx, rsp
    mov rcx, r12
    call mod_add
.mm_double:
    lea rdi, [rsp+32]
    mov rsi, rdi
    mov rdx, rdi
    mov rcx, r12
    call mod_add
    shr qword ptr [rsp+88], 1
    rcr qword ptr [rsp+80], 1
    rcr qword ptr [rsp+72], 1
    rcr qword ptr [rsp+64], 1
    dec r14d
    jnz .mm_loop
    mov rsi, rsp
    mov rdi, r13
    mov ecx, 4
    rep movsq
    add rsp, 96
    pop r14
    pop r13
    pop r12
    ret

# mod_pow(rdi=base,rsi=exponent,rdx=out,rcx=modulus).
mod_pow:
    push r12
    push r13
    push r14
    push r15
    sub rsp, 96
    mov r12, rcx
    mov r13, rdx
    mov r8, rdi
    mov r9, rsi
    lea rdi, [rsp+32]
    mov rsi, r8
    mov ecx, 4
    rep movsq
    lea rdi, [rsp+64]
    mov rsi, r9
    mov ecx, 4
    rep movsq
    mov rdi, rsp
    xor eax, eax
    mov ecx, 4
    rep stosq
    mov qword ptr [rsp], 1
    mov r14d, 255
.mp_loop:
    bt [rsp+64], r14
    setc r15b
    mov rdi, rsp
    mov rsi, rsp
    mov rdx, rsp
    mov rcx, r12
    call mod_mul
    test r15b, r15b
    jz .mp_next
    mov rdi, rsp
    lea rsi, [rsp+32]
    mov rdx, rsp
    mov rcx, r12
    call mod_mul
.mp_next:
    dec r14d
    jns .mp_loop
    mov rdi, r13
    mov rsi, rsp
    mov ecx, 4
    rep movsq
    add rsp, 96
    pop r15
    pop r14
    pop r13
    pop r12
    ret

# Byte-order conversion; supports exact input/output aliasing.
.global be256_to_le, le256_to_be
be256_to_le:
le256_to_be:
    mov r8, [rdi]
    mov r9, [rdi+8]
    mov r10, [rdi+16]
    mov r11, [rdi+24]
    bswap r8
    bswap r9
    bswap r10
    bswap r11
    mov [rsi+24], r8
    mov [rsi+16], r9
    mov [rsi+8], r10
    mov [rsi], r11
    ret
.field_zero:
    mov rax, [rdi]
    or rax, [rdi+8]
    or rax, [rdi+16]
    or rax, [rdi+24]
    ret
.field_lt:
    mov eax, 24
.fl_loop:
    mov rdx, [rdi+rax]
    cmp rdx, [rsi+rax]
    jb .fl_yes
    ja .fl_no
    sub eax, 8
    jns .fl_loop
.fl_no:
    xor eax, eax
    ret
.fl_yes:
    mov eax, 1
    ret

.macro FOP fn, out, a, b
    lea rdi, [rip+\a]
    lea rsi, [rip+\b]
    lea rdx, [rip+\out]
    lea rcx, [rip+secp_p]
    call \fn
.endm
.macro COPY out, src
    lea rsi, [rip+\src]
    lea rdi, [rip+\out]
    mov ecx, 4
    rep movsq
.endm

.jac_double:
    lea rdi, [rip+jac+64]
    call .field_zero
    jz .jac_ret
    lea rdi, [rip+jac+32]
    call .field_zero
    jz .jac_infinity
    FOP mod_mul, t0, jac, jac
    FOP mod_mul, t1, jac+32, jac+32
    FOP mod_mul, t2, t1, t1
    FOP mod_add, t3, jac, t1
    FOP mod_mul, t3, t3, t3
    FOP mod_sub, t3, t3, t0
    FOP mod_sub, t3, t3, t2
    FOP mod_add, t3, t3, t3
    FOP mod_add, t4, t0, t0
    FOP mod_add, t4, t4, t0
    FOP mod_mul, t5, t4, t4
    FOP mod_add, t6, t3, t3
    FOP mod_sub, t5, t5, t6
    FOP mod_sub, t6, t3, t5
    FOP mod_mul, t6, t4, t6
    FOP mod_add, t2, t2, t2
    FOP mod_add, t2, t2, t2
    FOP mod_add, t2, t2, t2
    FOP mod_sub, t6, t6, t2
    FOP mod_mul, t7, jac+32, jac+64
    FOP mod_add, t7, t7, t7
    COPY jac, t5
    COPY jac+32, t6
    COPY jac+64, t7
.jac_ret:
    ret
.jac_infinity:
    lea rdi, [rip+jac]
    xor eax, eax
    mov ecx, 12
    rep stosq
    ret
.jac_add:
    lea rdi, [rip+jac+64]
    call .field_zero
    jnz .jac_add_nonzero
    COPY jac, affine
    COPY jac+32, affine+32
    COPY jac+64, field_one
    ret
.jac_add_nonzero:
    FOP mod_mul, t0, jac+64, jac+64
    FOP mod_mul, t1, affine, t0
    FOP mod_mul, t2, affine+32, jac+64
    FOP mod_mul, t2, t2, t0
    FOP mod_sub, t3, t1, jac
    FOP mod_sub, t4, t2, jac+32
    lea rdi, [rip+t3]
    call .field_zero
    jnz .jac_add_general
    lea rdi, [rip+t4]
    call .field_zero
    jz .jac_double
    jmp .jac_infinity
.jac_add_general:
    FOP mod_mul, t5, t3, t3
    FOP mod_mul, t6, t3, t5
    FOP mod_mul, t7, jac, t5
    FOP mod_mul, t8, t4, t4
    FOP mod_sub, t8, t8, t6
    FOP mod_sub, t8, t8, t7
    FOP mod_sub, t8, t8, t7
    FOP mod_sub, t9, t7, t8
    FOP mod_mul, t9, t4, t9
    FOP mod_mul, t10, jac+32, t6
    FOP mod_sub, t9, t9, t10
    FOP mod_mul, t10, jac+64, t3
    COPY jac, t8
    COPY jac+32, t9
    COPY jac+64, t10
    ret

# secp_pubkey(rdi=32-byte scalar BE,rsi=64-byte output BE).
secp_pubkey:
    mov rdx, rsi
    lea rsi, [rip+generator_be]
    jmp secp_multiply

# secp_multiply(rdi=scalar32BE,rsi=point64BE,rdx=point64BE output) -> 0/-1.
# Validates scalar and curve membership. Single-threaded scratch arena.
secp_multiply:
    push r12
    push r13
    push r14
    push r15
    mov r12, rsi
    mov r13, rdx
    lea rsi, [rip+scalar]
    call be256_to_le
    lea rdi, [rip+scalar]
    call .field_zero
    jz .sm_bad
    lea rdi, [rip+scalar]
    lea rsi, [rip+secp_n]
    call .field_lt
    test eax, eax
    jz .sm_bad
    mov rdi, r12
    lea rsi, [rip+affine]
    call be256_to_le
    lea rdi, [r12+32]
    lea rsi, [rip+affine+32]
    call be256_to_le
    lea rdi, [rip+affine]
    lea rsi, [rip+secp_p]
    call .field_lt
    test eax, eax
    jz .sm_bad
    lea rdi, [rip+affine+32]
    lea rsi, [rip+secp_p]
    call .field_lt
    test eax, eax
    jz .sm_bad
    FOP mod_mul, t0, affine+32, affine+32
    FOP mod_mul, t1, affine, affine
    FOP mod_mul, t1, t1, affine
    FOP mod_add, t1, t1, field_seven
    lea rdi, [rip+t0]
    lea rsi, [rip+t1]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jz .sm_bad
    call .jac_infinity
    mov r14d, 255
.sm_loop:
    call .jac_double
    lea rax, [rip+scalar]
    bt [rax], r14
    jnc .sm_next
    call .jac_add
.sm_next:
    dec r14d
    jns .sm_loop
    lea rdi, [rip+jac+64]
    call .field_zero
    jz .sm_bad
    lea rdi, [rip+jac+64]
    lea rsi, [rip+p_minus_two]
    lea rdx, [rip+t0]
    lea rcx, [rip+secp_p]
    call mod_pow
    FOP mod_mul, t1, t0, t0
    FOP mod_mul, t2, t1, t0
    FOP mod_mul, t3, jac, t1
    FOP mod_mul, t4, jac+32, t2
    lea rdi, [rip+t3]
    mov rsi, r13
    call le256_to_be
    lea rdi, [rip+t4]
    lea rsi, [r13+32]
    call le256_to_be
    xor eax, eax
    jmp .sm_return
.sm_bad:
    mov eax, -1
.sm_return:
    pop r15
    pop r14
    pop r13
    pop r12
    ret

# secp_sign(z32BE, private32BE, nonce32BE, signature65BE) -> 0/-1.
# Recoverable ECDSA for RLPx auth; caller must use a fresh random nonce.
.global secp_sign
secp_sign:
    push r12
    push r13
    push r14
    mov r12, rcx
    mov r13, rdx
    mov r14, rsi
    lea rsi, [rip+sign_z]
    call be256_to_le
    mov rdi, r14
    lea rsi, [rip+sign_d]
    call be256_to_le
    mov rdi, r13
    lea rsi, [rip+sign_k]
    call be256_to_le
    lea rdi, [rip+sign_d]
    call .field_zero
    jz .sign_bad
    lea rdi, [rip+sign_d]
    lea rsi, [rip+secp_n]
    call .field_lt
    test eax, eax
    jz .sign_bad
    mov rdi, r13
    lea rsi, [rip+sign_point]
    call secp_pubkey
    test eax, eax
    js .sign_bad
    mov al, [rip+sign_point+63]
    and al, 1
    mov [r12+64], al
    lea rdi, [rip+sign_point]
    lea rsi, [rip+sign_r]
    call be256_to_le
    lea rdi, [rip+sign_r]
    lea rsi, [rip+secp_n]
    call .field_lt
    test eax, eax
    jnz .sign_r_ok
    or byte ptr [r12+64], 2
    lea rdi, [rip+sign_r]
    lea rsi, [rip+secp_n]
    mov rdx, rdi
    mov rcx, rsi
    call mod_sub
.sign_r_ok:
    lea rdi, [rip+sign_r]
    call .field_zero
    jz .sign_bad
    lea rdi, [rip+sign_z]
    lea rsi, [rip+secp_n]
    call .field_lt
    test eax, eax
    jnz .sign_z_ok
    lea rdi, [rip+sign_z]
    lea rsi, [rip+secp_n]
    mov rdx, rdi
    mov rcx, rsi
    call mod_sub
.sign_z_ok:
    lea rdi, [rip+sign_k]
    lea rsi, [rip+n_minus_two]
    lea rdx, [rip+sign_inv]
    lea rcx, [rip+secp_n]
    call mod_pow
    lea rdi, [rip+sign_r]
    lea rsi, [rip+sign_d]
    lea rdx, [rip+sign_tmp]
    lea rcx, [rip+secp_n]
    call mod_mul
    lea rdi, [rip+sign_tmp]
    lea rsi, [rip+sign_z]
    mov rdx, rdi
    lea rcx, [rip+secp_n]
    call mod_add
    lea rdi, [rip+sign_tmp]
    lea rsi, [rip+sign_inv]
    mov rdx, rdi
    lea rcx, [rip+secp_n]
    call mod_mul
    lea rdi, [rip+sign_tmp]
    call .field_zero
    jz .sign_bad
    lea rdi, [rip+sign_r]
    mov rsi, r12
    call le256_to_be
    lea rdi, [rip+sign_tmp]
    lea rsi, [r12+32]
    call le256_to_be
    xor eax, eax
    jmp .sign_return
.sign_bad:
    mov eax, -1
.sign_return:
    pop r14
    pop r13
    pop r12
    ret

.section .rodata
.align 8
.global secp_p, secp_n
secp_p: .quad 0xfffffffefffffc2f, -1, -1, -1
secp_n: .quad 0xbfd25e8cd0364141, 0xbaaedce6af48a03b, -2, -1
p_minus_two: .quad 0xfffffffefffffc2d, -1, -1, -1
n_minus_two: .quad 0xbfd25e8cd036413f, 0xbaaedce6af48a03b, -2, -1
field_one: .quad 1,0,0,0
field_seven: .quad 7,0,0,0
generator_be:
    .byte 0x79,0xbe,0x66,0x7e,0xf9,0xdc,0xbb,0xac,0x55,0xa0,0x62,0x95,0xce,0x87,0x0b,0x07
    .byte 0x02,0x9b,0xfc,0xdb,0x2d,0xce,0x28,0xd9,0x59,0xf2,0x81,0x5b,0x16,0xf8,0x17,0x98
    .byte 0x48,0x3a,0xda,0x77,0x26,0xa3,0xc4,0x65,0x5d,0xa4,0xfb,0xfc,0x0e,0x11,0x08,0xa8
    .byte 0xfd,0x17,0xb4,0x48,0xa6,0x85,0x54,0x19,0x9c,0x47,0xd0,0x8f,0xfb,0x10,0xd4,0xb8
.section .bss
.align 16
scalar: .skip 32
affine: .skip 64
jac: .skip 96
t0: .skip 32
t1: .skip 32
t2: .skip 32
t3: .skip 32
t4: .skip 32
t5: .skip 32
t6: .skip 32
t7: .skip 32
t8: .skip 32
t9: .skip 32
t10: .skip 32
sign_z: .skip 32
sign_d: .skip 32
sign_k: .skip 32
sign_r: .skip 32
sign_inv: .skip 32
sign_tmp: .skip 32
sign_point: .skip 64
.section .note.GNU-stack,"",@progbits
