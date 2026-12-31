.intel_syntax noprefix
.section .text
.global evm_p256_verify, evm_precompile_p256
# NIST P-256 ECDSA verification, public data only; variable-time arithmetic.
# Scratch is local to each invocation, with generic 256-bit modular primitives.
# P-256 has a=-3, unlike secp256k1. Mixed Jacobian coordinates avoid per-bit inversion.
.macro P_OP fn,out,a,b
    lea rdi, [r15+\a]
    lea rsi, [r15+\b]
    lea rdx, [r15+\out]
    lea rcx, [rip+.p_mod]
    call \fn
.endm
.macro P_COPY out,src
    lea rdi, [r15+\out]
    lea rsi, [r15+\src]
    mov ecx, 4
    rep movsq
.endm

# evm_p256_verify(input160) -> 1 valid, 0 invalid; caller validates input length.
# scratch: Jacobian0..95, affine96..159,Q160..223,u1 224,u2 256,r288,z320,s352,
# temporaries400..751. All field values are four little-endian u64 limbs.
evm_p256_verify:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 800
    mov r12, rdi
    mov r15, rsp
    mov rdi, rsp
    xor eax, eax
    mov ecx, 100
    rep stosq
    mov rdi, r12
    lea rsi, [r15+320]
    call be256_to_le
    lea rdi, [r12+32]
    lea rsi, [r15+288]
    call be256_to_le
    lea rdi, [r12+64]
    lea rsi, [r15+352]
    call be256_to_le
    lea rdi, [r12+96]
    lea rsi, [r15+160]
    call be256_to_le
    lea rdi, [r12+128]
    lea rsi, [r15+192]
    call be256_to_le
    lea rdi, [r15+288]
    call .p_nonzero
    jz .p_invalid
    lea rsi, [rip+.p_order]
    call .p_lt
    test eax, eax
    jz .p_invalid
    lea rdi, [r15+352]
    call .p_nonzero
    jz .p_invalid
    lea rsi, [rip+.p_order]
    call .p_lt
    test eax, eax
    jz .p_invalid
    lea rdi, [r15+160]
    lea rsi, [rip+.p_mod]
    call .p_lt
    test eax, eax
    jz .p_invalid
    lea rdi, [r15+192]
    lea rsi, [rip+.p_mod]
    call .p_lt
    test eax, eax
    jz .p_invalid
    # y^2 == x^3 - 3*x + b, including rejection of (0,0).
    P_OP mod_mul,400,160,160
    P_OP mod_mul,400,400,160
    P_OP mod_sub,400,400,160
    P_OP mod_sub,400,400,160
    P_OP mod_sub,400,400,160
    lea rdi, [r15+400]
    lea rsi, [rip+.p_b]
    mov rdx, rdi
    lea rcx, [rip+.p_mod]
    call mod_add
    P_OP mod_mul,432,192,192
    lea rdi, [r15+400]
    lea rsi, [r15+432]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jz .p_invalid
    # Reduce the 256-bit message hash once (n > 2^255).
    lea rdi, [r15+320]
    lea rsi, [rip+.p_order]
    call .p_lt
    test eax, eax
    jnz .p_hash_reduced
    lea rdi, [r15+320]
    lea rsi, [rip+.p_order]
    mov rdx, rdi
    mov rcx, rsi
    call mod_sub
.p_hash_reduced:
    lea rdi, [r15+352]
    lea rsi, [rip+.p_order_minus_two]
    lea rdx, [r15+400]
    lea rcx, [rip+.p_order]
    call mod_pow
    lea rdi, [r15+320]
    lea rsi, [r15+400]
    lea rdx, [r15+224]
    lea rcx, [rip+.p_order]
    call mod_mul
    lea rdi, [r15+288]
    lea rsi, [r15+400]
    lea rdx, [r15+256]
    lea rcx, [rip+.p_order]
    call mod_mul
    mov ebx, 255
.p_shamir:
    call .p_double
    bt [r15+224], rbx
    jnc .p_skip_g
    lea rdi, [r15+96]
    lea rsi, [rip+.p_generator]
    mov ecx, 8
    rep movsq
    call .p_add
.p_skip_g:
    bt [r15+256], rbx
    jnc .p_next_bit
    lea rdi, [r15+96]
    lea rsi, [r15+160]
    mov ecx, 8
    rep movsq
    call .p_add
.p_next_bit:
    dec ebx
    jns .p_shamir
    lea rdi, [r15+64]
    call .p_nonzero
    jz .p_invalid
    lea rdi, [r15+64]
    lea rsi, [rip+.p_mod_minus_two]
    lea rdx, [r15+400]
    lea rcx, [rip+.p_mod]
    call mod_pow
    P_OP mod_mul,400,400,400
    P_OP mod_mul,432,0,400
    lea rdi, [r15+432]
    lea rsi, [rip+.p_order]
    call .p_lt
    test eax, eax
    jnz .p_x_reduced
    lea rdi, [r15+432]
    lea rsi, [rip+.p_order]
    mov rdx, rdi
    mov rcx, rsi
    call mod_sub
.p_x_reduced:
    lea rdi, [r15+432]
    lea rsi, [r15+288]
    mov edx, 32
    call bytes_equal
    jmp .p_done
.p_invalid:
    xor eax, eax
.p_done:
    add rsp, 800
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.p_nonzero:
    mov rax, [rdi]
    or rax, [rdi+8]
    or rax, [rdi+16]
    or rax, [rdi+24]
    ret
.p_lt:
    mov ecx, 24
.p_lt_loop:
    mov rax, [rdi+rcx]
    cmp rax, [rsi+rcx]
    jb .p_less
    ja .p_not_less
    sub ecx, 8
    jns .p_lt_loop
.p_not_less:
    xor eax, eax
    ret
.p_less:
    mov eax, 1
    ret

.p_double:
    sub rsp, 8
    lea rdi, [r15+64]
    call .p_nonzero
    jz .p_point_return
    lea rdi, [r15+32]
    call .p_nonzero
    jz .p_infinity
    P_OP mod_mul,400,64,64       # delta = z^2
    P_OP mod_mul,432,32,32      # gamma = y^2
    P_OP mod_mul,464,0,432      # beta = x*gamma
    P_OP mod_sub,496,0,400
    P_OP mod_add,528,0,400
    P_OP mod_mul,496,496,528
    P_OP mod_add,528,496,496
    P_OP mod_add,496,496,528    # alpha = 3*(x-delta)*(x+delta)
    P_OP mod_mul,560,496,496
    P_OP mod_add,592,464,464
    P_OP mod_add,592,592,592    # 4 beta
    P_OP mod_add,624,592,592    # 8 beta
    P_OP mod_sub,560,560,624    # X3
    P_OP mod_sub,592,592,560
    P_OP mod_mul,592,496,592
    P_OP mod_mul,624,432,432
    P_OP mod_add,624,624,624
    P_OP mod_add,624,624,624
    P_OP mod_add,624,624,624
    P_OP mod_sub,592,592,624    # Y3
    P_OP mod_add,624,32,64
    P_OP mod_mul,624,624,624
    P_OP mod_sub,624,624,432
    P_OP mod_sub,624,624,400    # Z3
    P_COPY 0,560
    P_COPY 32,592
    P_COPY 64,624
.p_point_return:
    add rsp, 8
    ret
.p_infinity:
    mov rdi, r15
    xor eax, eax
    mov ecx, 12
    rep stosq
    add rsp, 8
    ret

.p_add:
    sub rsp, 8
    lea rdi, [r15+64]
    call .p_nonzero
    jnz .p_add_finite
    P_COPY 0,96
    P_COPY 32,128
    lea rdi, [r15+64]
    xor eax, eax
    mov ecx, 4
    rep stosq
    mov qword ptr [r15+64], 1
    jmp .p_point_return
.p_add_finite:
    P_OP mod_mul,400,64,64
    P_OP mod_mul,432,96,400
    P_OP mod_mul,464,128,64
    P_OP mod_mul,464,464,400
    P_OP mod_sub,496,432,0
    P_OP mod_sub,528,464,32
    lea rdi, [r15+496]
    call .p_nonzero
    jnz .p_add_general
    lea rdi, [r15+528]
    call .p_nonzero
    jnz .p_infinity
    add rsp, 8
    jmp .p_double
.p_add_general:
    P_OP mod_mul,560,496,496
    P_OP mod_mul,592,496,560
    P_OP mod_mul,624,0,560
    P_OP mod_mul,656,528,528
    P_OP mod_sub,656,656,592
    P_OP mod_sub,656,656,624
    P_OP mod_sub,656,656,624
    P_OP mod_sub,688,624,656
    P_OP mod_mul,688,528,688
    P_OP mod_mul,720,32,592
    P_OP mod_sub,688,688,720
    P_OP mod_mul,720,64,496
    P_COPY 0,656
    P_COPY 32,688
    P_COPY 64,720
    jmp .p_point_return

# Dispatcher-family wrapper; activation is checked by evm_precompile_id.
evm_precompile_p256:
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r13, rdx
    mov r14, rcx
    mov rdi, r14
    xor eax, eax
    mov ecx, 9
    rep stosq
    mov eax, 3450
    cmp qword ptr [r12+48], 7
    jb .pp_gas
    mov eax, 6900
.pp_gas:
    mov rdx, [r13+24]
    cmp rdx, rax
    jb .pp_oog
    sub rdx, rax
    mov [r14+8], rdx
    cmp qword ptr [r13+144], 160
    jne .pp_ok
    mov rdi, [r13+136]
    call evm_p256_verify
    test eax, eax
    jz .pp_ok
    mov rdi, r12
    mov esi, 32
    call evm_host_alloc
    test rax, rax
    jz .pp_memory
    mov [r14+24], rax
    mov qword ptr [r14+32], 32
    mov byte ptr [rax+31], 1
.pp_ok:
    xor eax, eax
    jmp .pp_done
.pp_oog:
    mov qword ptr [r14], 2
    jmp .pp_ok
.pp_memory:
    mov eax, 67
.pp_done:
    pop r14
    pop r13
    pop r12
    ret

.section .rodata
.balign 8
.p_mod:
    .quad 0xffffffffffffffff,0x00000000ffffffff,0x0000000000000000,0xffffffff00000001
.p_mod_minus_two:
    .quad 0xfffffffffffffffd,0x00000000ffffffff,0x0000000000000000,0xffffffff00000001
.p_order:
    .quad 0xf3b9cac2fc632551,0xbce6faada7179e84,0xffffffffffffffff,0xffffffff00000000
.p_order_minus_two:
    .quad 0xf3b9cac2fc63254f,0xbce6faada7179e84,0xffffffffffffffff,0xffffffff00000000
.p_b:
    .quad 0x3bce3c3e27d2604b,0x651d06b0cc53b0f6,0xb3ebbd55769886bc,0x5ac635d8aa3a93e7
.p_generator:
    .quad 0xf4a13945d898c296,0x77037d812deb33a0,0xf8bce6e563a440f2,0x6b17d1f2e12c4247
    .quad 0xcbb6406837bf51f5,0x2bce33576b315ece,0x8ee7eb4a7c0f9e16,0x4fe342e2fe1a7f9b
.section .note.GNU-stack,"",@progbits
