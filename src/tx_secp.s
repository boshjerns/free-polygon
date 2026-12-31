.intel_syntax noprefix
.section .text
.global secp_recover

# secp_recover(z32BE,r32BE,s32BE,parity0or1,out64BE) -> 0/-1.
# Public-data recovery only: variable-time, serialized with secp.s scratch.
# Accepts high-s as required by ECRECOVER. Output may alias an input.
.macro SR_OP fn, out, a, b, modulus
    lea rdi, [rsp+\a]
    lea rsi, [rsp+\b]
    lea rdx, [rsp+\out]
    lea rcx, [rip+\modulus]
    call \fn
.endm
secp_recover:
    push r12
    push r13
    push r14
    sub rsp, 768
    mov r12, r8
    mov r13, rcx
    mov r14, rdi
    mov rdi, rsi
    lea rsi, [rsp]
    mov [rsp+736], rdx
    call be256_to_le
    mov rdi, [rsp+736]
    lea rsi, [rsp+32]
    call be256_to_le
    mov rdi, r14
    lea rsi, [rsp+64]
    call be256_to_le
    cmp r13, 1
    ja .sr_bad
    lea rdi, [rsp]
    call .sr_nonzero
    jz .sr_bad
    lea rdi, [rsp]
    lea rsi, [rip+secp_n]
    call .sr_lt
    test eax, eax
    jz .sr_bad
    lea rdi, [rsp+32]
    call .sr_nonzero
    jz .sr_bad
    lea rdi, [rsp+32]
    lea rsi, [rip+secp_n]
    call .sr_lt
    test eax, eax
    jz .sr_bad

    # R.x = r; R.y is a square root of r^3+7 with the requested parity.
    SR_OP mod_mul, 512, 0, 0, secp_p
    SR_OP mod_mul, 512, 512, 0, secp_p
    lea rdi, [rsp+512]
    lea rsi, [rip+sr_seven]
    mov rdx, rdi
    lea rcx, [rip+secp_p]
    call mod_add
    lea rdi, [rsp+512]
    lea rsi, [rip+sr_sqrt_exp]
    lea rdx, [rsp+544]
    lea rcx, [rip+secp_p]
    call mod_pow
    SR_OP mod_mul, 576, 544, 544, secp_p
    lea rdi, [rsp+576]
    lea rsi, [rsp+512]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jz .sr_bad
    mov rax, [rsp+544]
    and eax, 1
    cmp rax, r13
    je .sr_y_ok
    lea rdi, [rip+sr_zero]
    lea rsi, [rsp+544]
    mov rdx, rsi
    lea rcx, [rip+secp_p]
    call mod_sub
.sr_y_ok:
    lea rdi, [rsp]
    lea rsi, [rsp+128]
    call le256_to_be
    lea rdi, [rsp+544]
    lea rsi, [rsp+160]
    call le256_to_be

    # u1 = -z/r mod n; u2 = s/r mod n; Q = u1*G + u2*R.
    lea rdi, [rsp+64]
    lea rsi, [rip+secp_n]
    call .sr_lt
    test eax, eax
    jnz .sr_z_ok
    lea rdi, [rsp+64]
    lea rsi, [rip+secp_n]
    mov rdx, rdi
    mov rcx, rsi
    call mod_sub
.sr_z_ok:
    lea rdi, [rsp]
    lea rsi, [rip+sr_n_minus_two]
    lea rdx, [rsp+96]
    lea rcx, [rip+secp_n]
    call mod_pow
    SR_OP mod_mul, 512, 64, 96, secp_n
    lea rdi, [rip+sr_zero]
    lea rsi, [rsp+512]
    mov rdx, rsi
    lea rcx, [rip+secp_n]
    call mod_sub
    lea rdi, [rsp+512]
    lea rsi, [rsp+192]
    call le256_to_be
    SR_OP mod_mul, 544, 32, 96, secp_n
    lea rdi, [rsp+544]
    lea rsi, [rsp+224]
    call le256_to_be
    lea rdi, [rsp+224]
    lea rsi, [rsp+128]
    lea rdx, [rsp+320]
    call secp_multiply
    test eax, eax
    jnz .sr_bad
    lea rdi, [rsp+64]
    call .sr_nonzero
    jnz .sr_two_points
    lea rsi, [rsp+320]
    mov rdi, r12
    mov ecx, 8
    rep movsq
    jmp .sr_ok
.sr_two_points:
    lea rdi, [rsp+192]
    lea rsi, [rsp+256]
    call secp_pubkey
    test eax, eax
    jnz .sr_bad
    lea rdi, [rsp+256]
    lea rsi, [rsp+384]
    call be256_to_le
    lea rdi, [rsp+288]
    lea rsi, [rsp+416]
    call be256_to_le
    lea rdi, [rsp+320]
    lea rsi, [rsp+448]
    call be256_to_le
    lea rdi, [rsp+352]
    lea rsi, [rsp+480]
    call be256_to_le
    lea rdi, [rsp+384]
    lea rsi, [rsp+448]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jnz .sr_double
    SR_OP mod_sub, 512, 480, 416, secp_p
    SR_OP mod_sub, 544, 448, 384, secp_p
    jmp .sr_slope
.sr_double:
    lea rdi, [rsp+416]
    lea rsi, [rsp+480]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jz .sr_bad
    lea rdi, [rsp+416]
    call .sr_nonzero
    jz .sr_bad
    SR_OP mod_mul, 512, 384, 384, secp_p
    SR_OP mod_add, 576, 512, 512, secp_p
    SR_OP mod_add, 512, 512, 576, secp_p
    SR_OP mod_add, 544, 416, 416, secp_p
.sr_slope:
    lea rdi, [rsp+544]
    lea rsi, [rip+sr_p_minus_two]
    lea rdx, [rsp+576]
    lea rcx, [rip+secp_p]
    call mod_pow
    SR_OP mod_mul, 608, 512, 576, secp_p
    SR_OP mod_mul, 640, 608, 608, secp_p
    SR_OP mod_sub, 640, 640, 384, secp_p
    SR_OP mod_sub, 640, 640, 448, secp_p
    SR_OP mod_sub, 672, 384, 640, secp_p
    SR_OP mod_mul, 672, 608, 672, secp_p
    SR_OP mod_sub, 672, 672, 416, secp_p
    lea rdi, [rsp+640]
    mov rsi, r12
    call le256_to_be
    lea rdi, [rsp+672]
    lea rsi, [r12+32]
    call le256_to_be
.sr_ok:
    xor eax, eax
    jmp .sr_return
.sr_bad:
    mov eax, -1
.sr_return:
    add rsp, 768
    pop r14
    pop r13
    pop r12
    ret
.sr_nonzero:
    mov rax, [rdi]
    or rax, [rdi+8]
    or rax, [rdi+16]
    or rax, [rdi+24]
    ret
.sr_lt:
    mov eax, 24
.sr_lt_loop:
    mov rdx, [rdi+rax]
    cmp rdx, [rsi+rax]
    jb .sr_lt_yes
    ja .sr_lt_no
    sub eax, 8
    jns .sr_lt_loop
.sr_lt_no:
    xor eax, eax
    ret
.sr_lt_yes:
    mov eax, 1
    ret

.section .rodata
.align 8
sr_zero: .quad 0,0,0,0
sr_seven: .quad 7,0,0,0
sr_sqrt_exp: .quad 0xffffffffbfffff0c,-1,-1,0x3fffffffffffffff
sr_p_minus_two: .quad 0xfffffffefffffc2d,-1,-1,-1
sr_n_minus_two: .quad 0xbfd25e8cd036413f,0xbaaedce6af48a03b,-2,-1
.section .note.GNU-stack,"",@progbits
