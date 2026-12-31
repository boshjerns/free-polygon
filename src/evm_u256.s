.intel_syntax noprefix
.section .text
.global evm_u256_mul, evm_u256_mul512, evm_u256_udivrem, evm_u256_divmod
.global evm_u256_sdivmod, evm_u256_addmod, evm_u256_mulmod, evm_u256_exp

# 256-bit words are four little-endian u64 limbs. Outputs may alias inputs.

# evm_u256_mul(rdi=a, rsi=b, rdx=out): out = a*b mod 2^256.
evm_u256_mul:
    push rbx
    mov rbx, rdx
    # row 0: a0 * b
    mov rax, [rdi]
    mul qword ptr [rsi]
    mov r8, rax
    mov rcx, rdx
    mov rax, [rdi]
    mul qword ptr [rsi+8]
    add rax, rcx
    adc rdx, 0
    mov r9, rax
    mov rcx, rdx
    mov rax, [rdi]
    mul qword ptr [rsi+16]
    add rax, rcx
    adc rdx, 0
    mov r10, rax
    mov rcx, rdx
    mov r11, [rdi]
    imul r11, [rsi+24]
    add r11, rcx
    # row 1: a1 * b0..b2 at limb 1
    mov rax, [rdi+8]
    mul qword ptr [rsi]
    add r9, rax
    adc rdx, 0
    mov rcx, rdx
    mov rax, [rdi+8]
    mul qword ptr [rsi+8]
    add rax, rcx
    adc rdx, 0
    add r10, rax
    adc rdx, 0
    mov rcx, rdx
    mov rax, [rdi+8]
    imul rax, [rsi+16]
    add rax, rcx
    add r11, rax
    # row 2: a2 * b0..b1 at limb 2
    mov rax, [rdi+16]
    mul qword ptr [rsi]
    add r10, rax
    adc rdx, 0
    mov rcx, rdx
    mov rax, [rdi+16]
    imul rax, [rsi+8]
    add rax, rcx
    add r11, rax
    # row 3: a3 * b0 at limb 3
    mov rax, [rdi+24]
    imul rax, [rsi]
    add r11, rax
    mov [rbx], r8
    mov [rbx+8], r9
    mov [rbx+16], r10
    mov [rbx+24], r11
    pop rbx
    ret

# evm_u256_mul512(rdi=a, rsi=b, rdx=out8): out = full 512-bit product.
# out must not alias a or b.
evm_u256_mul512:
    push rbx
    push r12
    mov rbx, rdx
    xor eax, eax
    mov [rbx], rax
    mov [rbx+8], rax
    mov [rbx+16], rax
    mov [rbx+24], rax
    mov [rbx+32], rax
    mov [rbx+40], rax
    mov [rbx+48], rax
    mov [rbx+56], rax
    xor r8d, r8d                 # i
.m5_row:
    mov r12, [rdi+r8*8]
    xor ecx, ecx                 # carry
    xor r9d, r9d                 # j
.m5_col:
    mov rax, r12
    mul qword ptr [rsi+r9*8]
    add rax, rcx
    adc rdx, 0
    lea r10, [r8+r9]
    add [rbx+r10*8], rax
    adc rdx, 0
    mov rcx, rdx
    inc r9
    cmp r9, 4
    jb .m5_col
    mov [rbx+r8*8+32], rcx
    inc r8
    cmp r8, 4
    jb .m5_row
    pop r12
    pop rbx
    ret

# evm_u256_udivrem(rdi=u, rsi=ulen limbs (1..8), rdx=v (4 limbs, nonzero),
#                  rcx=q (ulen limbs), r8=r (4 limbs)).
# Knuth algorithm D with 64-bit digits. q and r must not alias u or v.
evm_u256_udivrem:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 168
    # locals: [rsp+0..72) un (9 limbs), [rsp+80..112) vn, [rsp+120] q ptr,
    # [rsp+128] r ptr, [rsp+136] s, [rsp+144] n, [rsp+152] m
    mov [rsp+120], rcx
    mov [rsp+128], r8
    mov r12, rdi                 # u
    mov r13, rdx                 # v
    # zero q
    xor eax, eax
    xor r9d, r9d
.dv_zq:
    mov [rcx+r9*8], rax
    inc r9
    cmp r9, rsi
    jb .dv_zq
    # m = significant limbs of u
    mov r15, rsi
.dv_m:
    test r15, r15
    jz .dv_mdone
    cmp qword ptr [r12+r15*8-8], 0
    jne .dv_mdone
    dec r15
    jmp .dv_m
.dv_mdone:
    # n = significant limbs of v
    mov r14d, 4
.dv_n:
    cmp qword ptr [r13+r14*8-8], 0
    jne .dv_ndone
    dec r14
    jnz .dv_n
    jmp .dv_ret                  # v == 0: caller contract violation, leave q=0
.dv_ndone:
    mov [rsp+144], r14
    mov [rsp+152], r15
    cmp r15, r14
    jae .dv_real
    # u < v in limb count: q = 0, r = u (fits in n <= 4 limbs)
    mov r8, [rsp+128]
    xor r9d, r9d
.dv_copyr:
    xor eax, eax
    cmp r9, r15
    jae .dv_cr_store
    mov rax, [r12+r9*8]
.dv_cr_store:
    mov [r8+r9*8], rax
    inc r9
    cmp r9, 4
    jb .dv_copyr
    jmp .dv_ret
.dv_real:
    cmp r14, 1
    jne .dv_long
    # short division by one limb
    mov rbx, [r13]
    mov rcx, [rsp+120]
    xor edx, edx
    mov r9, r15
.dv_short:
    dec r9
    mov rax, [r12+r9*8]
    div rbx
    mov [rcx+r9*8], rax
    test r9, r9
    jnz .dv_short
    mov r8, [rsp+128]
    mov [r8], rdx
    xor eax, eax
    mov [r8+8], rax
    mov [r8+16], rax
    mov [r8+24], rax
    jmp .dv_ret
.dv_long:
    # s = leading zeros of v[n-1]
    mov rax, [r13+r14*8-8]
    bsr rax, rax
    mov ecx, 63
    sub ecx, eax
    mov [rsp+136], rcx
    # vn = v << s
    mov r9, r14
.dv_vn:
    dec r9
    mov rax, [r13+r9*8]
    test r9, r9
    jz .dv_vn_last
    mov rdx, [r13+r9*8-8]
    shld rax, rdx, cl
    mov [rsp+80+r9*8], rax
    jmp .dv_vn
.dv_vn_last:
    shl rax, cl
    mov [rsp+80], rax
    # un[m] = u[m-1] >> (64-s); un[i] = u << s
    xor eax, eax
    mov rdx, [r12+r15*8-8]
    shld rax, rdx, cl
    mov [rsp+r15*8], rax
    mov r9, r15
.dv_un:
    dec r9
    mov rax, [r12+r9*8]
    test r9, r9
    jz .dv_un_last
    mov rdx, [r12+r9*8-8]
    shld rax, rdx, cl
    mov [rsp+r9*8], rax
    jmp .dv_un
.dv_un_last:
    shl rax, cl
    mov [rsp], rax
    # main loop j = m-n .. 0; rbp = j
    mov rbp, r15
    sub rbp, r14
    mov r13, [rsp+80+r14*8-8]    # d = vn[n-1]
.dv_j:
    lea r10, [rbp+r14]           # j+n
    mov rdx, [rsp+r10*8]         # un[j+n]
    mov rax, [rsp+r10*8-8]       # un[j+n-1]
    cmp rdx, r13
    jb .dv_div
    # qhat = 2^64-1, rhat = un[j+n-1] + d
    mov rbx, -1
    mov rcx, rax
    add rcx, r13
    jc .dv_mulsub                # rhat >= 2^64: no correction
    jmp .dv_correct
.dv_div:
    div r13
    mov rbx, rax                 # qhat
    mov rcx, rdx                 # rhat
.dv_correct:
    # while qhat*vn[n-2] > rhat:un[j+n-2]
    mov rax, rbx
    mul qword ptr [rsp+80+r14*8-16]
    cmp rdx, rcx
    jb .dv_mulsub
    ja .dv_dec
    cmp rax, [rsp+r10*8-16]
    jbe .dv_mulsub
.dv_dec:
    dec rbx
    add rcx, r13
    jnc .dv_correct
.dv_mulsub:
    # un[j..j+n] -= qhat * vn
    xor ecx, ecx                 # carry
    xor r9d, r9d
.dv_ms:
    mov rax, rbx
    mul qword ptr [rsp+80+r9*8]
    add rax, rcx
    adc rdx, 0
    lea r11, [rbp+r9]
    sub [rsp+r11*8], rax
    adc rdx, 0
    mov rcx, rdx
    inc r9
    cmp r9, r14
    jb .dv_ms
    sub [rsp+r10*8], rcx
    jnc .dv_store
    # add back: un[j..j+n] += vn (carry chain kept with dec/lea)
    dec rbx
    xor r9d, r9d
    mov r11, rbp
    mov rcx, r14
    clc
.dv_ab:
    mov rax, [rsp+80+r9*8]
    adc [rsp+r11*8], rax
    lea r9, [r9+1]
    lea r11, [r11+1]
    dec rcx
    jnz .dv_ab
    adc qword ptr [rsp+r11*8], 0
.dv_store:
    mov rax, [rsp+120]
    mov [rax+rbp*8], rbx
    dec rbp
    jns .dv_j
    # remainder = un[0..n-1] >> s
    mov rcx, [rsp+136]
    mov r8, [rsp+128]
    xor r9d, r9d
.dv_rem:
    mov rax, [rsp+r9*8]
    mov rdx, [rsp+r9*8+8]
    shrd rax, rdx, cl
    mov [r8+r9*8], rax
    inc r9
    cmp r9, r14
    jb .dv_rem
    xor eax, eax
.dv_remz:
    cmp r9, 4
    jae .dv_ret
    mov [r8+r9*8], rax
    inc r9
    jmp .dv_remz
.dv_ret:
    add rsp, 168
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# evm_u256_divmod(rdi=a, rsi=b, rdx=q, rcx=r). b == 0 gives q = r = 0 (EVM).
evm_u256_divmod:
    push rbx
    push r12
    push r13
    sub rsp, 80
    mov rbx, rdx
    mov r12, rcx
    mov rax, [rsi]
    or rax, [rsi+8]
    or rax, [rsi+16]
    or rax, [rsi+24]
    jz .dm_zero
    # copy inputs so outputs may alias
    mov rax, [rdi]
    mov [rsp], rax
    mov rax, [rdi+8]
    mov [rsp+8], rax
    mov rax, [rdi+16]
    mov [rsp+16], rax
    mov rax, [rdi+24]
    mov [rsp+24], rax
    mov rax, [rsi]
    mov [rsp+32], rax
    mov rax, [rsi+8]
    mov [rsp+40], rax
    mov rax, [rsi+16]
    mov [rsp+48], rax
    mov rax, [rsi+24]
    mov [rsp+56], rax
    lea rdi, [rsp]
    mov esi, 4
    lea rdx, [rsp+32]
    mov rcx, rbx
    mov r8, r12
    call evm_u256_udivrem
    jmp .dm_ret
.dm_zero:
    xor eax, eax
    mov [rbx], rax
    mov [rbx+8], rax
    mov [rbx+16], rax
    mov [rbx+24], rax
    mov [r12], rax
    mov [r12+8], rax
    mov [r12+16], rax
    mov [r12+24], rax
.dm_ret:
    add rsp, 80
    pop r13
    pop r12
    pop rbx
    ret

# negate 4 limbs at [rdi] in place (two's complement)
.u_neg:
    not qword ptr [rdi]
    not qword ptr [rdi+8]
    not qword ptr [rdi+16]
    not qword ptr [rdi+24]
    add qword ptr [rdi], 1
    adc qword ptr [rdi+8], 0
    adc qword ptr [rdi+16], 0
    adc qword ptr [rdi+24], 0
    ret

# evm_u256_sdivmod(rdi=a, rsi=b, rdx=q, rcx=r): signed SDIV/SMOD semantics.
# q truncates toward zero; r has the sign of a. b == 0 gives 0, 0.
evm_u256_sdivmod:
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 72
    mov rbx, rdx
    mov r12, rcx
    mov rax, [rdi]
    mov [rsp], rax
    mov rax, [rdi+8]
    mov [rsp+8], rax
    mov rax, [rdi+16]
    mov [rsp+16], rax
    mov rax, [rdi+24]
    mov [rsp+24], rax
    mov rax, [rsi]
    mov [rsp+32], rax
    mov rax, [rsi+8]
    mov [rsp+40], rax
    mov rax, [rsi+16]
    mov [rsp+48], rax
    mov rax, [rsi+24]
    mov [rsp+56], rax
    mov r13, [rsp+24]
    shr r13, 63                  # sign a
    mov r14, [rsp+56]
    shr r14, 63                  # sign b
    test r13, r13
    jz .sd_apos
    lea rdi, [rsp]
    call .u_neg
.sd_apos:
    test r14, r14
    jz .sd_bpos
    lea rdi, [rsp+32]
    call .u_neg
.sd_bpos:
    lea rdi, [rsp]
    lea rsi, [rsp+32]
    mov rdx, rbx
    mov rcx, r12
    call evm_u256_divmod
    mov rax, r13
    xor rax, r14
    jz .sd_qpos
    mov rdi, rbx
    call .u_neg
.sd_qpos:
    test r13, r13
    jz .sd_ret
    mov rdi, r12
    call .u_neg
.sd_ret:
    add rsp, 72
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# evm_u256_addmod(rdi=a, rsi=b, rdx=m, rcx=out): (a+b) mod m, m == 0 -> 0.
evm_u256_addmod:
    push rbx
    push r12
    sub rsp, 120
    mov rbx, rcx
    mov rax, [rdx]
    or rax, [rdx+8]
    or rax, [rdx+16]
    or rax, [rdx+24]
    jz .am_zero
    mov r12, rdx
    mov rax, [rdi]
    add rax, [rsi]
    mov [rsp], rax
    mov rax, [rdi+8]
    adc rax, [rsi+8]
    mov [rsp+8], rax
    mov rax, [rdi+16]
    adc rax, [rsi+16]
    mov [rsp+16], rax
    mov rax, [rdi+24]
    adc rax, [rsi+24]
    mov [rsp+24], rax
    mov eax, 0
    adc eax, 0
    mov [rsp+32], rax
    mov rax, [r12]
    mov [rsp+40], rax
    mov rax, [r12+8]
    mov [rsp+48], rax
    mov rax, [r12+16]
    mov [rsp+56], rax
    mov rax, [r12+24]
    mov [rsp+64], rax
    lea rdi, [rsp]
    mov esi, 5
    lea rdx, [rsp+40]
    lea rcx, [rsp+72]            # q: 5 limbs scratch
    mov r8, rbx
    call evm_u256_udivrem
    jmp .am_ret
.am_zero:
    xor eax, eax
    mov [rbx], rax
    mov [rbx+8], rax
    mov [rbx+16], rax
    mov [rbx+24], rax
.am_ret:
    add rsp, 120
    pop r12
    pop rbx
    ret

# evm_u256_mulmod(rdi=a, rsi=b, rdx=m, rcx=out): (a*b) mod m over 512 bits.
evm_u256_mulmod:
    push rbx
    push r12
    sub rsp, 168
    mov rbx, rcx
    mov rax, [rdx]
    or rax, [rdx+8]
    or rax, [rdx+16]
    or rax, [rdx+24]
    jz .mm_zero
    mov rax, [rdx]
    mov [rsp+64], rax
    mov rax, [rdx+8]
    mov [rsp+72], rax
    mov rax, [rdx+16]
    mov [rsp+80], rax
    mov rax, [rdx+24]
    mov [rsp+88], rax
    lea rdx, [rsp]
    call evm_u256_mul512
    lea rdi, [rsp]
    mov esi, 8
    lea rdx, [rsp+64]
    lea rcx, [rsp+96]            # q: 8 limbs scratch
    mov r8, rbx
    call evm_u256_udivrem
    jmp .mm_ret
.mm_zero:
    xor eax, eax
    mov [rbx], rax
    mov [rbx+8], rax
    mov [rbx+16], rax
    mov [rbx+24], rax
.mm_ret:
    add rsp, 168
    pop r12
    pop rbx
    ret

# evm_u256_exp(rdi=base, rsi=exponent, rdx=out): base^exponent mod 2^256.
evm_u256_exp:
    push rbp
    push rbx
    push r12
    sub rsp, 104
    # [rsp] base, [rsp+32] result, [rsp+64] exponent
    mov rbx, rdx
    mov rax, [rdi]
    mov [rsp], rax
    mov rax, [rdi+8]
    mov [rsp+8], rax
    mov rax, [rdi+16]
    mov [rsp+16], rax
    mov rax, [rdi+24]
    mov [rsp+24], rax
    mov rax, [rsi]
    mov [rsp+64], rax
    mov rax, [rsi+8]
    mov [rsp+72], rax
    mov rax, [rsi+16]
    mov [rsp+80], rax
    mov rax, [rsi+24]
    mov [rsp+88], rax
    mov qword ptr [rsp+32], 1
    xor eax, eax
    mov [rsp+40], rax
    mov [rsp+48], rax
    mov [rsp+56], rax
    # highest set bit of exponent -> rbp (or done if zero)
    mov ebp, 3
.ex_top:
    mov rax, [rsp+64+rbp*8]
    test rax, rax
    jnz .ex_found
    dec rbp
    jns .ex_top
    jmp .ex_done
.ex_found:
    bsr rax, rax
    shl rbp, 6
    add rbp, rax
.ex_loop:
    lea rdi, [rsp+32]
    lea rsi, [rsp+32]
    lea rdx, [rsp+32]
    call evm_u256_mul
    bt qword ptr [rsp+64], rbp
    jnc .ex_next
    lea rdi, [rsp+32]
    lea rsi, [rsp]
    lea rdx, [rsp+32]
    call evm_u256_mul
.ex_next:
    dec rbp
    jns .ex_loop
.ex_done:
    mov rax, [rsp+32]
    mov [rbx], rax
    mov rax, [rsp+40]
    mov [rbx+8], rax
    mov rax, [rsp+48]
    mov [rbx+16], rax
    mov rax, [rsp+56]
    mov [rbx+24], rax
    add rsp, 104
    pop r12
    pop rbx
    pop rbp
    ret

.section .note.GNU-stack,"",@progbits
