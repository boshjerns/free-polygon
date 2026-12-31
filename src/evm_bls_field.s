.intel_syntax noprefix
.section .text
.global bls_fp_add,bls_fp_sub,bls_fp_neg,bls_fp_mul,bls_fp_pow,bls_fp_inv,bls_fp_sqrt
.global bls_fp_to_mont,bls_fp_from_mont,bls_fp_decode,bls_fp_encode,bls_fp_sgn0
.global bls_fp2_add,bls_fp2_sub,bls_fp2_neg,bls_fp2_mul,bls_fp2_inv,bls_fp2_sqrt,bls_fp2_sgn0
# Fp uses six LE64 limbs in normalized Montgomery form R=2^384. Public data.
bls_fp_add:
    mov rax,[rdi]
    add rax,[rsi]
    mov [rdx],rax
    mov rax,[rdi+8]
    adc rax,[rsi+8]
    mov [rdx+8],rax
    mov rax,[rdi+16]
    adc rax,[rsi+16]
    mov [rdx+16],rax
    mov rax,[rdi+24]
    adc rax,[rsi+24]
    mov [rdx+24],rax
    mov rax,[rdi+32]
    adc rax,[rsi+32]
    mov [rdx+32],rax
    mov rax,[rdi+40]
    adc rax,[rsi+40]
    mov [rdx+40],rax
    lea r8,[rip+bls_fp_modulus]
    mov ecx,40
.bf_add_compare:
    mov rax,[rdx+rcx]
    cmp rax,[r8+rcx]
    jb .bf_return
    ja .bf_add_reduce
    sub ecx,8
    jns .bf_add_compare
.bf_add_reduce:
    mov rdi,rdx
    mov rsi,r8
    jmp bls_fp_sub
.bf_return:
    ret
bls_fp_sub:
    mov rax,[rdi]
    sub rax,[rsi]
    mov [rdx],rax
    mov rax,[rdi+8]
    sbb rax,[rsi+8]
    mov [rdx+8],rax
    mov rax,[rdi+16]
    sbb rax,[rsi+16]
    mov [rdx+16],rax
    mov rax,[rdi+24]
    sbb rax,[rsi+24]
    mov [rdx+24],rax
    mov rax,[rdi+32]
    sbb rax,[rsi+32]
    mov [rdx+32],rax
    mov rax,[rdi+40]
    sbb rax,[rsi+40]
    mov [rdx+40],rax
    jnc .bf_return
    lea r8,[rip+bls_fp_modulus]
    mov rax,[r8]
    add [rdx],rax
    mov rax,[r8+8]
    adc [rdx+8],rax
    mov rax,[r8+16]
    adc [rdx+16],rax
    mov rax,[r8+24]
    adc [rdx+24],rax
    mov rax,[r8+32]
    adc [rdx+32],rax
    mov rax,[r8+40]
    adc [rdx+40],rax
    ret
bls_fp_neg:
    mov rdx,rsi
    mov rsi,rdi
    lea rdi,[rip+bls_fp_zero]
    jmp bls_fp_sub

# Product followed by six Montgomery reduction rounds. Aliasing is safe.
bls_fp_mul:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,120
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov rdi,rsp
    xor eax,eax
    mov ecx,14
    rep stosq
    xor ebp,ebp
.bf_mul_row:
    mov r8,[r12+rbp*8]
    xor ecx,ecx
    xor r9d,r9d
.bf_mul_col:
    mov rax,r8
    mul qword ptr [r13+r9*8]
    add rax,rcx
    adc rdx,0
    lea r10,[rbp+r9]
    add [rsp+r10*8],rax
    adc rdx,0
    mov rcx,rdx
    inc r9
    cmp r9,6
    jb .bf_mul_col
    mov [rsp+rbp*8+48],rcx
    inc rbp
    cmp rbp,6
    jb .bf_mul_row
    lea r12,[rip+bls_fp_modulus]
    mov r15,0x89f3fffcfffcfffd
    xor ebp,ebp
.bf_reduce_row:
    mov r8,[rsp+rbp*8]
    imul r8,r15
    xor ecx,ecx
    xor r9d,r9d
.bf_reduce_col:
    mov rax,r8
    mul qword ptr [r12+r9*8]
    add rax,rcx
    adc rdx,0
    lea r10,[rbp+r9]
    add [rsp+r10*8],rax
    adc rdx,0
    mov rcx,rdx
    inc r9
    cmp r9,6
    jb .bf_reduce_col
    lea r10,[rbp+6]
    add [rsp+r10*8],rcx
    jnc .bf_reduce_next
.bf_carry:
    lea r10,[r10+1]
    adc qword ptr [rsp+r10*8],0
    jc .bf_carry
.bf_reduce_next:
    inc rbp
    cmp rbp,6
    jb .bf_reduce_row
    lea rsi,[rsp+48]
    mov rdi,r14
    mov ecx,6
    rep movsq
    mov ecx,40
.bf_final_compare:
    mov rax,[r14+rcx]
    cmp rax,[r12+rcx]
    jb .bf_mul_done
    ja .bf_final_reduce
    sub ecx,8
    jns .bf_final_compare
.bf_final_reduce:
    mov rdi,r14
    mov rsi,r12
    mov rdx,r14
    call bls_fp_sub
.bf_mul_done:
    add rsp,120
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

bls_fp_to_mont:
    mov rdx,rsi
    lea rsi,[rip+bls_fp_r2]
    jmp bls_fp_mul
bls_fp_from_mont:
    mov rdx,rsi
    lea rsi,[rip+.bf_canonical_one]
    jmp bls_fp_mul

# Fixed384-bit ordinary LE exponent. Stack-local result/base supports aliasing.
bls_fp_pow:
    push r12
    push r13
    push r14
    push r15
    sub rsp,104
    mov r12,rsi
    mov r13,rdx
    mov rsi,rdi
    lea rdi,[rsp+48]
    mov ecx,6
    rep movsq
    mov rdi,rsp
    lea rsi,[rip+bls_fp_one]
    mov ecx,6
    rep movsq
    mov r14d,383
.bf_pow_bit:
    mov rdi,rsp
    mov rsi,rsp
    mov rdx,rsp
    call bls_fp_mul
    bt [r12],r14
    jnc .bf_pow_next
    mov rdi,rsp
    lea rsi,[rsp+48]
    mov rdx,rsp
    call bls_fp_mul
.bf_pow_next:
    dec r14d
    jns .bf_pow_bit
    mov rdi,r13
    mov rsi,rsp
    mov ecx,6
    rep movsq
    add rsp,104
    pop r15
    pop r14
    pop r13
    pop r12
    ret
bls_fp_inv:
    mov rdx,rsi
    lea rsi,[rip+.bf_pminus2]
    jmp bls_fp_pow
bls_fp_sqrt:
    push r12
    push r13
    sub rsp,104
    mov r13,rsi
    mov rsi,rdi
    mov rdi,rsp
    mov ecx,6
    rep movsq
    mov r12,rsp
    mov rdi,r12
    mov rdx,r13
    lea rsi,[rip+.bf_sqrtexp]
    call bls_fp_pow
    mov rdi,r13
    mov rsi,r13
    lea rdx,[rsp+48]
    call bls_fp_mul
    mov rdi,r12
    lea rsi,[rsp+48]
    mov ecx,48
    repe cmpsb
    sete al
    movzx eax,al
    add rsp,104
    pop r13
    pop r12
    ret

bls_fp_decode:
    push r12
    push r13
    sub rsp,56
    mov r12,rdi
    mov r13,rsi
    mov rax,[r12]
    or rax,[r12+8]
    jnz .bf_decode_bad
    xor ecx,ecx
    mov edx,56
.bf_decode_limb:
    mov rax,[r12+rdx]
    bswap rax
    mov [rsp+rcx],rax
    sub edx,8
    add ecx,8
    cmp ecx,48
    jb .bf_decode_limb
    lea rsi,[rip+bls_fp_modulus]
    mov ecx,40
.bf_decode_compare:
    mov rax,[rsp+rcx]
    cmp rax,[rsi+rcx]
    jb .bf_decode_valid
    ja .bf_decode_bad
    sub ecx,8
    jns .bf_decode_compare
.bf_decode_bad:
    mov eax,-1
    jmp .bf_decode_done
.bf_decode_valid:
    mov rdi,rsp
    mov rsi,r13
    call bls_fp_to_mont
    xor eax,eax
.bf_decode_done:
    add rsp,56
    pop r13
    pop r12
    ret
bls_fp_encode:
    push r12
    sub rsp,48
    mov r12,rsi
    mov rsi,rsp
    call bls_fp_from_mont
    mov qword ptr [r12],0
    mov qword ptr [r12+8],0
    xor ecx,ecx
    mov edx,56
.bf_encode_limb:
    mov rax,[rsp+rcx]
    bswap rax
    mov [r12+rdx],rax
    sub edx,8
    add ecx,8
    cmp ecx,48
    jb .bf_encode_limb
    add rsp,48
    pop r12
    ret
bls_fp_sgn0:
    sub rsp,56
    mov rsi,rsp
    call bls_fp_from_mont
    mov eax,[rsp]
    and eax,1
    add rsp,56
    ret

bls_fp2_add:
    push r12
    push r13
    push r14
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    call bls_fp_add
    lea rdi,[r12+48]
    lea rsi,[r13+48]
    lea rdx,[r14+48]
    call bls_fp_add
    pop r14
    pop r13
    pop r12
    ret
bls_fp2_sub:
    push r12
    push r13
    push r14
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    call bls_fp_sub
    lea rdi,[r12+48]
    lea rsi,[r13+48]
    lea rdx,[r14+48]
    call bls_fp_sub
    pop r14
    pop r13
    pop r12
    ret
bls_fp2_neg:
    push r12
    push r13
    sub rsp,8
    mov r12,rdi
    mov r13,rsi
    call bls_fp_neg
    lea rdi,[r12+48]
    lea rsi,[r13+48]
    call bls_fp_neg
    add rsp,8
    pop r13
    pop r12
    ret
bls_fp2_mul:
    push r12
    push r13
    push r14
    sub rsp,240
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov rdx,rsp
    call bls_fp_mul
    lea rdi,[r12+48]
    lea rsi,[r13+48]
    lea rdx,[rsp+48]
    call bls_fp_mul
    mov rdi,r12
    lea rsi,[r12+48]
    lea rdx,[rsp+96]
    call bls_fp_add
    mov rdi,r13
    lea rsi,[r13+48]
    lea rdx,[rsp+144]
    call bls_fp_add
    lea rdi,[rsp+96]
    lea rsi,[rsp+144]
    lea rdx,[rsp+192]
    call bls_fp_mul
    lea rdi,[rsp+192]
    mov rsi,rsp
    mov rdx,rdi
    call bls_fp_sub
    lea rdi,[rsp+192]
    lea rsi,[rsp+48]
    lea rdx,[r14+48]
    call bls_fp_sub
    mov rdi,rsp
    lea rsi,[rsp+48]
    mov rdx,r14
    call bls_fp_sub
    add rsp,240
    pop r14
    pop r13
    pop r12
    ret
bls_fp2_inv:
    push r12
    push r13
    sub rsp,104
    mov r12,rdi
    mov r13,rsi
    mov rsi,rdi
    mov rdx,rsp
    call bls_fp_mul
    lea rdi,[r12+48]
    mov rsi,rdi
    lea rdx,[rsp+48]
    call bls_fp_mul
    mov rdi,rsp
    lea rsi,[rsp+48]
    mov rdx,rsp
    call bls_fp_add
    mov rdi,rsp
    mov rsi,rsp
    call bls_fp_inv
    mov rdi,r12
    mov rsi,rsp
    mov rdx,r13
    call bls_fp_mul
    lea rdi,[r12+48]
    mov rsi,rsp
    lea rdx,[r13+48]
    call bls_fp_mul
    lea rdi,[r13+48]
    mov rsi,rdi
    call bls_fp_neg
    add rsp,104
    pop r13
    pop r12
    ret

# Fp2 square root through the norm; candidate selection is verified exactly.
bls_fp2_sqrt:
    push r12
    push r13
    push r14
    sub rsp,288
    mov r12,rdi
    mov r13,rsi
    mov rdi,rsp
    mov rsi,r12
    mov ecx,12
    rep movsq                 # preserve input for output aliasing
    mov r12,rsp
    mov rax,[r12+48]
    or rax,[r12+56]
    or rax,[r12+64]
    or rax,[r12+72]
    or rax,[r12+80]
    or rax,[r12+88]
    jz .bf2_sqrt_real
    mov rdi,r12
    mov rsi,rdi
    lea rdx,[rsp+96]
    call bls_fp_mul
    lea rdi,[r12+48]
    mov rsi,rdi
    lea rdx,[rsp+144]
    call bls_fp_mul
    lea rdi,[rsp+96]
    lea rsi,[rsp+144]
    mov rdx,rdi
    call bls_fp_add
    lea rdi,[rsp+96]
    mov rsi,rdi
    call bls_fp_sqrt
    test eax,eax
    jz .bf2_sqrt_done
    mov rdi,r12
    lea rsi,[rsp+96]
    lea rdx,[rsp+144]
    call bls_fp_add
    lea rdi,[rsp+144]
    lea rsi,[rip+.bf_half]
    mov rdx,rdi
    call bls_fp_mul
    lea rdi,[rsp+144]
    lea rsi,[rsp+192]
    call bls_fp_sqrt
    test eax,eax
    jnz .bf2_sqrt_x
    mov rdi,r12
    lea rsi,[rsp+96]
    lea rdx,[rsp+144]
    call bls_fp_sub
    lea rdi,[rsp+144]
    lea rsi,[rip+.bf_half]
    mov rdx,rdi
    call bls_fp_mul
    lea rdi,[rsp+144]
    lea rsi,[rsp+192]
    call bls_fp_sqrt
    test eax,eax
    jz .bf2_sqrt_done
.bf2_sqrt_x:
    lea rdi,[rsp+192]
    mov rsi,rdi
    lea rdx,[rsp+144]
    call bls_fp_add
    lea rdi,[rsp+144]
    mov rsi,rdi
    call bls_fp_inv
    lea rdi,[r12+48]
    lea rsi,[rsp+144]
    lea rdx,[rsp+240]
    call bls_fp_mul
    jmp .bf2_sqrt_verify
.bf2_sqrt_real:
    mov rdi,r12
    lea rsi,[rsp+192]
    call bls_fp_sqrt
    test eax,eax
    jz .bf2_sqrt_imaginary
    lea rdi,[rsp+240]
    xor eax,eax
    mov ecx,6
    rep stosq
    jmp .bf2_sqrt_verify
.bf2_sqrt_imaginary:
    mov rdi,r12
    lea rsi,[rsp+144]
    call bls_fp_neg
    lea rdi,[rsp+144]
    lea rsi,[rsp+240]
    call bls_fp_sqrt
    test eax,eax
    jz .bf2_sqrt_done
    lea rdi,[rsp+192]
    xor eax,eax
    mov ecx,6
    rep stosq
.bf2_sqrt_verify:
    lea rdi,[rsp+192]
    mov rsi,rdi
    lea rdx,[rsp+96]
    call bls_fp2_mul
    mov rdi,r12
    lea rsi,[rsp+96]
    mov ecx,96
    repe cmpsb
    jne .bf2_sqrt_bad
    mov rdi,r13
    lea rsi,[rsp+192]
    mov ecx,12
    rep movsq
    mov eax,1
    jmp .bf2_sqrt_done
.bf2_sqrt_bad:
    xor eax,eax
.bf2_sqrt_done:
    add rsp,288
    pop r14
    pop r13
    pop r12
    ret
bls_fp2_sgn0:
    mov rax,[rdi]
    or rax,[rdi+8]
    or rax,[rdi+16]
    or rax,[rdi+24]
    or rax,[rdi+32]
    or rax,[rdi+40]
    jnz bls_fp_sgn0
    add rdi,48
    jmp bls_fp_sgn0

.section .rodata
.balign 8
.global bls_fp_modulus,bls_fp_one,bls_fp_zero,bls_fp_r2
bls_fp_modulus:
    .quad 0xb9feffffffffaaab,0x1eabfffeb153ffff,0x6730d2a0f6b0f624
    .quad 0x64774b84f38512bf,0x4b1ba7b6434bacd7,0x1a0111ea397fe69a
bls_fp_one:
    .quad 0x760900000002fffd,0xebf4000bc40c0002,0x5f48985753c758ba
    .quad 0x77ce585370525745,0x5c071a97a256ec6d,0x15f65ec3fa80e493
bls_fp_r2:
    .quad 0xf4df1f341c341746,0x0a76e6a609d104f1,0x8de5476c4c95b6d5
    .quad 0x67eb88a9939d83c0,0x9a793e85b519952d,0x11988fe592cae3aa
bls_fp_zero:
    .zero 48
.bf_canonical_one:
    .quad 1,0,0,0,0,0
.bf_pminus2:
    .quad 0xb9feffffffffaaa9,0x1eabfffeb153ffff,0x6730d2a0f6b0f624
    .quad 0x64774b84f38512bf,0x4b1ba7b6434bacd7,0x1a0111ea397fe69a
.bf_sqrtexp:
    .quad 0xee7fbfffffffeaab,0x07aaffffac54ffff,0xd9cc34a83dac3d89
    .quad 0xd91dd2e13ce144af,0x92c6e9ed90d2eb35,0x0680447a8e5ff9a6
.bf_half:
    # (R+p)/2, since R is odd, gives Montgomery representation of1/2.
    .quad 0x1804000000015554,0x855000053ab00001,0x633cb57c253c276f
    .quad 0x6e22d1ec31ebb502,0xd3916126f2d14ca2,0x17fbb8571a006596
.section .note.GNU-stack,"",@progbits
