.intel_syntax noprefix
.section .text
.global evm_precompile_modexp
# Arbitrary unsigned modular exponentiation up to the current EIP-7823 limit
# of 1024 bytes per operand. All arithmetic is hand-written 64-bit limbs.
# Generic schoolbook multiplication + normalized Knuth division works for odd
# and even moduli. No hidden external bigint engine and no primality assumption.
# Workspace: base0[1024], exponent1024[1024], modulus2048[1024], result3072[1024],
# product4096[2048], normalized numerator6144[2064], divisor8208[1024].

evm_precompile_modexp:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 104
    mov r12, rdi
    mov r13, rdx
    mov r14, rcx
    mov rdi, r14
    xor eax, eax
    mov ecx, 9
    rep stosq
    mov rdi, [r13+136]
    mov rsi, [r13+144]
    xor edx, edx
    call .em_length
    mov [rsp], rax             # base length
    mov rdi, [r13+136]
    mov rsi, [r13+144]
    mov edx, 32
    call .em_length
    mov [rsp+8], rax           # exponent length
    mov rdi, [r13+136]
    mov rsi, [r13+144]
    mov edx, 64
    call .em_length
    mov [rsp+16], rax          # modulus length
    xor eax, eax
    cmp qword ptr [r12+48], 2
    jb .em_mode
    mov eax, 1                # Berlin/EIP-2565
    cmp qword ptr [r12+48], 7
    jae .em_osaka
    mov rdx, [r12+40]
    test rdx, rdx
    jz .em_mode
    cmp qword ptr [rdx+144], 80084800
    jb .em_mode
.em_osaka:
    mov eax, 2                # Madhugiri/EIP-7823+7883
.em_mode:
    mov [rsp+24], rax
    mov rbx, [rsp]
    cmp rbx, [rsp+16]
    cmovb rbx, [rsp+16]
    cmp eax, 0
    je .em_complexity_198
    cmp eax, 2
    jne .em_complexity_words
    cmp rbx, 32
    jbe .em_complexity_16
.em_complexity_words:
    mov rax, rbx
    add rax, 7
    jc .em_oog
    shr rax, 3
    mul rax
    test rdx, rdx
    jnz .em_oog
    cmp qword ptr [rsp+24], 2
    jne .em_complexity_ready
    add rax, rax
    jc .em_oog
    jmp .em_complexity_ready
.em_complexity_16:
    mov eax, 16
    jmp .em_complexity_ready
.em_complexity_198:
    mov rax, rbx
    mul rax
    test rdx, rdx
    jnz .em_oog
    cmp rbx, 64
    jbe .em_complexity_ready
    cmp rbx, 1024
    ja .em_complexity_large
    shr rax, 2
    imul rdx, rbx, 96
    sub rdx, 3072
    add rax, rdx
    jc .em_oog
    jmp .em_complexity_ready
.em_complexity_large:
    shr rax, 4
    imul rdx, rbx, 480
    jo .em_oog
    sub rdx, 199680
    add rax, rdx
    jc .em_oog
.em_complexity_ready:
    mov [rsp+32], rax
    # Bit length of the first min(expLen,32) bytes, right-padded with zeros.
    mov r8, [rsp+8]
    cmp r8, 32
    mov eax, 32
    cmova r8, rax
    xor r9d, r9d
    mov rdx, [rsp]
    add rdx, 96
    jc .em_head_done
    mov rdi, [r13+136]
    mov rsi, [r13+144]
    xor ecx, ecx
.em_head_scan:
    cmp rcx, r8
    jae .em_head_done
    cmp rdx, rsi
    jae .em_head_done
    movzx eax, byte ptr [rdi+rdx]
    test eax, eax
    jnz .em_head_found
    inc rcx
    inc rdx
    jmp .em_head_scan
.em_head_found:
    bsr eax, eax
    mov r9, r8
    sub r9, rcx
    dec r9
    shl r9, 3
    add r9, rax
.em_head_done:
    mov rax, [rsp+8]
    cmp rax, 32
    jbe .em_iteration_ready
    sub rax, 32
    mov ecx, 8
    cmp qword ptr [rsp+24], 2
    jne .em_iteration_mul
    mov ecx, 16
.em_iteration_mul:
    mul rcx
    test rdx, rdx
    jnz .em_iteration_saturated
    add r9, rax
    jc .em_iteration_saturated
    jmp .em_iteration_ready
.em_iteration_saturated:
    mov r9, -1
.em_iteration_ready:
    test r9, r9
    jnz .em_iteration_nonzero
    inc r9
.em_iteration_nonzero:
    mov rax, [rsp+32]
    mul r9
    test rdx, rdx
    jnz .em_oog
    cmp qword ptr [rsp+24], 2
    je .em_min500
    cmp qword ptr [rsp+24], 1
    je .em_div3
    mov ecx, 20
    div rcx
    jmp .em_charge
.em_div3:
    mov ecx, 3
    div rcx
    cmp rax, 200
    jae .em_charge
    mov eax, 200
    jmp .em_charge
.em_min500:
    cmp rax, 500
    jae .em_charge
    mov eax, 500
.em_charge:
    mov rdx, [r13+24]
    cmp rdx, rax
    jb .em_oog
    sub rdx, rax
    mov [r14+8], rdx
    # Before EIP-7823, empty base+modulus returns empty even for a huge exponent.
    cmp qword ptr [rsp+24], 2
    je .em_check_lengths
    mov rax, [rsp]
    or rax, [rsp+16]
    jz .em_success
.em_check_lengths:
    cmp qword ptr [rsp], 1024
    ja .em_size_failure
    cmp qword ptr [rsp+8], 1024
    ja .em_size_failure
    cmp qword ptr [rsp+16], 1024
    ja .em_size_failure
.em_lengths_ok:
    cmp qword ptr [rsp+16], 0
    je .em_success
    mov rdi, r12
    mov esi, 9248
    call evm_host_alloc
    test rax, rax
    jz .em_memory
    mov r15, rax
    mov rdi, [r13+136]
    mov rsi, [r13+144]
    mov edx, 96
    mov rcx, [rsp]
    mov r8, r15
    call .em_copy_integer
    mov rdi, [r13+136]
    mov rsi, [r13+144]
    mov rdx, [rsp]
    add rdx, 96
    mov rcx, [rsp+8]
    lea r8, [r15+1024]
    call .em_copy_integer
    mov rdi, [r13+136]
    mov rsi, [r13+144]
    mov rdx, [rsp]
    add rdx, [rsp+8]
    add rdx, 96
    mov rcx, [rsp+16]
    lea r8, [r15+2048]
    call .em_copy_integer
    mov rdi, r12
    mov rsi, [rsp+16]
    call evm_host_alloc
    test rax, rax
    jz .em_memory
    mov [r14+24], rax
    mov rdx, [rsp+16]
    mov [r14+32], rdx
    lea rbp, [rdx+7]
    shr rbp, 3
.em_trim_mod:
    test rbp, rbp
    jz .em_success           # Zero modulus yields modLen zero bytes.
    cmp qword ptr [r15+rbp*8+2040], 0
    jne .em_mod_nonzero
    dec rbp
    jmp .em_trim_mod
.em_mod_nonzero:
    mov rdi, r15
    mov rsi, r15
    mov rdx, [rsp]
    add rdx, 7
    shr rdx, 3
    mov rcx, r15
    mov r8, rbp
    call .em_reduce
    mov qword ptr [r15+3072], 1
    cmp rbp, 1
    jne .em_exponent_bits
    cmp qword ptr [r15+2048], 1
    jne .em_exponent_bits
    mov qword ptr [r15+3072], 0
.em_exponent_bits:
    mov rbx, [rsp+8]
    add rbx, 7
    shr rbx, 3
.em_exp_scan:
    test rbx, rbx
    jz .em_encode
    dec rbx
    mov rax, [r15+rbx*8+1024]
    test rax, rax
    jz .em_exp_scan
    bsr rax, rax
    shl rbx, 6
    add rbx, rax
.em_exp_bit:
    mov rdi, r15
    lea rsi, [r15+3072]
    mov rdx, rsi
    mov rcx, rsi
    mov r8, rbp
    call .em_multiply
    bt [r15+1024], rbx
    jnc .em_exp_next
    mov rdi, r15
    lea rsi, [r15+3072]
    mov rdx, r15
    mov rcx, rsi
    mov r8, rbp
    call .em_multiply
.em_exp_next:
    dec rbx
    jns .em_exp_bit
.em_encode:
    mov rdi, [r14+24]
    mov rcx, [rsp+16]
    xor edx, edx
.em_encode_loop:
    dec rcx
    mov al, [r15+rcx+3072]
    mov [rdi+rdx], al
    inc rdx
    test rcx, rcx
    jnz .em_encode_loop
.em_success:
    xor eax, eax
    jmp .em_done
.em_oog:
    mov qword ptr [r14], 2
    xor eax, eax
    jmp .em_done
.em_size_failure:
    cmp qword ptr [rsp+24], 2
    jne .em_memory
    mov qword ptr [r14], 14
    mov qword ptr [r14+8], 0
    xor eax, eax
    jmp .em_done
.em_memory:
    mov eax, 67
.em_done:
    add rsp, 104
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# Read right-padded BE256 length, saturating at UINT64_MAX on overflow.
.em_length:
    xor eax, eax
    xor ecx, ecx
    xor r8d, r8d
.em_length_loop:
    xor r9d, r9d
    cmp rdx, rsi
    jae .em_length_byte
    movzx r9d, byte ptr [rdi+rdx]
.em_length_byte:
    cmp ecx, 24
    jae .em_length_low
    or r8d, r9d
    jmp .em_length_next
.em_length_low:
    shl rax, 8
    or rax, r9
.em_length_next:
    inc rdx
    inc ecx
    cmp ecx, 32
    jb .em_length_loop
    test r8d, r8d
    jz .em_length_return
    mov rax, -1
.em_length_return:
    ret

# Copy right-padded BE input field to zeroed little-endian workspace.
.em_copy_integer:
    test rcx, rcx
    jz .em_copy_done
.em_copy_loop:
    dec rcx
    cmp rdx, rsi
    jae .em_copy_done
    mov al, [rdi+rdx]
    mov [r8+rcx], al
    inc rdx
    test rcx, rcx
    jnz .em_copy_loop
.em_copy_done:
    ret

# multiply(ctx,a,b,out,n) for n significant modulus limbs. Aliasing is allowed.
.em_multiply:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov rbx, rcx
    mov r15, r8
    lea rdi, [r12+4096]
    lea rcx, [r15+r15]
    xor eax, eax
    rep stosq
    xor ebp, ebp
.em_mul_row:
    mov r8, [r13+rbp*8]
    xor ecx, ecx
    xor r9d, r9d
.em_mul_col:
    mov rax, r8
    mul qword ptr [r14+r9*8]
    add rax, rcx
    adc rdx, 0
    lea r10, [rbp+r9]
    add [r12+r10*8+4096], rax
    adc rdx, 0
    mov rcx, rdx
    inc r9
    cmp r9, r15
    jb .em_mul_col
    lea r10, [rbp+r15]
    mov [r12+r10*8+4096], rcx
    inc rbp
    cmp rbp, r15
    jb .em_mul_row
    mov rdi, r12
    lea rsi, [r12+4096]
    lea rdx, [r15+r15]
    mov rcx, rbx
    mov r8, r15
    call .em_reduce
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# reduce(ctx,input,input_limbs,out,modulus_limbs): normalized Knuth D remainder.
# The modulus is ctx+2048, guaranteed nonzero with significant n limbs.
.em_reduce:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 24
    mov r12, rdi
    mov r13, rsi
    mov r15, rdx
    mov r14, r8
    mov [rsp], rcx
.emr_trim:
    test r15, r15
    jz .emr_trimmed
    cmp qword ptr [r13+r15*8-8], 0
    jne .emr_trimmed
    dec r15
    jmp .emr_trim
.emr_trimmed:
    cmp r15, r14
    jae .emr_divide
    mov rdi, [rsp]
    mov rsi, r13
    mov rcx, r15
    rep movsq
    mov rcx, r14
    sub rcx, r15
    xor eax, eax
    rep stosq
    jmp .emr_return
.emr_divide:
    cmp r14, 1
    jne .emr_long
    mov rbx, [r12+2048]
    xor edx, edx
    mov r9, r15
.emr_short:
    dec r9
    mov rax, [r13+r9*8]
    div rbx
    test r9, r9
    jnz .emr_short
    mov rdi, [rsp]
    mov [rdi], rdx
    jmp .emr_return
.emr_long:
    mov rax, [r12+r14*8+2040]
    bsr rax, rax
    mov ecx, 63
    sub ecx, eax
    mov [rsp+8], rcx
    mov r9, r14
.emr_vnorm:
    dec r9
    mov rax, [r12+r9*8+2048]
    test r9, r9
    jz .emr_vlast
    mov rdx, [r12+r9*8+2040]
    shld rax, rdx, cl
    mov [r12+r9*8+8208], rax
    jmp .emr_vnorm
.emr_vlast:
    shl rax, cl
    mov [r12+8208], rax
    xor eax, eax
    mov rdx, [r13+r15*8-8]
    shld rax, rdx, cl
    mov [r12+r15*8+6144], rax
    mov r9, r15
.emr_unorm:
    dec r9
    mov rax, [r13+r9*8]
    test r9, r9
    jz .emr_ulast
    mov rdx, [r13+r9*8-8]
    shld rax, rdx, cl
    mov [r12+r9*8+6144], rax
    jmp .emr_unorm
.emr_ulast:
    shl rax, cl
    mov [r12+6144], rax
    mov rbp, r15
    sub rbp, r14
    mov r13, [r12+r14*8+8200]
.emr_quotient:
    lea r10, [rbp+r14]
    mov rdx, [r12+r10*8+6144]
    mov rax, [r12+r10*8+6136]
    cmp rdx, r13
    jb .emr_estimate
    mov rbx, -1
    mov rcx, rax
    add rcx, r13
    jc .emr_mulsub
    jmp .emr_correct
.emr_estimate:
    div r13
    mov rbx, rax
    mov rcx, rdx
.emr_correct:
    mov rax, rbx
    mul qword ptr [r12+r14*8+8192]
    cmp rdx, rcx
    jb .emr_mulsub
    ja .emr_decrement
    cmp rax, [r12+r10*8+6128]
    jbe .emr_mulsub
.emr_decrement:
    dec rbx
    add rcx, r13
    jnc .emr_correct
.emr_mulsub:
    xor ecx, ecx
    xor r9d, r9d
.emr_sub_loop:
    mov rax, rbx
    mul qword ptr [r12+r9*8+8208]
    add rax, rcx
    adc rdx, 0
    lea r11, [rbp+r9]
    sub [r12+r11*8+6144], rax
    adc rdx, 0
    mov rcx, rdx
    inc r9
    cmp r9, r14
    jb .emr_sub_loop
    sub [r12+r10*8+6144], rcx
    jnc .emr_next_quotient
    xor r9d, r9d
    mov r11, rbp
    mov rcx, r14
    clc
.emr_add_back:
    mov rax, [r12+r9*8+8208]
    adc [r12+r11*8+6144], rax
    lea r9, [r9+1]
    lea r11, [r11+1]
    dec rcx
    jnz .emr_add_back
    adc qword ptr [r12+r11*8+6144], 0
.emr_next_quotient:
    dec rbp
    jns .emr_quotient
    mov rcx, [rsp+8]
    mov rdi, [rsp]
    xor r9d, r9d
.emr_remainder:
    mov rax, [r12+r9*8+6144]
    mov rdx, [r12+r9*8+6152]
    shrd rax, rdx, cl
    mov [rdi+r9*8], rax
    inc r9
    cmp r9, r14
    jb .emr_remainder
.emr_return:
    add rsp, 24
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.section .note.GNU-stack,"",@progbits
