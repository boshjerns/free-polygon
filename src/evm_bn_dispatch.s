.intel_syntax noprefix
.section .text
.global evm_precompile_bn

# Fixed host dispatcher ABI: (host,id,msg,result) -> rc. Actual EVM failures
# (OOG=2, invalid input=14) return rc0. Resource failures return fatal rc.
evm_precompile_bn:
    push rbp
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, rcx
    mov rdi, r15
    xor eax, eax
    mov ecx, 9
    rep stosq
    cmp qword ptr [r14+24], 0
    jl .bnpw_context
    cmp r13, 6
    je .bnpw_add_gas
    cmp r13, 7
    je .bnpw_mul_gas
    cmp r13, 8
    jne .bnpw_context
    mov rax, [r14+144]
    xor edx, edx
    mov ecx, 192
    div rcx
    mov ecx, 34000
    mov ebp, 45000
    cmp qword ptr [r12+48], 0
    jne .bnpw_pair_istanbul
    mov ecx, 80000
    mov ebp, 100000
    jmp .bnpw_pair_gas
.bnpw_pair_istanbul:
    cmp qword ptr [r12+48], 8
    jb .bnpw_pair_gas
    mov ecx, 51000
    mov ebp, 67500
.bnpw_pair_gas:
    mul rcx
    test rdx, rdx
    jnz .bnpw_oog
    add rax, rbp
    jc .bnpw_oog
    mov ebp, 32
    jmp .bnpw_charge
.bnpw_add_gas:
    mov eax, 500
    cmp qword ptr [r12+48], 0
    je .bnpw_g1_size
    mov eax, 150
    cmp qword ptr [r12+48], 8
    jb .bnpw_g1_size
    mov eax, 540
    jmp .bnpw_g1_size
.bnpw_mul_gas:
    mov eax, 40000
    cmp qword ptr [r12+48], 0
    je .bnpw_g1_size
    mov eax, 6000
    cmp qword ptr [r12+48], 8
    jb .bnpw_g1_size
    mov eax, 12600
.bnpw_g1_size:
    mov ebp, 64
.bnpw_charge:
    mov rdx, [r14+24]
    cmp rdx, rax
    jb .bnpw_oog
    sub rdx, rax
    mov [r15+8], rdx
    mov rdi, r12
    mov rsi, rbp
    call evm_host_alloc
    test rax, rax
    jz .bnpw_memory
    mov [r15+24], rax
    mov [r15+32], rbp
    mov rdx, rax
    mov rdi, [r14+136]
    mov rsi, [r14+144]
    cmp r13, 6
    je .bnpw_add
    cmp r13, 7
    je .bnpw_mul
    call evm_bn254_pairing
    jmp .bnpw_result
.bnpw_add:
    call evm_bn254_add
    jmp .bnpw_result
.bnpw_mul:
    call evm_bn254_mul
.bnpw_result:
    test rax, rax
    jz .bnpw_done
    cmp rax, 64
    jae .bnpw_done
    mov qword ptr [r15], 14
    jmp .bnpw_exception
.bnpw_oog:
    mov qword ptr [r15], 2
.bnpw_exception:
    mov qword ptr [r15+8], 0
    mov qword ptr [r15+24], 0
    mov qword ptr [r15+32], 0
    xor eax, eax
    jmp .bnpw_done
.bnpw_context:
    mov eax, 70
    jmp .bnpw_done
.bnpw_memory:
    mov eax, 67
.bnpw_done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    ret

.section .note.GNU-stack,"",@progbits
