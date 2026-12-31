.intel_syntax noprefix
.section .text
.global evm_precompile_id, evm_precompile_builtin_id, evm_precompile
# Current Polygon activation (Bor public mainnet config): 1..9 always at our
# supported revisions; 10 Cancun..before LisovoPro; BLS 11..17 Prague onward;
# P256 at MadhugiriPro 80084800. Mainnet Lisovo/LisovoPro share 83756500.
# evm_precompile_id(host,address20) -> numeric id, zero if ordinary address.
evm_precompile_id:
    mov rax, [rip+evm_precompile_override_callback]
    test rax, rax
    jz evm_precompile_builtin_id
    push rdi
    push rsi
    sub rsp, 8
    call rax
    add rsp, 8
    pop rsi
    pop rdi
    cmp rax, -1
    je evm_precompile_builtin_id
    ret

# Unmodified fork activation, also used to validate call-only overrides.
evm_precompile_builtin_id:
    mov rax, [rsi]
    or rax, [rsi+8]
    jne .epi_none
    cmp word ptr [rsi+16], 0
    jne .epi_none
    movzx eax, word ptr [rsi+18]
    xchg al, ah
    cmp eax, 1
    jb .epi_none
    cmp eax, 9
    jb .epi_return
    jne .epi_after_nine
    cmp qword ptr [rdi+48], 1
    jb .epi_none
    ret
.epi_after_nine:
    cmp eax, 10
    je .epi_kzg
    cmp eax, 17
    jbe .epi_bls
    cmp eax, 256
    jne .epi_none
    cmp qword ptr [rdi+48], 7
    jae .epi_return
    mov rdx, [rdi+40]
    test rdx, rdx
    jz .epi_none
    cmp qword ptr [rdx+144], 80084800
    jae .epi_return
    jmp .epi_none
.epi_kzg:
    cmp qword ptr [rdi+48], 5
    jb .epi_none
    cmp qword ptr [rdi+48], 7
    jae .epi_none
    ret
.epi_bls:
    cmp qword ptr [rdi+48], 6
    jae .epi_return
.epi_none:
    xor eax, eax
.epi_return:
    ret

# precompile(host,id,msg,result) -> 0, or fatal status for unsupported/resources.
# On rc0 the result is an actual EVM SUCCESS/OOG/PRECOMPILE_FAILURE.
evm_precompile:
    cmp rsi, 5
    je evm_precompile_modexp
    cmp rsi, 6
    jb .ep_common
    cmp rsi, 8
    jbe evm_precompile_bn
    cmp rsi, 256
    je evm_precompile_p256
    cmp rsi, 10
    je evm_precompile_kzg
    cmp rsi, 11
    jb .ep_common
    cmp rsi, 17
    jbe evm_precompile_bls
.ep_common:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 232
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, rcx
    mov rdi, r15
    xor eax, eax
    mov ecx, 9
    rep stosq
    mov rbx, [r14+144]
    cmp rbx, -32
    ja .ep_bad_context
    mov rbp, [r14+136]
    lea rax, [rbx+31]
    shr rax, 5
    cmp r13, 1
    je .ep_gas_ec
    cmp r13, 2
    je .ep_gas_sha
    cmp r13, 3
    je .ep_gas_ripemd
    cmp r13, 4
    je .ep_gas_identity
    cmp r13, 9
    je .ep_gas_blake
    mov eax, 66
    jmp .ep_done
.ep_gas_ec:
    mov eax, 3000
    jmp .ep_charge
.ep_gas_sha:
    imul rax, rax, 12
    jo .ep_oog
    add rax, 60
    jc .ep_oog
    jmp .ep_charge
.ep_gas_ripemd:
    imul rax, rax, 120
    jo .ep_oog
    add rax, 600
    jc .ep_oog
    jmp .ep_charge
.ep_gas_identity:
    imul rax, rax, 3
    jo .ep_oog
    add rax, 15
    jc .ep_oog
    jmp .ep_charge
.ep_gas_blake:
    cmp rbx, 213
    jne .ep_invalid
    mov eax, [rbp]
    bswap eax
    cmp qword ptr [r12+48], 8
    jb .ep_charge
    imul rax, rax, 22
.ep_charge:
    mov rdx, [r14+24]
    cmp rdx, rax
    jb .ep_oog
    sub rdx, rax
    mov [r15+8], rdx
    cmp r13, 1
    je .ep_ec
    cmp r13, 4
    je .ep_identity
    cmp r13, 9
    je .ep_blake
    mov rdi, r12
    mov esi, 32
    call evm_host_alloc
    test rax, rax
    jz .ep_memory
    mov [r15+24], rax
    mov qword ptr [r15+32], 32
    mov rdx, rax
    mov rdi, rbp
    mov rsi, rbx
    cmp r13, 2
    je .ep_sha
    add rdx, 12
    call evm_ripemd160
    jmp .ep_success
.ep_sha:
    call sha256
    jmp .ep_success
.ep_identity:
    test rbx, rbx
    jz .ep_success
    mov rdi, r12
    mov rsi, rbx
    call evm_host_alloc
    test rax, rax
    jz .ep_memory
    mov [r15+24], rax
    mov [r15+32], rbx
    mov rdi, rax
    mov rsi, rbp
    mov rcx, rbx
    rep movsb
    jmp .ep_success
.ep_ec:
    mov rdi, rsp
    xor eax, eax
    mov ecx, 16
    rep stosq
    mov rcx, rbx
    cmp rcx, 128
    mov eax, 128
    cmova rcx, rax
    mov rdi, rsp
    mov rsi, rbp
    rep movsb
    xor ecx, ecx
.ep_v_high:
    cmp byte ptr [rsp+rcx+32], 0
    jne .ep_success
    inc ecx
    cmp ecx, 31
    jb .ep_v_high
    movzx ecx, byte ptr [rsp+63]
    sub ecx, 27
    cmp ecx, 1
    ja .ep_success
    mov rdi, rsp
    lea rsi, [rsp+64]
    lea rdx, [rsp+96]
    lea r8, [rsp+128]
    call secp_recover
    test eax, eax
    jnz .ep_success
    lea rdi, [rsp+128]
    mov esi, 64
    lea rdx, [rsp+192]
    call keccak256
    mov rdi, r12
    mov esi, 32
    call evm_host_alloc
    test rax, rax
    jz .ep_memory
    mov [r15+24], rax
    mov qword ptr [r15+32], 32
    lea rdi, [rax+12]
    lea rsi, [rsp+204]
    mov ecx, 20
    rep movsb
    jmp .ep_success
.ep_blake:
    cmp byte ptr [rbp+212], 1
    ja .ep_invalid
    # A CPU work cap is a fatal resource limit, never fabricated EVM OOG.
    mov eax, [rbp]
    bswap eax
    cmp eax, 1000000
    ja .ep_steps
    mov rdi, r12
    mov esi, 64
    call evm_host_alloc
    test rax, rax
    jz .ep_memory
    mov [r15+24], rax
    mov qword ptr [r15+32], 64
    mov rdi, rbp
    mov rsi, rax
    call evm_blake2f
.ep_success:
    xor eax, eax
    jmp .ep_done
.ep_invalid:
    mov qword ptr [r15], 14
    mov qword ptr [r15+8], 0
    xor eax, eax
    jmp .ep_done
.ep_oog:
    mov qword ptr [r15], 2
    xor eax, eax
    jmp .ep_done
.ep_memory:
    mov eax, 67
    jmp .ep_done
.ep_steps:
    mov eax, 68
    jmp .ep_done
.ep_bad_context:
    mov eax, 70
.ep_done:
    add rsp, 232
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.section .bss
.balign 8
.global evm_precompile_override_callback
# Serialized call wrapper sets/clears this optional (host,address)->id hook.
# -1 uses normal fork activation, zero disables, positive selects a builtin.
evm_precompile_override_callback: .skip 8
.section .note.GNU-stack,"",@progbits
