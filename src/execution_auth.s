.intel_syntax noprefix
.section .text
.global execution_auth_parse, execution_auth_apply
.global execution_auth_count, execution_auth_records
.global execution_auth_recover

# EIP-7702 JSON authorization tuples, bounded64. Records160:
# chainIdBE32,address20@32,nonce56,parity64,r72,s104,authority136,valid156.
# Invalid signatures/chain/overflow nonce are skipped at execution, not
# fabricated valid authorizations. Malformed JSON field widths are rejected.
execution_auth_parse:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 72
    mov qword ptr [rip+execution_auth_count], 0
    test rdi, rdi
    jz .xap_ok
    cmp qword ptr [rdi], 91
    jne .xap_invalid
    mov r13, [rdi+24]
    lea r12, [rdi+32]
    cmp r12, r13
    jae .xap_invalid
    lea r14, [rip+execution_auth_records]
.xap_tuple:
    cmp r12, r13
    jae .xap_ok
    cmp qword ptr [rip+execution_auth_count], 64
    jae .xap_limit
    cmp qword ptr [r12], 123
    jne .xap_invalid
    mov rdi, r14
    xor eax, eax
    mov ecx, 20
    rep stosq
    mov rdi, rsp
    mov ecx, 6
    rep stosq
    mov rax, [r12+24]
    mov [rsp+48], rax
    lea r15, [r12+32]
.xap_field:
    cmp r15, [rsp+48]
    jae .xap_values
    mov rbp, [r15+24]
    xor ebx, ebx
.xap_find:
    mov rdi, r15
    lea rax, [rip+xap_names]
    movsxd rsi, dword ptr [rax+rbx*4]
    add rsi, rax
    call json_streq
    test eax, eax
    jnz .xap_found
    inc ebx
    cmp ebx, 6
    jb .xap_find
    jmp .xap_next
.xap_found:
    cmp qword ptr [rsp+rbx*8], 0
    jne .xap_invalid
    mov [rsp+rbx*8], rbp
.xap_next:
    mov r15, [rbp+24]
    jmp .xap_field
.xap_values:
    mov rdi, [rsp]
    mov rsi, r14
    call execution_quantity
    test eax, eax
    jnz .xap_invalid
    mov rdi, [rsp+8]
    lea rsi, [r14+32]
    mov edx, 20
    call json_hex
    cmp rax, 20
    jne .xap_invalid
    mov rdi, [rsp+16]
    call json_u64
    test edx, edx
    jnz .xap_invalid
    mov [r14+56], rax
    mov rdi, [rsp+24]
    call json_u64
    test edx, edx
    jnz .xap_invalid
    cmp rax, 255
    ja .xap_invalid
    mov [r14+64], rax
    mov rdi, [rsp+32]
    lea rsi, [r14+72]
    call execution_quantity
    test eax, eax
    jnz .xap_invalid
    mov rdi, [rsp+40]
    lea rsi, [r14+104]
    call execution_quantity
    test eax, eax
    jnz .xap_invalid
    mov rdi, r14
    call .xap_recover
    inc qword ptr [rip+execution_auth_count]
    mov r12, [rsp+48]
    add r14, 160
    jmp .xap_tuple
.xap_ok:
    xor eax, eax
    jmp .xap_return
.xap_invalid:
    mov eax, -32602
    jmp .xap_return
.xap_limit:
    mov eax, -32005
.xap_return:
    add rsp, 72
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

.xap_recover:
execution_auth_recover:
    push rbx
    push r12
    push r13
    sub rsp, 240
    mov r12, rdi
    cmp qword ptr [r12+56], -1
    je .xar_done
    cmp qword ptr [r12+64], 1
    ja .xar_done
    mov rax, [r12]
    or rax, [r12+8]
    or rax, [r12+16]
    jnz .xar_done
    mov rax, [r12+24]
    bswap rax
    test rax, rax
    jz .xar_signature
    cmp rax, 137
    jne .xar_done
.xar_signature:
    lea rsi, [r12+104]
    lea rdi, [rip+xap_half_n]
    mov ecx, 32
    repe cmpsb
    ja .xar_done
    mov rdi, r12
    mov esi, 32
.xar_strip:
    test rsi, rsi
    jz .xar_chain
    cmp byte ptr [rdi], 0
    jne .xar_chain
    inc rdi
    dec rsi
    jmp .xar_strip
.xar_chain:
    lea rdx, [rsp+16]
    call rlp_bytes
    mov rbx, rax
    lea rdi, [r12+32]
    mov esi, 20
    lea rdx, [rsp+rbx+16]
    call rlp_bytes
    add rbx, rax
    mov rdi, [r12+56]
    lea rsi, [rsp+rbx+16]
    call rlp_u64
    add rbx, rax
    mov rdi, rbx
    mov esi, 1
    lea rdx, [rsp+8]
    call rlp_prefix
    mov r13, rax
    lea rdi, [rsp+rax+8]
    lea rsi, [rsp+16]
    mov rcx, rbx
    rep movsb
    mov byte ptr [rsp+7], 5
    lea rdi, [rsp+7]
    lea rsi, [rbx+r13+1]
    lea rdx, [rsp+128]
    call keccak256
    lea rdi, [rsp+128]
    lea rsi, [r12+72]
    lea rdx, [r12+104]
    mov rcx, [r12+64]
    lea r8, [rsp+160]
    call secp_recover
    test eax, eax
    jnz .xar_done
    lea rdi, [rsp+160]
    mov esi, 64
    lea rdx, [rsp+128]
    call keccak256
    lea rdi, [r12+136]
    lea rsi, [rsp+140]
    mov ecx, 20
    rep movsb
    mov dword ptr [r12+156], 1
.xar_done:
    add rsp, 240
    pop r13
    pop r12
    pop rbx
    ret

# Fresh host is already prepared and CALL sender nonce already incremented.
# Authorizations survive top-level execution rollback, as required by EIP-7702.
execution_auth_apply:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 24
    mov r12, rdi
    mov r13, [r12+512]
    xor ebx, ebx
    lea r14, [rip+execution_auth_records]
.xaa_tuple:
    cmp rbx, [rip+execution_auth_count]
    jae .xaa_ok
    cmp dword ptr [r14+156], 0
    je .xaa_next
    mov rdi, r13
    lea rsi, [r14+136]
    lea rdx, [rsp]
    call evm_host_account_access
    test rax, rax
    jnz .xaa_return
    mov rdi, r13
    lea rsi, [r14+136]
    call evm_host_account
    test rdx, rdx
    jnz .xaa_backend
    mov r15, rax
    mov rdi, r13
    mov rsi, r15
    call evm_host_code
    test rax, rax
    jnz .xaa_return
    cmp qword ptr [r15+152], 0
    je .xaa_nonce
    cmp qword ptr [r15+152], 23
    jne .xaa_next
    mov rax, [r15+144]
    cmp word ptr [rax], 0x01ef
    jne .xaa_next
    cmp byte ptr [rax+2], 0
    jne .xaa_next
.xaa_nonce:
    mov rax, [r15+40]
    cmp rax, [r14+56]
    jne .xaa_next
    cmp qword ptr [r15+32], 0
    je .xaa_prepare
    add qword ptr [r12+864], 12500
.xaa_prepare:
    mov rdi, r13
    lea rsi, [r15+32]
    mov edx, 160
    call evm_host_journal
    test rax, rax
    jnz .xaa_return
    mov qword ptr [r15+32], 1
    inc qword ptr [r15+40]
    mov rax, [r14+32]
    or rax, [r14+40]
    mov edx, [r14+48]
    or rax, rdx
    jz .xaa_clear
    mov rdi, r13
    mov esi, 23
    call evm_host_alloc
    test rax, rax
    jz .xaa_memory
    mov rbp, rax
    mov word ptr [rax], 0x01ef
    mov byte ptr [rax+2], 0
    lea rdi, [rax+3]
    lea rsi, [r14+32]
    mov ecx, 20
    rep movsb
    mov [r15+144], rbp
    mov qword ptr [r15+152], 23
    mov rdi, rbp
    mov esi, 23
    lea rdx, [r15+112]
    call keccak256
    jmp .xaa_next
.xaa_clear:
    mov qword ptr [r15+144], 0
    mov qword ptr [r15+152], 0
    lea rdi, [r15+112]
    lea rsi, [rip+evm_empty_code_hash]
    mov ecx, 4
    rep movsq
.xaa_next:
    add r14, 160
    inc rbx
    jmp .xaa_tuple
.xaa_ok:
    xor eax, eax
    jmp .xaa_return
.xaa_backend:
    mov eax, 64
    jmp .xaa_return
.xaa_memory:
    mov eax, 67
.xaa_return:
    add rsp, 24
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.section .rodata
xap_names:
    .long xap_chain-xap_names,xap_address-xap_names,xap_nonce-xap_names
    .long xap_parity-xap_names,xap_r-xap_names,xap_s-xap_names
xap_chain: .asciz "chainId"
xap_address: .asciz "address"
xap_nonce: .asciz "nonce"
xap_parity: .asciz "yParity"
xap_r: .asciz "r"
xap_s: .asciz "s"
xap_half_n:
    .byte 0x7f,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff
    .byte 0x5d,0x57,0x6e,0x73,0x57,0xa4,0x50,0x1d,0xdf,0xe9,0x2f,0x46,0x68,0x1b,0x20,0xa0
.section .bss
.balign 16
execution_auth_count: .quad 0
execution_auth_records: .skip 64*160
.section .note.GNU-stack,"",@progbits
