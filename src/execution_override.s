.intel_syntax noprefix
.section .text
.global execution_overrides_reset, execution_overrides_parse, execution_overrides_validate
.global execution_overrides_release, execution_backend_callbacks

# Explicit call-only state overrides. Proven backend data supplies every field
# not overridden by the caller. Records192: address0,flags24,nonce32,balance40,
# code72/80/hash88,slot start120/count128,precompile destination136/id160.
execution_overrides_reset:
    mov qword ptr [rip+xo_count], 0
    mov qword ptr [rip+xo_slot_count], 0
    mov qword ptr [rip+xo_code_used], 0
execution_overrides_release:
    mov qword ptr [rip+evm_precompile_override_callback], 0
    ret
execution_overrides_parse:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 72
    test rdi, rdi
    jz .xop_ok
    cmp qword ptr [rdi], 110
    je .xop_ok
    cmp qword ptr [rdi], 123
    jne .xop_invalid
    mov r13, [rdi+24]
    lea r12, [rdi+32]
    lea r14, [rip+xo_records]
.xop_address:
    cmp r12, r13
    jae .xop_ok
    cmp qword ptr [rip+xo_count], 64
    jae .xop_limit
    mov rdi, r14
    xor eax, eax
    mov ecx, 24
    rep stosq
    mov rdi, r12
    mov rsi, r14
    mov edx, 20
    call json_hex
    cmp rax, 20
    jne .xop_invalid
    mov rdi, r14
    call .xo_find
    test rax, rax
    jnz .xop_invalid
    mov r15, [r12+24]
    mov rax, [r15+24]
    mov [rsp+48], rax
    mov rdi, rsp
    xor eax, eax
    mov ecx, 6
    rep stosq
    cmp qword ptr [r15], 110
    je .xop_next_address
    cmp qword ptr [r15], 123
    jne .xop_invalid
    add r15, 32
.xop_field:
    cmp r15, [rsp+48]
    jae .xop_values
    mov rbp, [r15+24]
    xor ebx, ebx
.xop_find:
    mov rdi, r15
    lea rax, [rip+xo_names]
    movsxd rsi, dword ptr [rax+rbx*4]
    add rsi, rax
    call json_streq
    test eax, eax
    jnz .xop_found
    inc ebx
    cmp ebx, 6
    jb .xop_find
    jmp .xop_next_field
.xop_found:
    cmp qword ptr [rsp+rbx*8], 0
    jne .xop_invalid
    mov [rsp+rbx*8], rbp
    cmp qword ptr [rbp], 110
    je .xop_next_field
    bts [r14+24], rbx
.xop_next_field:
    mov r15, [rbp+24]
    jmp .xop_field
.xop_values:
    mov rax, [r14+24]
    and eax, 24
    cmp eax, 24
    je .xop_invalid
    test qword ptr [r14+24], 1
    jz .xop_code
    mov rdi, [rsp]
    call json_u64
    test edx, edx
    jnz .xop_invalid
    mov [r14+32], rax
.xop_code:
    test qword ptr [r14+24], 2
    jz .xop_balance
    mov rdi, [rsp+8]
    cmp qword ptr [rdi+16], 65540
    ja .xop_limit
    mov rbp, [rip+xo_code_used]
    cmp rbp, 1048576-32768
    ja .xop_limit
    lea rsi, [rip+xo_codes]
    add rsi, rbp
    mov [r14+72], rsi
    mov edx, 32768
    call json_hex
    test rax, rax
    js .xop_invalid
    mov [r14+80], rax
    add [rip+xo_code_used], rax
    mov rdi, [r14+72]
    mov rsi, rax
    lea rdx, [r14+88]
    call keccak256
.xop_balance:
    test qword ptr [r14+24], 4
    jz .xop_move
    mov rdi, [rsp+16]
    lea rsi, [r14+40]
    call execution_quantity
    test eax, eax
    jnz .xop_invalid
.xop_move:
    test qword ptr [r14+24], 32
    jz .xop_storage
    mov rdi, [rsp+40]
    lea rsi, [r14+136]
    mov edx, 20
    call json_hex
    cmp rax, 20
    jne .xop_invalid
.xop_storage:
    mov rax, [rip+xo_slot_count]
    imul rax, rax, 64
    lea rbp, [rip+xo_slots]
    add rbp, rax
    mov [r14+120], rbp
    mov r15, [rsp+24]
    test qword ptr [r14+24], 8
    jnz .xop_slots
    mov r15, [rsp+32]
    test qword ptr [r14+24], 16
    jz .xop_next_address
.xop_slots:
    cmp qword ptr [r15], 123
    jne .xop_invalid
    mov rax, [r15+24]
    mov [rsp+56], rax
    add r15, 32
.xop_slot:
    cmp r15, [rsp+56]
    jae .xop_next_address
    cmp qword ptr [rip+xo_slot_count], 512
    jae .xop_limit
    mov rdi, r15
    mov rsi, rbp
    mov edx, 32
    call json_hex
    cmp rax, 32
    jne .xop_invalid
    mov rdi, r14
    mov rsi, rbp
    call .xo_find_slot
    test rax, rax
    jnz .xop_invalid
    mov rbx, [r15+24]
    mov rdi, rbx
    lea rsi, [rbp+32]
    mov edx, 32
    call json_hex
    cmp rax, 32
    jne .xop_invalid
    inc qword ptr [rip+xo_slot_count]
    inc qword ptr [r14+128]
    add rbp, 64
    mov r15, [rbx+24]
    jmp .xop_slot
.xop_next_address:
    inc qword ptr [rip+xo_count]
    add r14, 192
    mov r12, [rsp+48]
    jmp .xop_address
.xop_ok:
    xor eax, eax
    jmp .xop_return
.xop_invalid:
    mov eax, -32602
    jmp .xop_return
.xop_limit:
    mov eax, -32005
.xop_return:
    add rsp, 72
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# Validate source precompile and move destinations once the fork/env is known.
execution_overrides_validate:
    push rbx
    push r12
    push r13
    push r14
    push r15
    lea rax, [rdi+256]
    mov [rip+xo_fake_host+40], rax
    mov rax, [rdi+248]
    mov [rip+xo_fake_host+48], rax
    xor ebx, ebx
    lea r12, [rip+xo_records]
.xov_next:
    cmp rbx, [rip+xo_count]
    jae .xov_ok
    test qword ptr [r12+24], 32
    jz .xov_advance
    lea rdi, [rip+xo_fake_host]
    mov rsi, r12
    call evm_precompile_builtin_id
    test rax, rax
    jz .xov_invalid
    mov [r12+160], rax
    lea rdi, [r12+136]
    call .xo_find
    test rax, rax
    jnz .xov_invalid
    xor r13d, r13d
    lea r14, [rip+xo_records]
.xov_other:
    cmp r13, rbx
    jae .xov_advance
    test qword ptr [r14+24], 32
    jz .xov_other_next
    lea rdi, [r12+136]
    lea rsi, [r14+136]
    mov edx, 20
    call bytes_equal
    test eax, eax
    jnz .xov_invalid
.xov_other_next:
    add r14, 192
    inc r13
    jmp .xov_other
.xov_advance:
    add r12, 192
    inc rbx
    jmp .xov_next
.xov_ok:
    lea rax, [rip+.xo_precompile]
    mov [rip+evm_precompile_override_callback], rax
    xor eax, eax
    jmp .xov_return
.xov_invalid:
    mov eax, -32602
.xov_return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.xo_find:
    push rbx
    push r12
    push r13
    mov r12, rdi
    xor ebx, ebx
    lea r13, [rip+xo_records]
.xof_next:
    cmp rbx, [rip+xo_count]
    jae .xof_none
    mov rdi, r12
    mov rsi, r13
    mov edx, 20
    call bytes_equal
    test eax, eax
    jnz .xof_found
    inc rbx
    add r13, 192
    jmp .xof_next
.xof_found:
    mov rax, r13
    jmp .xof_return
.xof_none:
    xor eax, eax
.xof_return:
    pop r13
    pop r12
    pop rbx
    ret
.xo_find_slot:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rsi
    mov r13, [rdi+120]
    mov r14, [rdi+128]
    xor ebx, ebx
.xos_next:
    cmp rbx, r14
    jae .xos_none
    mov rdi, r12
    mov rsi, r13
    mov edx, 32
    call bytes_equal
    test eax, eax
    jnz .xos_found
    inc rbx
    add r13, 64
    jmp .xos_next
.xos_found:
    lea rax, [r13+32]
    jmp .xos_return
.xos_none:
    xor eax, eax
.xos_return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.xo_account:
    push r12
    push r13
    push r14
    mov r12, rdx
    mov r13, rsi
    call qword ptr [rip+chain_backend_callbacks]
    test rax, rax
    jnz .xoa_return
    mov rdi, r13
    call .xo_find
    test rax, rax
    jz .xoa_return
    mov r14, rax
    test qword ptr [r14+24], 15
    jnz .xoa_exists
    cmp qword ptr [r14+128], 0
    je .xoa_nonce
.xoa_exists:
    mov qword ptr [r12], 1
.xoa_nonce:
    test qword ptr [r14+24], 1
    jz .xoa_balance
    mov rax, [r14+32]
    mov [r12+8], rax
.xoa_balance:
    test qword ptr [r14+24], 4
    jz .xoa_code
    lea rsi, [r14+40]
    lea rdi, [r12+16]
    mov ecx, 4
    rep movsq
.xoa_code:
    test qword ptr [r14+24], 2
    jz .xoa_storage
    lea rsi, [r14+88]
    lea rdi, [r12+80]
    mov ecx, 4
    rep movsq
.xoa_storage:
    test qword ptr [r14+24], 8
    jz .xoa_ok
    # Bor SetStorage creates a fresh state object with empty committed Root;
    # overridden slots remain pending storage, finalized before this simulation.
    lea rsi, [rip+xo_empty_root]
    lea rdi, [r12+48]
    mov ecx, 4
    rep movsq
.xoa_ok:
    xor eax, eax
.xoa_return:
    pop r14
    pop r13
    pop r12
    ret
.xo_storage:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rsi
    mov r13, rdx
    mov r14, rcx
    mov rdi, rsi
    call .xo_find
    test rax, rax
    jz .xost_backend
    mov r15, rax
    mov rdi, rax
    mov rsi, r13
    call .xo_find_slot
    test rax, rax
    jnz .xost_value
    test qword ptr [r15+24], 8
    jz .xost_backend
    mov rdi, r14
    xor eax, eax
    mov ecx, 4
    rep stosq
    jmp .xost_return
.xost_value:
    mov rsi, rax
    mov rdi, r14
    mov ecx, 4
    rep movsq
    xor eax, eax
    jmp .xost_return
.xost_backend:
    xor edi, edi
    mov rsi, r12
    mov rdx, r13
    mov rcx, r14
    call qword ptr [rip+chain_backend_callbacks+8]
.xost_return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
.xo_code:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov r12, rsi
    mov r13, rdx
    mov r14, rcx
    mov r15, r8
    mov rbp, r9
    mov rdi, rsi
    call .xo_find
    test rax, rax
    jz .xoc_backend
    test qword ptr [rax+24], 2
    jz .xoc_backend
    mov rbx, rax
    mov rdi, r13
    lea rsi, [rax+88]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jz .xoc_backend
    mov rcx, [rbx+80]
    cmp rcx, r15
    ja .xoc_bad
    mov [rbp], rcx
    mov rdi, r14
    mov rsi, [rbx+72]
    rep movsb
    xor eax, eax
    jmp .xoc_return
.xoc_backend:
    xor edi, edi
    mov rsi, r12
    mov rdx, r13
    mov rcx, r14
    mov r8, r15
    mov r9, rbp
    call qword ptr [rip+chain_backend_callbacks+16]
    jmp .xoc_return
.xoc_bad:
    mov eax, -1
.xoc_return:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.xo_block_hash:
    jmp qword ptr [rip+chain_backend_callbacks+24]
.xo_precompile:
    push rbx
    push r12
    push r13
    mov r12, rsi
    mov rdi, rsi
    call .xo_find
    test rax, rax
    jnz .xopc_disabled
    xor ebx, ebx
    lea r13, [rip+xo_records]
.xopc_next:
    cmp rbx, [rip+xo_count]
    jae .xopc_builtin
    test qword ptr [r13+24], 32
    jz .xopc_advance
    mov rdi, r12
    lea rsi, [r13+136]
    mov edx, 20
    call bytes_equal
    test eax, eax
    jnz .xopc_moved
.xopc_advance:
    inc rbx
    add r13, 192
    jmp .xopc_next
.xopc_disabled:
    xor eax, eax
    jmp .xopc_return
.xopc_moved:
    mov rax, [r13+160]
    jmp .xopc_return
.xopc_builtin:
    mov rax, -1
.xopc_return:
    pop r13
    pop r12
    pop rbx
    ret
.section .rodata
xo_names:
    .long xo_nonce-xo_names,xo_code-xo_names,xo_balance-xo_names
    .long xo_state-xo_names,xo_diff-xo_names,xo_move-xo_names
xo_nonce: .asciz "nonce"
xo_code: .asciz "code"
xo_balance: .asciz "balance"
xo_state: .asciz "state"
xo_diff: .asciz "stateDiff"
xo_move: .asciz "movePrecompileToAddress"
xo_empty_root:
    .byte 0x56,0xe8,0x1f,0x17,0x1b,0xcc,0x55,0xa6,0xff,0x83,0x45,0xe6,0x92,0xc0,0xf8,0x6e
    .byte 0x5b,0x48,0xe0,0x1b,0x99,0x6c,0xad,0xc0,0x01,0x62,0x2f,0xb5,0xe3,0x63,0xb4,0x21
.section .data
.balign 8
execution_backend_callbacks: .quad .xo_account,.xo_storage,.xo_code,.xo_block_hash
.section .bss
.balign 16
xo_count: .quad 0
xo_slot_count: .quad 0
xo_code_used: .quad 0
xo_fake_host: .skip 80
xo_records: .skip 64*192
xo_slots: .skip 512*64
xo_codes: .skip 1048576
.section .note.GNU-stack,"",@progbits
