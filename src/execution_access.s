.intel_syntax noprefix
.section .text
.global execution_access_list, execution_status_text

# Trace-driven monotonic access-set fixed point. Each iteration gets a fresh
# host and the newly charged intrinsic access-list gas. 128 accounts/512 slots,
# at most16 independent executions. Limits fail explicitly without partial data.
execution_access_list:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 136
    mov r12, rdi
    cmp qword ptr [r12+248], 2
    jb .xl_unavailable
    mov [rip+xl_context], r12
    mov qword ptr [rip+xl_addresses_count], 0
    mov qword ptr [rip+xl_keys_count], 0
    lea rax, [r12+256]
    mov [rip+xl_fake_host+40], rax
    mov rax, [r12+248]
    mov [rip+xl_fake_host+48], rax
    cmp qword ptr [r12+840], 0
    je .xl_initial
    # CREATE's initially warm destination is derived from the proven nonce.
    xor edi, edi
    lea rsi, [r12+32]
    mov rdx, rsp
    call qword ptr [rip+execution_backend_callbacks]
    test rax, rax
    jnz .xl_unavailable
    mov rbx, [rsp+8]
    mov byte ptr [rsp+1], 0x94
    lea rdi, [rsp+2]
    lea rsi, [r12+32]
    mov ecx, 20
    rep movsb
    mov rdi, rbx
    lea rsi, [rsp+22]
    call rlp_u64
    lea rsi, [rax+22]
    add eax, 0xd5
    mov [rsp], al
    mov rdi, rsp
    lea rdx, [rsp+48]
    call keccak256
    lea rsi, [rsp+60]
    lea rdi, [r12+56]
    mov ecx, 20
    rep movsb
.xl_initial:
    xor ebx, ebx
    lea r13, [rip+execution_access_entries]
.xl_input_address:
    cmp rbx, [r12+224]
    jae .xl_iter_start
    mov rdi, r13
    xor esi, esi
    call .xl_add
    test eax, eax
    jnz .xl_limit
    xor r14d, r14d
    mov r15, [r13+24]
.xl_input_key:
    cmp r14, [r13+32]
    jae .xl_input_next
    mov rdi, r13
    mov rsi, r15
    call .xl_add
    test eax, eax
    jnz .xl_limit
    inc r14
    add r15, 32
    jmp .xl_input_key
.xl_input_next:
    add r13, 48
    inc rbx
    jmp .xl_input_address
.xl_iter_start:
    xor ebp, ebp
.xl_iteration:
    cmp ebp, 16
    jae .xl_limit
    inc ebp
    call .xl_build
    mov rax, [rip+xl_addresses_count]
    mov [rsp+112], rax
    mov rax, [rip+xl_keys_count]
    mov [rsp+120], rax
    mov rdi, r12
    call execution_intrinsic
    test eax, eax
    jnz .xl_return
    mov rax, [r12+16]
    cmp rax, [r12+232]
    jb .xl_intrinsic
    cmp rax, [r12+240]
    jb .xl_intrinsic
    lea rax, [rip+.xl_trace]
    mov [rip+evm_trace_callback], rax
    mov [rip+evm_trace_user], r12
    mov rdi, r12
    mov rsi, [r12+16]
    call execution_simulate
    mov qword ptr [rip+evm_trace_callback], 0
    mov qword ptr [rip+evm_trace_user], 0
    mov r15, rax
    cmp eax, 64
    jae .xl_fatal
    cmp eax, 15
    je .xl_invalid_balance
    mov rax, [rip+xl_addresses_count]
    cmp rax, [rsp+112]
    jne .xl_iteration
    mov rax, [rip+xl_keys_count]
    cmp rax, [rsp+120]
    jne .xl_iteration
    lea rdi, [rip+xl_json_start]
    call j_text
    xor ebx, ebx
    lea r13, [rip+execution_access_entries]
.xl_json_address:
    cmp rbx, [r12+224]
    jae .xl_json_gas
    test rbx, rbx
    jz .xl_json_address_begin
    mov edi, ','
    call j_char
.xl_json_address_begin:
    lea rdi, [rip+xl_json_address_text]
    call j_text
    mov rdi, r13
    mov esi, 20
    call j_data
    lea rdi, [rip+xl_json_keys_text]
    call j_text
    xor r14d, r14d
.xl_json_key:
    cmp r14, [r13+32]
    jae .xl_json_address_end
    test r14, r14
    jz .xl_json_key_value
    mov edi, ','
    call j_char
.xl_json_key_value:
    mov rdi, r14
    shl rdi, 5
    add rdi, [r13+24]
    mov esi, 32
    call j_data
    inc r14
    jmp .xl_json_key
.xl_json_address_end:
    lea rdi, [rip+xl_json_entry_end]
    call j_text
    inc rbx
    add r13, 48
    jmp .xl_json_address
.xl_json_gas:
    lea rdi, [rip+xl_json_gas_text]
    call j_text
    mov rdi, [r12+520]
    call j_u64
    test r15, r15
    jz .xl_json_end
    lea rdi, [rip+xl_json_error_text]
    call j_text
    mov rdi, r15
    call execution_status_text
    mov rdi, rax
    call j_text
    mov edi, 34
    call j_char
.xl_json_end:
    mov edi, '}'
    call j_char
    xor eax, eax
    jmp .xl_return
.xl_intrinsic:
    mov r15d, 2
.xl_invalid_balance:
    mov [rip+execution_error_status], r15
    mov eax, -32004
    jmp .xl_return
.xl_fatal:
    mov [rip+execution_error_status], r15
    cmp r15, 67
    jb .xl_unavailable
    cmp r15, 69
    jbe .xl_limit
.xl_unavailable:
    mov eax, -32000
    jmp .xl_return
.xl_limit:
    mov eax, -32005
.xl_return:
    add rsp, 136
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# Add address, optional key; key-bearing entries bypass address exclusions.
.xl_add:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov r13, rsi
    test rsi, rsi
    jnz .xl_find_address
    mov rax, [rip+xl_context]
    lea rsi, [rax+32]
    mov edx, 20
    call bytes_equal
    test eax, eax
    jnz .xl_add_ok
    mov rax, [rip+xl_context]
    mov rdi, r12
    lea rsi, [rax+56]
    mov edx, 20
    call bytes_equal
    test eax, eax
    jnz .xl_add_ok
    lea rdi, [rip+xl_fake_host]
    mov rsi, r12
    call evm_precompile_id
    test rax, rax
    jnz .xl_add_ok
    xor ebx, ebx
    lea r14, [rip+execution_auth_records]
.xl_exclude_authority:
    cmp rbx, [rip+execution_auth_count]
    jae .xl_find_address
    cmp dword ptr [r14+156], 0
    je .xl_exclude_next
    mov rdi, r12
    lea rsi, [r14+136]
    mov edx, 20
    call bytes_equal
    test eax, eax
    jnz .xl_add_ok
.xl_exclude_next:
    inc rbx
    add r14, 160
    jmp .xl_exclude_authority
.xl_find_address:
    xor ebx, ebx
    lea r14, [rip+xl_addresses]
.xl_find_address_next:
    cmp rbx, [rip+xl_addresses_count]
    jae .xl_new_address
    mov rdi, r12
    mov rsi, r14
    mov edx, 20
    call bytes_equal
    test eax, eax
    jnz .xl_have_address
    inc rbx
    add r14, 24
    jmp .xl_find_address_next
.xl_new_address:
    cmp rbx, 128
    jae .xl_add_limit
    mov rdi, r14
    mov rsi, r12
    mov ecx, 20
    rep movsb
    inc qword ptr [rip+xl_addresses_count]
.xl_have_address:
    test r13, r13
    jz .xl_add_ok
    xor r15d, r15d
    lea r14, [rip+xl_keys]
.xl_find_key:
    cmp r15, [rip+xl_keys_count]
    jae .xl_new_key
    cmp [r14], rbx
    jne .xl_key_next
    lea rdi, [r14+8]
    mov rsi, r13
    mov edx, 32
    call bytes_equal
    test eax, eax
    jnz .xl_add_ok
.xl_key_next:
    inc r15
    add r14, 40
    jmp .xl_find_key
.xl_new_key:
    cmp r15, 512
    jae .xl_add_limit
    mov [r14], rbx
    lea rdi, [r14+8]
    mov rsi, r13
    mov ecx, 4
    rep movsq
    inc qword ptr [rip+xl_keys_count]
.xl_add_ok:
    xor eax, eax
    jmp .xl_add_return
.xl_add_limit:
    mov eax, 1
.xl_add_return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# Build dense canonical caller access entries from the independent union set.
.xl_build:
    push rbx
    push r13
    push r14
    push r15
    xor ebx, ebx
    lea r13, [rip+execution_access_entries]
    lea r14, [rip+execution_access_keys]
    lea r15, [rip+xl_addresses]
    mov rax, [rip+xl_addresses_count]
    mov [r12+224], rax
    mov rax, [rip+xl_keys_count]
    mov [r12+832], rax
.xl_build_address:
    cmp rbx, [r12+224]
    jae .xl_build_return
    mov rdi, r13
    mov rsi, r15
    mov ecx, 20
    rep movsb
    mov [r13+24], r14
    mov qword ptr [r13+32], 0
    lea r8, [rip+xl_keys]
    xor r9d, r9d
.xl_build_key:
    cmp r9, [r12+832]
    jae .xl_build_next
    cmp [r8], rbx
    jne .xl_build_key_next
    mov rdi, r14
    lea rsi, [r8+8]
    mov ecx, 4
    rep movsq
    add r14, 32
    inc qword ptr [r13+32]
.xl_build_key_next:
    add r8, 40
    inc r9
    jmp .xl_build_key
.xl_build_next:
    inc rbx
    add r13, 48
    add r15, 24
    jmp .xl_build_address
.xl_build_return:
    pop r15
    pop r14
    pop r13
    pop rbx
    ret

# Actual opcode events include failed steps; phase1 updates are not duplicates.
.xl_trace:
    push rbx
    sub rsp, 32
    mov rbx, rdi
    cmp qword ptr [rdi+80], 0
    jne .xl_trace_ok
    mov rax, [rdi+16]
    mov rcx, [rdi+48]
    test rcx, rcx
    jz .xl_trace_ok
    cmp eax, 0x54
    je .xl_trace_storage
    cmp eax, 0x55
    je .xl_trace_storage
    cmp eax, 0x31
    je .xl_trace_address
    cmp eax, 0x3b
    je .xl_trace_address
    cmp eax, 0x3c
    je .xl_trace_address
    cmp eax, 0x3f
    je .xl_trace_address
    cmp eax, 0xff
    je .xl_trace_address
    cmp eax, 0xf1
    je .xl_trace_call
    cmp eax, 0xf2
    je .xl_trace_call
    cmp eax, 0xf4
    je .xl_trace_call
    cmp eax, 0xfa
    jne .xl_trace_ok
.xl_trace_call:
    cmp rcx, 5
    jb .xl_trace_ok
    dec rcx
.xl_trace_address:
    dec rcx
    shl rcx, 5
    mov rdi, [rbx+40]
    add rdi, rcx
    mov rsi, rsp
    call le256_to_be
    lea rdi, [rsp+12]
    xor esi, esi
    call .xl_add
    jmp .xl_trace_return
.xl_trace_storage:
    dec rcx
    shl rcx, 5
    mov rdi, [rbx+40]
    add rdi, rcx
    mov rsi, rsp
    call le256_to_be
    mov rdi, [rbx]
    add rdi, 104
    mov rsi, rsp
    call .xl_add
    jmp .xl_trace_return
.xl_trace_ok:
    xor eax, eax
.xl_trace_return:
    add rsp, 32
    pop rbx
    ret

execution_status_text:
    cmp rdi, 17
    ja .xl_status_unknown
    lea rax, [rip+xl_statuses]
    movsxd rdx, dword ptr [rax+rdi*4]
    add rax, rdx
    ret
.xl_status_unknown:
    lea rax, [rip+xl_unknown]
    ret
.section .rodata
xl_json_start: .asciz "{\"accessList\":["
xl_json_address_text: .asciz "{\"address\":"
xl_json_keys_text: .asciz ",\"storageKeys\":["
xl_json_entry_end: .asciz "]}"
xl_json_gas_text: .asciz "],\"gasUsed\":"
xl_json_error_text: .asciz ",\"error\":\""
xl_statuses:
    .long xl_success-xl_statuses,xl_revert-xl_statuses,xl_oog-xl_statuses,xl_invalid-xl_statuses
    .long xl_undefined-xl_statuses,xl_overflow-xl_statuses,xl_underflow-xl_statuses,xl_jump-xl_statuses
    .long xl_bounds-xl_statuses,xl_static-xl_statuses,xl_init-xl_statuses,xl_collision-xl_statuses
    .long xl_size-xl_statuses,xl_prefix-xl_statuses,xl_precompile-xl_statuses,xl_balance-xl_statuses
    .long xl_nonce-xl_statuses,xl_depth-xl_statuses
xl_success: .asciz "success"
xl_revert: .asciz "execution reverted"
xl_oog: .asciz "out of gas"
xl_invalid: .asciz "invalid opcode"
xl_undefined: .asciz "undefined instruction"
xl_overflow: .asciz "stack overflow"
xl_underflow: .asciz "stack underflow"
xl_jump: .asciz "invalid jump destination"
xl_bounds: .asciz "return data out of bounds"
xl_static: .asciz "write protection"
xl_init: .asciz "max initcode size exceeded"
xl_collision: .asciz "contract address collision"
xl_size: .asciz "max code size exceeded"
xl_prefix: .asciz "invalid code prefix"
xl_precompile: .asciz "precompile failure"
xl_balance: .asciz "insufficient funds for gas and value"
xl_nonce: .asciz "nonce has max value"
xl_depth: .asciz "max call depth exceeded"
xl_unknown: .asciz "execution unavailable"
.section .bss
.balign 16
xl_context: .quad 0
xl_addresses_count: .quad 0
xl_keys_count: .quad 0
xl_addresses: .skip 128*24
xl_keys: .skip 512*40
xl_fake_host: .skip 80
.section .note.GNU-stack,"",@progbits
