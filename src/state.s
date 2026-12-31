.intel_syntax noprefix
.section .text
.global chain_select_state, chain_pin_selected, chain_state_root, chain_state_hash
.global chain_state_number, chain_state_header, chain_state_header_size, chain_state_fields, chain_state_field_count
.global chain_backend_callbacks
.global chain_state_failure_kind, chain_state_failure_stage, chain_state_failure_rc
.global chain_state_failure_address, chain_state_failure_key
.global chain_state_capture_enable, chain_state_capture_ptr, chain_state_capture_len
.global chain_state_capture_overflow, chain_state_capture_release

# Resolve a state selector and pin its header/root independently of subsequent
# BLOCKHASH/body fetches. EIP-1898 canonical checks use the peer's number mapping;
# they do not upgrade the experiment's explicit lack of consensus verification.
chain_select_state:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    test rdi, rdi
    jz .css_params
    mov rbx, rdi
    xor ebp, ebp
    xor r15d, r15d
    cmp qword ptr [rdi], '{'
    jne .css_select
    lea r12, [rdi+32]
    mov r13, [rdi+24]
.css_field:
    cmp r12, r13
    jae .css_object_done
    mov r14, [r12+24]
    mov rdi, r12
    lea rsi, [rip+state_key_number]
    call json_streq
    test eax, eax
    jnz .css_number
    mov rdi, r12
    lea rsi, [rip+state_key_hash]
    call json_streq
    test eax, eax
    jnz .css_hash
    mov rdi, r12
    lea rsi, [rip+state_key_canonical]
    call json_streq
    test eax, eax
    jz .css_params
    test ebp, 4
    jnz .css_params
    or ebp, 4
    cmp qword ptr [r14], 'f'
    je .css_next
    cmp qword ptr [r14], 't'
    jne .css_params
    mov r15d, 1
    jmp .css_next
.css_number:
    test ebp, 3
    jnz .css_params
    or ebp, 1
    mov rbx, r14
    jmp .css_next
.css_hash:
    test ebp, 3
    jnz .css_params
    or ebp, 2
    mov rbx, r14
.css_next:
    mov r12, [r14+24]
    jmp .css_field
.css_object_done:
    test ebp, 3
    jz .css_params
    test ebp, 4
    jz .css_select
    test ebp, 2
    jz .css_params
.css_select:
    mov rdi, rbx
    mov esi, ebp
    shr esi, 1
    and esi, 1
    call block_select
    test rax, rax
    js .css_return
    jz .css_unavailable
    test r15, r15
    jz .css_pin
    lea rsi, [rip+block_hash]
    lea rdi, [rip+state_requested_hash]
    mov ecx, 4
    rep movsq
    mov rdi, [rip+block_number]
    call block_by_number
    cmp eax, 1
    jne .css_unavailable
    lea rdi, [rip+block_hash]
    lea rsi, [rip+state_requested_hash]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jz .css_unavailable
.css_pin:
    call chain_pin_selected
    xor eax, eax
    jmp .css_return
.css_params:
    mov rax, -32602
    jmp .css_return
.css_unavailable:
    mov rax, -32000
.css_return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

chain_pin_selected:
    sub rsp, 8
    call state_capture_reset
    add rsp, 8
    mov qword ptr [rip+chain_state_failure_kind], 0
    mov qword ptr [rip+chain_state_failure_stage], 0
    mov qword ptr [rip+chain_state_failure_rc], 0
    mov rax, [rip+block_number]
    mov [rip+chain_state_number], rax
    mov rcx, [rip+block_header_size]
    mov [rip+chain_state_header_size], rcx
    lea rsi, [rip+block_header]
    lea rdi, [rip+chain_state_header]
    rep movsb
    lea rsi, [rip+block_hash]
    lea rdi, [rip+chain_state_hash]
    mov ecx, 4
    rep movsq
    mov rsi, [rip+block_fields+3*16]
    lea rdi, [rip+chain_state_root]
    mov ecx, 4
    rep movsq
    mov r8, [rip+block_field_count]
    mov [rip+chain_state_field_count], r8
    lea rdi, [rip+chain_state_fields]
    lea rsi, [rip+block_fields]
    lea r9, [rip+chain_state_header]
    lea rax, [rip+block_header]
    sub r9, rax
.cps_field:
    mov rax, [rsi]
    add rax, r9
    mov [rdi], rax
    mov rax, [rsi+8]
    mov [rdi+8], rax
    add rdi, 16
    add rsi, 16
    dec r8
    jnz .cps_field
    mov qword ptr [rip+ancestor_count], 0
    mov rax, [rip+chain_state_number]
    dec rax
    mov [rip+ancestor_next_number], rax
    mov rsi, [rip+chain_state_fields]
    lea rdi, [rip+ancestor_next_hash]
    mov ecx, 4
    rep movsq
    ret

# Backend account(opaque,addr20,out112) -> 0/-1.
state_account:
    push r12
    mov r12, rdx
    mov qword ptr [rip+state_diag_kind], 1
    mov qword ptr [rip+state_diag_stage], 1
    lea rdi, [rip+chain_address]
    mov ecx, 20
    rep movsb
    call chain_account
    test eax, eax
    js .sa_bad
    mov rax, [rip+chain_account_exists]
    mov [r12], rax
    mov rax, [rip+chain_nonce]
    mov [r12+8], rax
    lea rsi, [rip+chain_balance]
    lea rdi, [r12+16]
    mov ecx, 4
    rep movsq
    lea rsi, [rip+chain_storage_root]
    mov ecx, 4
    rep movsq
    lea rsi, [rip+chain_code_hash]
    mov ecx, 4
    rep movsq
    mov edi, 1
    lea rsi, [rip+chain_address]
    xor edx, edx
    mov rcx, r12
    mov r8d, 112
    call state_capture_append
    xor eax, eax
    pop r12
    ret
.sa_bad:
    call state_diag_failed
    mov eax, -1
    pop r12
    ret

# Backend storage(opaque,addr20,key32,out32) -> 0/-1.
state_storage:
    push r12
    push r13
    push r14
    mov r12, rcx
    mov r13, rdx
    mov qword ptr [rip+state_diag_kind], 2
    mov qword ptr [rip+state_diag_stage], 1
    lea rdi, [rip+chain_address]
    mov ecx, 20
    rep movsb
    mov rsi, r13
    lea rdi, [rip+chain_slot]
    mov ecx, 4
    rep movsq
    call chain_account
    test eax, eax
    js .ss_bad
    mov qword ptr [rip+state_diag_stage], 2
    call chain_storage
    test eax, eax
    js .ss_bad
    lea rsi, [rip+chain_storage_value]
    mov rdi, r12
    mov ecx, 4
    rep movsq
    mov edi, 2
    lea rsi, [rip+chain_address]
    lea rdx, [rip+chain_slot]
    mov rcx, r12
    mov r8d, 32
    call state_capture_append
    xor eax, eax
    jmp .ss_return
.ss_bad:
    call state_diag_failed
    mov eax, -1
.ss_return:
    pop r14
    pop r13
    pop r12
    ret

# Backend code(opaque,addr20,codehash32,dst,cap,outlen) -> 0/-1.
state_code:
    push r12
    push r13
    push r14
    mov r12, rcx
    mov r13, r8
    mov r14, r9
    mov qword ptr [rip+state_diag_kind], 3
    mov qword ptr [rip+state_diag_stage], 1
    lea rdi, [rip+state_code_address]
    mov ecx, 20
    rep movsb
    mov rsi, rdx
    lea rdi, [rip+chain_code_hash]
    mov ecx, 4
    rep movsq
    call chain_code
    test eax, eax
    js .sc_bad
    mov rcx, [rip+chain_code_length]
    cmp rcx, r13
    ja .sc_capacity
    mov [r14], rcx
    lea rsi, [rip+chain_code_bytes]
    mov rdi, r12
    rep movsb
    mov edi, 3
    lea rsi, [rip+state_code_address]
    lea rdx, [rip+chain_code_hash]
    mov rcx, r12
    mov r8, [r14]
    call state_capture_append
    xor eax, eax
    jmp .sc_return
.sc_capacity:
    mov qword ptr [rip+state_diag_stage], 2
    mov eax, -32005
.sc_bad:
    call state_diag_failed
    mov eax, -1
.sc_return:
    pop r14
    pop r13
    pop r12
    ret

# BLOCKHASH follows hash-linked ancestors of the pinned execution header.
# No number lookup may silently switch the call onto a newer canonical branch.
state_block_hash:
    push rbp
    push r12
    push r13
    push r14
    push r15
    mov r12, rsi
    mov r13, rdx
    mov qword ptr [rip+state_diag_kind], 4
    mov qword ptr [rip+state_diag_stage], 1
    mov rax, [rip+chain_state_number]
    cmp r12, rax
    jae .sbh_zero
    sub rax, r12
    cmp rax, 256
    ja .sbh_zero
    lea r14, [rax-1]
.sbh_fetch:
    cmp r14, [rip+ancestor_count]
    jb .sbh_cached
    lea rdi, [rip+ancestor_next_hash]
    call block_by_hash
    cmp eax, 1
    jne .sbh_bad
    mov qword ptr [rip+state_diag_stage], 2
    mov rax, [rip+block_number]
    cmp rax, [rip+ancestor_next_number]
    jne .sbh_bad
    mov rbp, [rip+ancestor_count]
    imul rbp, rbp, 40
    lea r15, [rip+ancestors]
    add r15, rbp
    mov [r15], rax
    lea rdi, [r15+8]
    lea rsi, [rip+block_hash]
    mov ecx, 4
    rep movsq
    inc qword ptr [rip+ancestor_count]
    dec qword ptr [rip+ancestor_next_number]
    mov rsi, [rip+block_fields]
    lea rdi, [rip+ancestor_next_hash]
    mov ecx, 4
    rep movsq
    jmp .sbh_fetch
.sbh_cached:
    imul r14, r14, 40
    lea rsi, [rip+ancestors+8]
    add rsi, r14
    mov rdi, r13
    mov ecx, 4
    rep movsq
    mov [rip+state_capture_number], r12
    mov edi, 4
    xor esi, esi
    lea rdx, [rip+state_capture_number]
    mov rcx, r13
    mov r8d, 32
    call state_capture_append
    xor eax, eax
    jmp .sbh_return
.sbh_zero:
    mov rdi, r13
    xor eax, eax
    mov ecx, 4
    rep stosq
    jmp .sbh_return
.sbh_bad:
    call state_diag_failed
    mov eax, -1
.sbh_return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    ret

# Record only actual backend failures. The scalar return convention remains
# unchanged; these fields are readable only in the experiment process memory.
state_diag_failed:
    movsxd rax, eax
    mov [rip+chain_state_failure_rc], rax
    mov rax, [rip+state_diag_kind]
    mov [rip+chain_state_failure_kind], rax
    mov rcx, [rip+state_diag_stage]
    mov [rip+chain_state_failure_stage], rcx
    cmp eax, 2
    ja .sdf_code_address
    lea rsi, [rip+chain_address]
    jmp .sdf_address
.sdf_code_address:
    cmp eax, 3
    jne .sdf_key
    lea rsi, [rip+state_code_address]
.sdf_address:
    lea rdi, [rip+chain_state_failure_address]
    mov ecx, 20
    rep movsb
.sdf_key:
    lea rsi, [rip+chain_slot]
    cmp eax, 3
    jne .sdf_copy
    lea rsi, [rip+chain_code_hash]
.sdf_copy:
    lea rdi, [rip+chain_state_failure_key]
    mov ecx, 4
    rep movsq
    ret

# Optional, private diagnostic witness. No public request can enable it. The
# harness writes enable=1 in its own child, reads only proven backend results,
# then requests release before terminating that child. A new pin always frees
# the previous capture. Fixed8MiB total and65536 records; overflow is explicit.
chain_state_capture_release:
    mov rdi, [rip+chain_state_capture_ptr]
    test rdi, rdi
    jz .scr_done
    mov esi, 8388608
    mov eax, 11
    syscall
.scr_done:
    mov qword ptr [rip+chain_state_capture_ptr], 0
    mov qword ptr [rip+chain_state_capture_len], 0
    ret
state_capture_reset:
    sub rsp, 8
    call chain_state_capture_release
    add rsp, 8
    mov qword ptr [rip+chain_state_capture_overflow], 0
    mov qword ptr [rip+state_capture_count], 0
    cmp qword ptr [rip+chain_state_capture_enable], 0
    je .scr_done
    xor edi, edi
    mov esi, 8388608
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    mov eax, 9
    syscall
    cmp rax, -4095
    jae .sca_overflow
    mov [rip+chain_state_capture_ptr], rax
    ret
# append(kind,address20|null,aux32|null,data,len). Header80 followed by data
# padded to8 bytes: kind0,length8,address16,zero36,aux40,zero72.
state_capture_append:
    mov rax, [rip+chain_state_capture_ptr]
    test rax, rax
    jz .sca_done
    cmp qword ptr [rip+state_capture_count], 65536
    jae .sca_overflow
    cmp r8, 32768
    ja .sca_overflow
    mov r9, [rip+chain_state_capture_len]
    lea r10, [r8+87]
    and r10, -8
    add r10, r9
    cmp r10, 8388608
    ja .sca_overflow
    add rax, r9
    mov [rax], rdi
    mov [rax+8], r8
    mov [rip+chain_state_capture_len], r10
    inc qword ptr [rip+state_capture_count]
    mov r9, rcx
    lea rdi, [rax+16]
    test rsi, rsi
    jz .sca_aux
    mov ecx, 20
    rep movsb
.sca_aux:
    lea rdi, [rax+40]
    test rdx, rdx
    jz .sca_data
    mov rsi, rdx
    mov ecx, 4
    rep movsq
.sca_data:
    lea rdi, [rax+80]
    mov rsi, r9
    mov rcx, r8
    rep movsb
.sca_done:
    ret
.sca_overflow:
    mov qword ptr [rip+chain_state_capture_overflow], 1
    ret

.section .rodata
state_key_hash: .asciz "blockHash"
state_key_number: .asciz "blockNumber"
state_key_canonical: .asciz "requireCanonical"
.align 8
chain_backend_callbacks: .quad state_account,state_storage,state_code,state_block_hash
.section .bss
.align 16
chain_state_failure_kind: .quad 0
chain_state_failure_stage: .quad 0
chain_state_failure_rc: .quad 0
chain_state_failure_address: .skip 20
chain_state_failure_key: .skip 32
.align 8
state_diag_kind: .quad 0
state_diag_stage: .quad 0
state_code_address: .skip 24
chain_state_capture_enable: .quad 0
chain_state_capture_ptr: .quad 0
chain_state_capture_len: .quad 0
chain_state_capture_overflow: .quad 0
state_capture_count: .quad 0
state_capture_number: .skip 32
chain_state_root: .skip 32
chain_state_hash: .skip 32
chain_state_number: .quad 0
chain_state_header_size: .quad 0
chain_state_header: .skip 131072
chain_state_field_count: .quad 0
chain_state_fields: .skip 21*16
state_requested_hash: .skip 32
ancestor_count: .quad 0
ancestor_next_number: .quad 0
ancestor_next_hash: .skip 32
ancestors: .skip 256*40
.section .note.GNU-stack,"",@progbits
