.intel_syntax noprefix
.section .text
.global execution_replay_finalize, execution_replay_backend
.global execution_replay_parent_hash, execution_replay_number
.global execution_replay_now, execution_replay_check, execution_replay_deadline

execution_replay_now:
    sub rsp, 24
    mov eax, 228
    mov edi, 1
    mov rsi, rsp
    syscall
    test rax, rax
    js .ern_bad
    mov rax, [rsp+8]
    xor edx, edx
    mov ecx, 1000000
    div rcx
    imul rcx, [rsp], 1000
    add rax, rcx
    add rsp, 24
    ret
.ern_bad:
    mov rax, -1
    add rsp, 24
    ret
# Absolute wall budget is checked between bounded EVM frames/transactions.
# Zero disables only the outer driver budget for isolated primitive tests.
execution_replay_check:
    cmp qword ptr [rip+execution_replay_deadline], 0
    je .erc_good
    sub rsp, 8
    call execution_replay_now
    add rsp, 8
    test rax, rax
    js .erc_bad
    cmp rax, [rip+execution_replay_deadline]
    jae .erc_bad
.erc_good:
    xor eax, eax
    ret
.erc_bad:
    mov eax, 67
    ret

# Transaction boundary in an ephemeral, request-owned host. All active calls
# have returned. Retain the overlay, never retain warmth/transient/refunds or
# rollback markers across transactions. Arena allocations remain bounded.
execution_replay_finalize:
    push rbx
    push r12
    push r13
    mov r12, rdi
    mov rbx, [r12+80]
.erf_account:
    test rbx, rbx
    jz .erf_storage
    cmp qword ptr [rbx+176], 0
    je .erf_empty
    cmp qword ptr [r12+48], 5
    jb .erf_delete
    cmp qword ptr [rbx+168], 0
    jne .erf_delete
.erf_empty:
    cmp qword ptr [rbx+184], 0
    je .erf_account_reset
    cmp qword ptr [rbx+40], 0
    jne .erf_account_reset
    mov rax, [rbx+48]
    or rax, [rbx+56]
    or rax, [rbx+64]
    or rax, [rbx+72]
    jnz .erf_account_reset
    lea rdi, [rbx+112]
    lea rsi, [rip+evm_empty_code_hash]
    mov ecx, 32
    repe cmpsb
    jne .erf_account_reset
.erf_delete:
    lea rdi, [rbx+32]
    xor eax, eax
    mov ecx, 20
    rep stosq
    lea rdi, [rbx+80]
    lea rsi, [rip+er_empty_trie]
    mov ecx, 4
    rep movsq
    lea rsi, [rip+evm_empty_code_hash]
    mov ecx, 4
    rep movsq
    # Keep a tombstone account so later accesses cannot resurrect parent data.
    mov r13, [r12+88]
.erf_delete_slots:
    test r13, r13
    jz .erf_account_reset
    cmp [r13+8], rbx
    jne .erf_delete_next
    lea rdi, [r13+48]
    xor eax, eax
    mov ecx, 8
    rep stosq
.erf_delete_next:
    mov r13, [r13]
    jmp .erf_delete_slots
.erf_account_reset:
    mov qword ptr [rbx+160], 0
    mov qword ptr [rbx+168], 0
    mov qword ptr [rbx+176], 0
    mov qword ptr [rbx+184], 0
    mov rbx, [rbx]
    jmp .erf_account
.erf_storage:
    mov rbx, [r12+88]
.erf_slot:
    test rbx, rbx
    jz .erf_end
    lea rdi, [rbx+80]
    lea rsi, [rbx+48]
    mov ecx, 4
    rep movsq
    mov qword ptr [rbx+112], 0
    mov rbx, [rbx]
    jmp .erf_slot
.erf_end:
    mov qword ptr [r12+96], 0
    mov qword ptr [r12+104], 0
    mov qword ptr [r12+112], 0
    mov qword ptr [r12+120], 0
    xor eax, eax
    pop r13
    pop r12
    pop rbx
    ret

# Backend opaque is the host itself. Account/code always come from the exact
# parent root. A new/recreated account has no parent storage; overlay slots are
# served by the host before this fallback is reached.
.er_account:
    xor edi, edi
    jmp qword ptr [rip+chain_backend_callbacks]
.er_code:
    xor edi, edi
    jmp qword ptr [rip+chain_backend_callbacks+16]
.er_storage:
    push r12
    push r13
    push r14
    mov r12, rsi
    mov r13, rdx
    mov r14, rcx
    call evm_host_account
    test rdx, rdx
    jnz .ers_error
    cmp qword ptr [rax+32], 0
    je .ers_zero
    lea rdi, [rax+80]
    lea rsi, [rip+er_empty_trie]
    mov ecx, 32
    repe cmpsb
    je .ers_zero
    xor edi, edi
    mov rsi, r12
    mov rdx, r13
    mov rcx, r14
    call qword ptr [rip+chain_backend_callbacks+8]
    jmp .ers_return
.ers_zero:
    mov rdi, r14
    xor eax, eax
    mov ecx, 4
    rep stosq
    jmp .ers_return
.ers_error:
    mov rax, rdx
.ers_return:
    pop r14
    pop r13
    pop r12
    ret
.er_block_hash:
    mov rax, [rip+execution_replay_number]
    dec rax
    cmp rsi, rax
    jne .er_ancestor
    mov rdi, rdx
    lea rsi, [rip+execution_replay_parent_hash]
    mov ecx, 4
    rep movsq
    xor eax, eax
    ret
.er_ancestor:
    xor edi, edi
    jmp qword ptr [rip+chain_backend_callbacks+24]

.section .data.rel.ro
execution_replay_backend:
    .quad .er_account,.er_storage,.er_code,.er_block_hash
.section .rodata
er_empty_trie:
    .byte 0x56,0xe8,0x1f,0x17,0x1b,0xcc,0x55,0xa6,0xff,0x83,0x45,0xe6,0x92,0xc0,0xf8,0x6e
    .byte 0x5b,0x48,0xe0,0x1b,0x99,0x6c,0xad,0xc0,0x01,0x62,0x2f,0xb5,0xe3,0x63,0xb4,0x21
.section .bss
.balign 8
execution_replay_number: .quad 0
execution_replay_parent_hash: .skip 32
execution_replay_deadline: .quad 0
.section .note.GNU-stack,"",@progbits
