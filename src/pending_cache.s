.intel_syntax noprefix
.section .text
.global pending_find, pending_raw, pending_json, pending_remove, pending_mined
.global pending_tick, pending_event_next, pending_cache_clear, pending_cache_add
.global pending_remove_hash_silent, pending_notify_external_tx
.global pending_generation, pending_count, pending_mapped, pending_entries, pending_decode

.weak mempool_ring_find_compat, mempool_ring_remove_hash
.weak mempool_on_local_tx, mempool_on_pending_mined_bridge, mempool_tick_from_pending
mempool_ring_find_compat:
mempool_ring_remove_hash:
    xor eax, eax
    ret
mempool_on_local_tx:
mempool_on_pending_mined_bridge:
mempool_tick_from_pending:
    ret

# Serialized observed-transaction cache. Entries80: hash32,ptr,len,expiryMS,
# additionSequence,type,mappingBytes. Max256 entries/4MiB mapped, TTL10minutes.
# Synced seamlessly with expanded mempool_ring when mempool engine is active.
pending_tick:
    push r12
    call io_now
    mov [rip+pending_now], rax
    lea r12, [rip+pending_entries]
.pt_slot:
    cmp qword ptr [r12+32], 0
    je .pt_next
    mov rax, [rip+pending_now]
    cmp [r12+48], rax
    ja .pt_next
    mov rdi, r12
    call .pc_remove_slot
.pt_next:
    add r12, 80
    lea rax, [rip+pending_entries+256*80]
    cmp r12, rax
    jb .pt_slot
    call pending_request_tick
    call mempool_tick_from_pending
    pop r12
    ret

pending_find:
    push r12
    mov r12, rdi
    call pending_tick
    mov rdi, r12
    call .pc_find
    test rax, rax
    jnz .pf_done
    mov rdi, r12
    call mempool_ring_find_compat
.pf_done:
    pop r12
    ret

.pc_find:
    lea rax, [rip+pending_entries]
    lea r8, [rip+pending_entries+256*80]
.pc_find_loop:
    cmp qword ptr [rax+32], 0
    je .pc_find_next
    mov rdx, [rdi]
    xor rdx, [rax]
    mov rcx, [rdi+8]
    xor rcx, [rax+8]
    or rdx, rcx
    mov rcx, [rdi+16]
    xor rcx, [rax+16]
    or rdx, rcx
    mov rcx, [rdi+24]
    xor rcx, [rax+24]
    or rdx, rcx
    jz .pc_find_done
.pc_find_next:
    add rax, 80
    cmp rax, r8
    jb .pc_find_loop
    xor eax, eax
.pc_find_done:
    ret

pending_raw:
    sub rsp, 8
    call pending_find
    xor edx, edx
    test rax, rax
    jz .pr_done
    mov rdx, [rax+40]
    mov rax, [rax+32]
.pr_done:
    add rsp, 8
    ret

pending_json:
    push r12
    call pending_find
    test rax, rax
    jz .pj_done
    mov r12, rax
    mov rdi, [r12+32]
    cmp rdi, [rip+pending_decode]
    jne .pj_decode
    mov rsi, [r12+40]
    cmp rsi, [rip+pending_decode+8]
    jne .pj_decode
    mov rdi, r12
    lea rsi, [rip+pending_decode+0x60]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jnz .pj_format
.pj_decode:
    mov rdi, [r12+32]
    mov rsi, [r12+40]
    lea rdx, [rip+pending_decode]
    call tx_decode
    test eax, eax
    js .pj_bad
.pj_format:
    lea rdi, [rip+pending_decode]
    xor esi, esi
    call tx_json
    test eax, eax
    js .pj_bad
    mov eax, 1
    jmp .pj_done
.pj_bad:
    mov eax, -1
.pj_done:
    pop r12
    ret

pending_remove:
    push r12
    push r13
    sub rsp, 8
    mov r12, rdi
    xor r13d, r13d
    call pending_tick
    mov rdi, r12
    call .pc_find
    test rax, rax
    jz .prem_ring
    mov rdi, rax
    call .pc_remove_slot
    mov r13d, 1
.prem_ring:
    mov rdi, r12
    call mempool_ring_remove_hash
    or r13d, eax
    mov eax, r13d
    add rsp, 8
    pop r13
    pop r12
    ret

# Remove matching hash from local pending_entries only (called by mempool_confirm).
pending_remove_hash_silent:
    sub rsp, 8
    call .pc_find
    test rax, rax
    jz .prhs_done
    mov rdi, rax
    call .pc_remove_slot
.prhs_done:
    add rsp, 8
    ret

# Publish addition event into pending_events for eth_newPendingTransactionFilter / eth_subscribe.
pending_notify_external_tx:
    mov rsi, rdi
    mov edi, 1
    jmp .pc_event

# Call only for a verified canonical head body, never a historical query.
pending_mined:
    push r12
    push r13
    sub rsp, 8
    mov r12, rdi
    mov r13, rsi
    cmp r13, 8192
    ja .pm_bad
    call pending_tick
    mov rdi, r12
    mov rsi, r13
    call mempool_on_pending_mined_bridge
.pm_loop:
    test r13, r13
    jz .pm_good
    mov rdi, r12
    call .pc_find
    test rax, rax
    jz .pm_next
    mov rdi, rax
    call .pc_remove_slot
.pm_next:
    add r12, 32
    dec r13
    jmp .pm_loop
.pm_good:
    xor eax, eax
    jmp .pm_done
.pm_bad:
    mov eax, -1
.pm_done:
    add rsp, 8
    pop r13
    pop r12
    ret

# Cache only an already verified raw transaction/hash/type. r8 optionally owns
# a fresh page-rounded mapping; the function consumes it on every return path.
# Returns0 new,1 duplicate,-1 resource; no high-level validation is hidden here.
pending_cache_add:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 24
    mov r12, rdi
    mov r13, rsi
    mov r14, r8
    mov [rsp], rdx
    mov [rsp+8], rcx
    lea rbp, [rsi+4095]
    and rbp, -4096
    test rsi, rsi
    jz .pca_bad
    cmp rsi, 60000
    ja .pca_bad
    call pending_tick
    mov rdi, [rsp]
    call .pc_find
    test rax, rax
    jnz .pca_duplicate
    mov rdi, [rsp]
    call mempool_ring_find_compat
    test rax, rax
    jnz .pca_duplicate_ring
    test r14, r14
    jnz .pca_allocated
    mov eax, 9
    xor edi, edi
    mov rsi, rbp
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    syscall
    cmp rax, -4095
    jae .pca_bad
    mov r14, rax
    mov rdi, rax
    mov rsi, r12
    mov rcx, r13
    rep movsb
.pca_allocated:
    cmp qword ptr [rip+pending_count], 256
    jae .pca_evict
    mov rax, [rip+pending_mapped]
    add rax, rbp
    cmp rax, 4194304
    jbe .pca_space
.pca_evict:
    call .pc_oldest
    test rax, rax
    jz .pca_bad
    mov rdi, rax
    call .pc_remove_slot
    jmp .pca_allocated
.pca_space:
    lea r15, [rip+pending_entries]
.pca_empty:
    cmp qword ptr [r15+32], 0
    je .pca_write
    add r15, 80
    jmp .pca_empty
.pca_write:
    mov rdi, r15
    mov rsi, [rsp]
    mov ecx, 4
    rep movsq
    mov [r15+32], r14
    mov [r15+40], r13
    mov rax, [rip+pending_now]
    add rax, 600000
    mov [r15+48], rax
    mov rax, [rsp+8]
    mov [r15+64], rax
    mov [r15+72], rbp
    add [rip+pending_mapped], rbp
    inc qword ptr [rip+pending_count]
    mov edi, 1
    mov rsi, r15
    call .pc_event
    mov [r15+56], rax
    mov rdi, r14
    mov rsi, r13
    mov rdx, r15
    call mempool_on_local_tx
    xor eax, eax
    jmp .pca_return
.pca_duplicate:
    mov rdx, [rip+pending_now]
    add rdx, 600000
    mov [rax+48], rdx
.pca_duplicate_ring:
    mov ebx, 1
    jmp .pca_drop_owned
.pca_bad:
    mov ebx, -1
.pca_drop_owned:
    test r14, r14
    jz .pca_status
    mov rdi, r14
    mov rsi, rbp
    mov eax, 11
    syscall
.pca_status:
    mov eax, ebx
.pca_return:
    add rsp, 24
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.pc_oldest:
    lea rdx, [rip+pending_entries]
    lea r8, [rip+pending_entries+256*80]
    xor eax, eax
    mov rcx, -1
.pco_loop:
    cmp qword ptr [rdx+32], 0
    je .pco_next
    cmp [rdx+56], rcx
    jae .pco_next
    mov rcx, [rdx+56]
    mov rax, rdx
.pco_next:
    add rdx, 80
    cmp rdx, r8
    jb .pco_loop
    ret
.pc_remove_slot:
    push r12
    mov r12, rdi
    mov rdi, [r12+32]
    mov rsi, [r12+72]
    sub [rip+pending_mapped], rsi
    dec qword ptr [rip+pending_count]
    mov eax, 11
    syscall
    mov edi, 2
    mov rsi, r12
    call .pc_event
    mov qword ptr [r12+32], 0
    pop r12
    ret
# event(kind,hash*) -> sequence. Ring4096 of {sequence,kind,hash32}.
.pc_event:
    inc qword ptr [rip+pending_generation]
    mov rax, [rip+pending_generation]
    lea rcx, [rax-1]
    and ecx, 4095
    imul rcx, rcx, 48
    lea rdx, [rip+pending_events]
    add rdx, rcx
    mov [rdx], rax
    mov [rdx+8], rdi
    mov rcx, [rsi]
    mov [rdx+16], rcx
    mov rcx, [rsi+8]
    mov [rdx+24], rcx
    mov rcx, [rsi+16]
    mov [rdx+32], rcx
    mov rcx, [rsi+24]
    mov [rdx+40], rcx
    ret

# cursor is last-consumed sequence. A gap never silently advances the cursor.
pending_event_next:
    push r12
    push r13
    sub rsp, 8
    mov r12, rdi
    mov r13, rsi
    call pending_tick
    mov rax, [rip+pending_generation]
    mov rdx, [r12]
    cmp rdx, rax
    ja .pen_gap
    je .pen_empty
    mov rcx, rax
    sub rcx, rdx
    cmp rcx, 4096
    ja .pen_gap
    inc rdx
    lea rcx, [rdx-1]
    and ecx, 4095
    imul rcx, rcx, 48
    lea rsi, [rip+pending_events]
    add rsi, rcx
    cmp [rsi], rdx
    jne .pen_gap
    mov rdi, r13
    mov ecx, 6
    rep movsq
    mov [r12], rdx
    mov eax, 1
    jmp .pen_done
.pen_empty:
    xor eax, eax
    jmp .pen_done
.pen_gap:
    mov eax, -1
.pen_done:
    add rsp, 8
    pop r13
    pop r12
    ret

pending_cache_clear:
    push r12
    lea r12, [rip+pending_entries]
.pcc_loop:
    mov rdi, [r12+32]
    test rdi, rdi
    jz .pcc_next
    mov rsi, [r12+72]
    mov eax, 11
    syscall
.pcc_next:
    mov rdi, r12
    xor eax, eax
    mov ecx, 10
    rep stosq
    add r12, 80
    lea rax, [rip+pending_entries+256*80]
    cmp r12, rax
    jb .pcc_loop
    mov qword ptr [rip+pending_count], 0
    mov qword ptr [rip+pending_mapped], 0
    mov qword ptr [rip+pending_generation], 0
    call pending_peer_reset
    pop r12
    ret
.section .bss
.align 16
pending_count: .quad 0
pending_mapped: .quad 0
pending_now: .quad 0
pending_generation: .quad 0
pending_entries: .skip 256*80
pending_events: .skip 4096*48
pending_decode: .skip 0x500
.section .note.GNU-stack,"",@progbits
