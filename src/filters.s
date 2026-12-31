.intel_syntax noprefix
.section .text
.global filters_rpc, filters_tick, filters_clear, filters_count, filters_mapped
.global filters_head_observe, filters_head_sequence, filters_head_events
.global filters_work, filters_emitted, filters_work_blocks
.global filters_internal_call

# Endpoint-local polling registry. Entries192, max64, inactivityTTL5min.
# id0,kind8,expiry16,cursor24,tipnum32,tiphash40,criteriaMap72,mapLen80,
# paramsRoot88,from96,to104,hashFlag112,hash120,fullTx152,internal160;
# reserved168..191. Internal entries are unreachable through public RPC calls.
filters_tick:
    push r12
    call io_now
    mov [rip+filters_now], rax
    lea r12, [rip+filters_entries]
.ft_slot:
    cmp qword ptr [r12], 0
    je .ft_next
    mov rax, [rip+filters_now]
    cmp [r12+16], rax
    ja .ft_next
    mov rdi, r12
    call .filters_drop
.ft_next:
    add r12, 192
    lea rax, [rip+filters_entries+64*192]
    cmp r12, rax
    jb .ft_slot
    pop r12
    ret
.filters_drop:
    push r12
    mov r12, rdi
    mov rdi, [r12+72]
    test rdi, rdi
    jz .fd_zero
    mov rsi, [r12+80]
    sub [rip+filters_mapped], rsi
    mov eax, 11
    syscall
.fd_zero:
    mov rdi, r12
    xor eax, eax
    mov ecx, 24
    rep stosq
    dec qword ptr [rip+filters_count]
    pop r12
    ret
filters_clear:
    push r12
    lea r12, [rip+filters_entries]
.fc_slot:
    cmp qword ptr [r12], 0
    je .fc_next
    mov rdi, r12
    call .filters_drop
.fc_next:
    add r12, 192
    lea rax, [rip+filters_entries+64*192]
    cmp r12, rax
    jb .fc_slot
    pop r12
    ret

# Must run after EACH accepted head, not just when a filter is polled. Missing
# generations become an explicit gap event; reconnect to the same head dedups.
filters_head_observe:
    cmp qword ptr [rip+chain_active], 1
    jne .fho_return
    mov r8, [rip+head_generation]
    xor r9d, r9d
    cmp qword ptr [rip+filters_head_valid], 0
    je .fho_append
    mov rax, [rip+filters_head_seen]
    cmp r8, rax
    jb .fho_gap
    inc rax
    cmp r8, rax
    ja .fho_gap
    lea rdi, [rip+eth_head_hash]
    lea rsi, [rip+filters_head_last]
    xor ecx, ecx
.fho_equal:
    mov rax, [rdi+rcx]
    cmp rax, [rsi+rcx]
    jne .fho_append
    add ecx, 8
    cmp ecx, 32
    jb .fho_equal
    mov [rip+filters_head_seen], r8
    ret
.fho_gap:
    mov r9d, 1
.fho_append:
    mov qword ptr [rip+filters_head_valid], 1
    mov [rip+filters_head_seen], r8
    inc qword ptr [rip+filters_head_sequence]
    mov rax, [rip+filters_head_sequence]
    lea rdx, [rax-1]
    and edx, 511
    imul rdx, rdx, 80
    lea rdi, [rip+filters_head_events]
    add rdi, rdx
    mov [rdi], rax
    mov [rdi+8], r8
    mov rax, [rip+eth_head_number]
    mov [rdi+16], rax
    mov rax, [rip+head_reorg_number]
    mov [rdi+56], rax
    mov [rdi+64], r9
    lea rsi, [rip+eth_head_hash]
    lea rdx, [rip+filters_head_last]
    xor ecx, ecx
.fho_copy:
    mov rax, [rsi+rcx]
    mov [rdi+rcx+24], rax
    mov [rdx+rcx], rax
    add ecx, 8
    cmp ecx, 32
    jb .fho_copy
.fho_return:
    ret

# kind80..85,params token. No nested JSON parse: saved trees are relocated.
filters_rpc:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 24
    mov r12, rdi
    mov r13, rsi
    mov rax, [rip+receipt_log_removed]
    mov [rsp], rax
    xor r15d, r15d
    call filters_tick
    call filters_head_observe
    cmp r12, 80
    jb .fr_params
    cmp r12, 85
    ja .fr_params
    cmp r12, 82
    jbe .fr_create
    mov rdi, r13
    mov esi, 1
    call json_param
    test rax, rax
    jnz .fr_params
    mov rdi, r13
    xor esi, esi
    call json_param
    mov rdi, rax
    call json_u64
    test edx, edx
    js .fr_params
    test rax, rax
    jz .fr_notfound
    lea rbx, [rip+filters_entries]
    lea rdx, [rip+filters_entries+64*192]
.fr_find:
    cmp [rbx], rax
    je .fr_found
    add rbx, 192
    cmp rbx, rdx
    jb .fr_find
    jmp .fr_notfound
.fr_found:
    mov rax, [rip+filters_internal_call]
    cmp [rbx+160], rax
    jne .fr_notfound
    cmp r12, 85
    je .fr_uninstall
    mov rax, [rip+filters_now]
    add rax, 300000
    mov [rbx+16], rax
    cmp r12, 84
    je .fr_logs
    lea rdi, [rip+filters_work]
    mov rsi, rbx
    mov ecx, 24
    rep movsq
    mov qword ptr [rip+filters_emitted], 0
    mov qword ptr [rip+filters_work_blocks], 0
    mov edi, 91
    call j_char
    cmp qword ptr [rbx+8], 3
    je .fr_pending
    call filters_chain_changes
    jmp .fr_changed
.fr_pending:
    call filters_pending_changes
.fr_changed:
    test rax, rax
    js .fr_return
    mov edi, 93
    call j_char
    call j_finish
    test rax, rax
    js .fr_limit
    lea rsi, [rip+filters_work+24]
    lea rdi, [rbx+24]
    mov ecx, 6
    rep movsq
    jmp .fr_good
.fr_logs:
    cmp qword ptr [rbx+8], 1
    jne .fr_missing
    mov qword ptr [rip+receipt_log_removed], 0
    mov edi, 31
    mov rsi, [rbx+88]
    call receipt_rpc
    jmp .fr_return
.fr_uninstall:
    lea rdi, [rip+filters_true]
    call j_text
    call j_finish
    test rax, rax
    js .fr_limit
    mov rdi, rbx
    call .filters_drop
    jmp .fr_good
.fr_notfound:
    cmp r12, 85
    jne .fr_missing
    lea rdi, [rip+filters_false]
    call j_text
    jmp .fr_finish
.fr_missing:
    mov rax, -32000
    jmp .fr_return

.fr_create:
    lea rdi, [rip+filters_work]
    xor eax, eax
    mov ecx, 24
    rep stosq
    mov rax, [rip+filters_internal_call]
    mov [rip+filters_work+160], rax
    mov qword ptr [rip+filters_work+104], -1
    mov rdi, r13
    mov esi, 1
    call json_param
    test rax, rax
    jnz .fr_params
    mov rdi, r13
    xor esi, esi
    call json_param
    mov r14, rax
    cmp r12, 80
    je .fr_new_logs
    cmp r12, 81
    je .fr_new_blocks
    # Optional fullTx is bool/null, omitted means false.
    test r14, r14
    jz .fr_new_pending
    cmp qword ptr [r14], 110
    je .fr_new_pending
    cmp qword ptr [r14], 102
    je .fr_new_pending
    cmp qword ptr [r14], 116
    jne .fr_params
    mov qword ptr [rip+filters_work+152], 1
.fr_new_pending:
    call .fr_empty_or_array
    test eax, eax
    js .fr_params
    mov qword ptr [rip+filters_work+8], 3
    call pending_tick
    mov rax, [rip+pending_generation]
    mov [rip+filters_work+24], rax
    jmp .fr_allocate
.fr_new_blocks:
    test r14, r14
    jnz .fr_params
    call .fr_empty_or_array
    test eax, eax
    js .fr_params
    mov qword ptr [rip+filters_work+8], 2
    jmp .fr_pin
.fr_new_logs:
    mov rdi, r14
    call receipt_filter_parse
    test rax, rax
    js .fr_return
    mov rdi, r14
    call filters_criteria
    test rax, rax
    js .fr_return
    mov qword ptr [rip+filters_work+8], 1
.fr_pin:
    call chain_fresh
    test eax, eax
    js .fr_missing
    mov rax, [rip+filters_head_sequence]
    mov [rip+filters_work+24], rax
    mov rax, [rip+eth_head_number]
    mov [rip+filters_work+32], rax
    lea rdi, [rip+filters_work+40]
    lea rsi, [rip+eth_head_hash]
    mov ecx, 4
    rep movsq
.fr_allocate:
    cmp qword ptr [rip+filters_count], 64
    jae .fr_limit
    lea rbx, [rip+filters_entries]
.fr_free_slot:
    cmp qword ptr [rbx], 0
    je .fr_id
    add rbx, 192
    jmp .fr_free_slot
.fr_id:
    cmp qword ptr [rip+filters_next_id], 0
    jne .fr_next_id
    mov eax, 318
    lea rdi, [rip+filters_next_id]
    mov esi, 8
    xor edx, edx
    syscall
    cmp rax, 8
    jne .fr_limit
    btr qword ptr [rip+filters_next_id], 63
    or qword ptr [rip+filters_next_id], 1
.fr_next_id:
    mov rbp, [rip+filters_next_id]
    cmp rbp, -1
    je .fr_limit
    mov rdi, rbp
    call j_u64
    call j_finish
    test rax, rax
    js .fr_limit
    cmp r12, 80
    jne .fr_save
    mov rdi, r14
    call filters_clone_criteria
    test rax, rax
    js .fr_return
.fr_save:
    inc qword ptr [rip+filters_next_id]
    lea rsi, [rip+filters_work]
    mov rdi, rbx
    mov ecx, 24
    rep movsq
    mov [rbx], rbp
    mov rax, [rip+filters_now]
    add rax, 300000
    mov [rbx+16], rax
    inc qword ptr [rip+filters_count]
.fr_good:
    xor eax, eax
    jmp .fr_return
.fr_finish:
    call j_finish
    test rax, rax
    jns .fr_good
.fr_limit:
    mov rax, -32005
    jmp .fr_return
.fr_params:
    mov rax, -32602
.fr_return:
    mov [rsp+8], rax
    call receipt_release
    call block_range_release
    mov rax, [rsp]
    mov [rip+receipt_log_removed], rax
    mov rax, [rsp+8]
    add rsp, 24
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.fr_empty_or_array:
    xor eax, eax
    test r13, r13
    jz .fea_done
    cmp qword ptr [r13], 91
    je .fea_done
    mov eax, -1
.fea_done:
    ret
.section .rodata
filters_true: .asciz "true"
filters_false: .asciz "false"
.section .bss
.balign 16
filters_count: .quad 0
filters_mapped: .quad 0
filters_now: .quad 0
filters_next_id: .quad 0
# Trusted synchronous wrapper state only. No JSON field sets this flag.
filters_internal_call: .quad 0
filters_entries: .skip 64*192
filters_work: .skip 192
filters_emitted: .quad 0
filters_work_blocks: .quad 0
filters_head_sequence: .quad 0
filters_head_valid: .quad 0
filters_head_seen: .quad 0
filters_head_last: .skip 32
filters_head_events: .skip 512*80
.section .note.GNU-stack,"",@progbits
