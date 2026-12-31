.intel_syntax noprefix
.section .text
.global filters_chain_changes, filters_pending_changes

# Work cursor changes only the request-local copy. Parent commits it after the
# entire result fits; failure never consumes a prefix of accepted events.
filters_pending_changes:
    push r12
    sub rsp, 48
.fpc_next:
    lea rdi, [rip+filters_work+24]
    mov rsi, rsp
    call pending_event_next
    test eax, eax
    js .fpc_gap
    jz .fpc_good
    cmp qword ptr [rsp+8], 1
    jne .fpc_next
    call .filters_comma
    cmp qword ptr [rip+filters_work+152], 0
    jne .fpc_full
    lea rdi, [rsp+16]
    mov esi, 32
    call j_data
    jmp .fpc_check
.fpc_full:
    lea rdi, [rsp+16]
    call pending_json
    cmp eax, 1
    jne .fpc_gap
.fpc_check:
    call j_finish
    test rax, rax
    js .fpc_gap
    jmp .fpc_next
.fpc_good:
    xor eax, eax
    jmp .fpc_return
.fpc_gap:
    mov rax, -32005
.fpc_return:
    add rsp, 48
    pop r12
    ret

filters_chain_changes:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    cmp qword ptr [rip+filters_work+8], 1
    jne .fch_next
    mov rdi, [rip+filters_work+88]
    add rdi, 32
    call receipt_filter_parse
    test rax, rax
    js .fch_return
.fch_next:
    mov rax, [rip+filters_head_sequence]
    mov rdx, [rip+filters_work+24]
    cmp rdx, rax
    ja .fch_gap
    je .fch_good
    sub rax, rdx
    cmp rax, 512
    ja .fch_gap
    # next sequence=cursor+1; ring index=(next-1)&511.
    mov rax, rdx
    and eax, 511
    imul rax, rax, 80
    lea r12, [rip+filters_head_events]
    add r12, rax
    inc rdx
    cmp [r12], rdx
    jne .fch_gap
    cmp qword ptr [r12+64], 0
    jne .fch_gap
    lea rdi, [rip+filters_work+40]
    mov rsi, [rip+filters_work+32]
    lea rdx, [r12+24]
    mov rcx, [r12+16]
    call filters_walk
    test rax, rax
    js .fch_return
    cmp qword ptr [rip+filters_work+8], 1
    jne .fch_new
    xor ebp, ebp
    lea r13, [rip+filters_old_blocks]
.fch_removed:
    cmp rbp, [rip+filters_old_count]
    jae .fch_new
    mov rdi, r13
    mov rsi, [r13+32]
    mov edx, 1
    call .filters_emit_logs
    test rax, rax
    js .fch_return
    inc rbp
    add r13, 40
    jmp .fch_removed
.fch_new:
    mov rbp, [rip+filters_new_count]
.fch_added:
    test rbp, rbp
    jz .fch_event_done
    dec rbp
    imul rax, rbp, 40
    lea r13, [rip+filters_new_blocks]
    add r13, rax
    cmp qword ptr [rip+filters_work+8], 1
    je .fch_added_logs
    call .filters_comma
    mov rdi, r13
    mov esi, 32
    call j_data
    call j_finish
    test rax, rax
    js .fch_gap
    jmp .fch_added
.fch_added_logs:
    mov rdi, r13
    mov rsi, [r13+32]
    xor edx, edx
    call .filters_emit_logs
    test rax, rax
    js .fch_return
    jmp .fch_added
.fch_event_done:
    mov rax, [r12]
    mov [rip+filters_work+24], rax
    mov rax, [r12+16]
    mov [rip+filters_work+32], rax
    lea rsi, [r12+24]
    lea rdi, [rip+filters_work+40]
    mov ecx, 4
    rep movsq
    jmp .fch_next
.fch_good:
    xor eax, eax
    jmp .fch_return
.fch_gap:
    mov rax, -32005
.fch_return:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# hash32,number,removed. Fetch each exact old/new block again after the ancestry
# walk and use the existing receipt commitments/legacy provenance rules.
.filters_emit_logs:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 104
    mov r12, rdi
    mov r13, rsi
    mov [rip+receipt_log_removed], rdx
    cmp rsi, [rip+filters_work+96]
    jb .fel_good
    cmp rsi, [rip+filters_work+104]
    ja .fel_good
    cmp qword ptr [rip+filters_work+112], 0
    je .fel_select
    lea rsi, [rip+filters_work+120]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jz .fel_good
.fel_select:
    mov rdi, r12
    call block_by_hash
    cmp rax, 1
    jne .fel_bad
    cmp r13, [rip+block_number]
    jne .fel_bad
    cmp r13, 80084800
    jb .fel_legacy
    mov rdi, [rip+block_fields+6*16]
    call receipt_filter_bloom
    test eax, eax
    jz .fel_good
    jmp .fel_receipts
.fel_legacy:
    cmp qword ptr [rip+peer_eth_version], 69
    jne .fel_bad
.fel_receipts:
    call receipt_fetch
    test eax, eax
    js .fel_bad
    xor ebp, ebp
.fel_tx:
    cmp rbp, [rip+receipt_count]
    jae .fel_good
    mov rdi, rbp
    call receipt_at
    mov rdi, rax
    mov rsi, rsp
    call receipt_log_iter_init
.fel_log:
    mov rdi, rsp
    lea rsi, [rsp+32]
    call receipt_log_next
    test eax, eax
    js .fel_bad
    jz .fel_next_tx
    lea rdi, [rsp+32]
    call receipt_filter_match
    test eax, eax
    jz .fel_log
    call .filters_comma
    lea rdi, [rsp+32]
    mov rsi, rbp
    call receipt_log_json
    test eax, eax
    js .fel_limit
    jmp .fel_log
.fel_next_tx:
    inc rbp
    jmp .fel_tx
.fel_good:
    xor eax, eax
    jmp .fel_return
.fel_bad:
    mov rax, -32000
    jmp .fel_return
.fel_limit:
    mov rax, -32005
.fel_return:
    mov [rsp+96], rax
    call receipt_release
    mov rax, [rsp+96]
    add rsp, 104
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.filters_comma:
    cmp qword ptr [rip+filters_emitted], 0
    je .fcomma_first
    sub rsp, 8
    mov edi, 44
    call j_char
    add rsp, 8
.fcomma_first:
    inc qword ptr [rip+filters_emitted]
    ret
.section .note.GNU-stack,"",@progbits
